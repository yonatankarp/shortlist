import { type Advisory, type Hop, packageKey } from "./finding.ts";
import { comparePaths, type Path, pathOf } from "./lockfile.ts";
import { distinctAdvisoriesOf, type RemediationAction, urgentSeverityOf } from "./remediation-action.ts";
import { Severity } from "./severity.ts";
import { InRange, type SemverVersion, type VersionScheme } from "./version-scheme.ts";

// The range a release depends on each package with, by the package's name.
export type DependencyRanges = Readonly<Record<string, string>>;
// A version a package lists in the registry, with the ranges it depends on by name.
export type Release = { readonly version: SemverVersion; readonly dependencies: DependencyRanges };

// Every release per package name the registry answered for. A name left out could not be read, or was not asked for.
// Releases.of keeps its own copy and freezes it, so nothing can add or take away a name.
export class Releases {
  readonly #byName: ReadonlyMap<string, readonly Release[]>;

  private constructor(byName: ReadonlyMap<string, readonly Release[]>) {
    this.#byName = new Map(byName);
  }

  static of(byName: ReadonlyMap<string, readonly Release[]>): Releases {
    const releases = new Releases(byName);
    Object.freeze(releases); // freeze's return type would drop the private field
    return releases;
  }

  // No name read, as when the registry was not asked or could not be read.
  static none(): Releases {
    return Releases.of(new Map());
  }

  has(name: string): boolean {
    return this.#byName.has(name);
  }

  // Every release of the name; none when the name was not read.
  listed(name: string): readonly Release[] | undefined {
    return this.#byName.get(name);
  }
}

// What a change touches: package-lock.json alone, a direct dependency, an override of a nested package, or the
// package itself (to remove or replace it, or as its own update when the registry could not say more).
export const ChangeKind = { Refresh: "refresh", Update: "update", Override: "override", Package: "package" } as const;
export type ChangeKind = (typeof ChangeKind)[keyof typeof ChangeKind];

// Stable codes; the presenter words them.
export const Difficulty = {
  Remove: "remove",
  DropIn: "drop-in",
  CodeChanges: "code-changes",
  NoFix: "no-fix",
} as const;
export type Difficulty = (typeof Difficulty)[keyof typeof Difficulty];

// Which list a plan's changes fix: Fix first, whose changes are Do now or This week, or Can wait.
export const Urgency = { FixFirst: "fix-first", CanWait: "can-wait" } as const;
export type Urgency = (typeof Urgency)[keyof typeof Urgency];

export const Group = { DoNow: "do now", ThisWeek: "this week", CanWait: "can wait" } as const;
export type Group = (typeof Group)[keyof typeof Group];

// Where a plan lists a change past Today and the quick wins: as work across a major version, as blocked with no fix
// yet or as an override, or not at all.
export const Standing = { NeedsWork: "needs work", NoFix: "no fix", Override: "override", None: "none" } as const;
export type Standing = (typeof Standing)[keyof typeof Standing];

// A change's standing by its difficulty, unless its kind says otherwise.
const STANDING: Readonly<Record<Difficulty, Standing>> = Object.freeze({
  [Difficulty.Remove]: Standing.None,
  [Difficulty.DropIn]: Standing.None,
  [Difficulty.CodeChanges]: Standing.NeedsWork,
  [Difficulty.NoFix]: Standing.NoFix,
});

// An action a change fixes, with the paths in it covers; none for a direct package.
export type ChangeItem = { readonly action: RemediationAction; readonly paths: readonly Path[] };

// What a change holds before it is judged: what it changes, as a key, the package it changes, if any, and the actions
// it fixes in rank order.
type ChangeFields = {
  readonly key: string;
  readonly name?: string;
  readonly from?: SemverVersion;
  readonly to?: SemverVersion;
  readonly items: readonly ChangeItem[];
};

// What a change's group is worked out from.
type GroupFacts = { readonly urgency: Urgency; readonly top: RemediationAction; readonly dropsIn: boolean };

type GroupRule = { readonly group: Group; readonly applies: (facts: GroupFacts) => boolean };

// A change is in the group of the first of these that applies, else This week: Can wait for a Can wait action, Do now
// when its top action is urgent at critical or it drops in.
const GROUP_RULES: readonly GroupRule[] = Object.freeze([
  { group: Group.CanWait, applies: ({ urgency }: GroupFacts) => urgency === Urgency.CanWait },
  { group: Group.DoNow, applies: ({ top, dropsIn }: GroupFacts) => urgentSeverityOf(top) === Severity.Critical || dropsIn },
]);

// What a change's difficulty is worked out from.
type DifficultyFacts = {
  readonly items: readonly ChangeItem[];
  readonly to: SemverVersion | undefined;
  readonly from: readonly SemverVersion[]; // the installed versions it changes from
  readonly scheme: VersionScheme;
};

type DifficultyRule = { readonly difficulty: Difficulty; readonly applies: (facts: DifficultyFacts) => boolean };

const REMOVE: DifficultyRule = Object.freeze({
  difficulty: Difficulty.Remove,
  applies: ({ items }: DifficultyFacts) => items.some(({ action }) => action.malicious),
});

// A change is as hard as the first of these that applies, else it drops in: removing a malicious package it fixes, no
// fix yet without a target, code changes when the target crosses a major version from any version it changes from.
const DIFFICULTY_RULES: readonly DifficultyRule[] = Object.freeze([
  REMOVE,
  { difficulty: Difficulty.NoFix, applies: ({ to }: DifficultyFacts) => to === undefined },
  {
    difficulty: Difficulty.CodeChanges,
    applies: ({ to, from, scheme }: DifficultyFacts) => to !== undefined && from.some((installed) => scheme.isBreaking(installed, to)),
  },
]);

// What the customer changes to fix one or more Fix first actions. Like a sealed class: one final class per kind,
// AnyChange is every one of them, and each kind answers for itself what differs. Immutable; made only by planChanges.
export abstract class Change<K extends ChangeKind = ChangeKind> {
  readonly kind: K;
  readonly key: string; // what it changes: one change per key in a plan
  readonly name: string | undefined; // the package it changes; none for a refresh
  readonly from: SemverVersion | undefined;
  readonly to: SemverVersion | undefined;
  readonly items: readonly ChangeItem[]; // in rank order
  readonly #scheme: VersionScheme;
  readonly #urgency: Urgency;

  // It stores only what it is given and calls nothing a final class overrides: difficulty and group ask each kind when
  // they are read. Each final class's `of` freezes it, since PackageChange adds a field after this constructor.
  protected constructor(kind: K, { key, name, from, to, items }: ChangeFields, scheme: VersionScheme, urgency: Urgency) {
    if (items.length === 0) throw new Error(`A ${kind} change must fix at least one action.`);
    this.kind = kind;
    this.key = key;
    this.name = name;
    this.from = from;
    this.to = to;
    this.items = items;
    this.#scheme = scheme;
    this.#urgency = urgency;
  }

  get difficulty(): Difficulty {
    const facts: DifficultyFacts = { items: this.items, to: this.to, from: this.changesFrom(), scheme: this.#scheme };
    return this.difficultyRules().find(({ applies }) => applies(facts))?.difficulty ?? Difficulty.DropIn;
  }

  get dropsIn(): boolean {
    return this.difficulty === Difficulty.DropIn;
  }

  get group(): Group {
    const facts: GroupFacts = { urgency: this.#urgency, top: this.top, dropsIn: this.dropsIn };
    return GROUP_RULES.find(({ applies }) => applies(facts))?.group ?? Group.ThisWeek;
  }

  get standing(): Standing {
    return STANDING[this.difficulty];
  }

  // The packages a refresh fixes on every way in, other than malicious ones; none for another kind.
  get refreshed(): number {
    return 0;
  }

  // Names the package itself only because every way it covers needed a name the registry was not asked for, past the
  // cap. Only a package change can.
  get pastCap(): boolean {
    return false;
  }

  // Its highest-ranked action, which sets its risk. The constructor makes sure there is one.
  get top(): RemediationAction {
    return this.items.reduce((first) => first).action;
  }

  // The release lines it crosses, as its version scheme names them; none for a version it does not have.
  get fromLine(): string | undefined {
    return this.from && this.#scheme.line(this.from);
  }

  get toLine(): string | undefined {
    return this.to && this.#scheme.line(this.to);
  }

  // The direct dependencies its paths come in through, each once, in first-seen order; a direct package is its own.
  get parents(): readonly string[] {
    const firsts = this.items.flatMap(({ paths, action }) =>
      paths.length > 0 ? paths.map(([first]) => first ?? action.name) : [action.name],
    );
    return Object.freeze([...new Set(firsts)]);
  }

  // The malicious package it removes, the first in rank order; none when it removes none.
  get removes(): RemediationAction | undefined {
    return this.items.find(({ action }) => action.malicious)?.action;
  }

  // Every advisory of the actions it fixes, each once.
  get advisories(): readonly Advisory[] {
    return Object.freeze(distinctAdvisoriesOf(this.items.map(({ action }) => action)));
  }

  // The rules its difficulty is worked out by.
  protected difficultyRules(): readonly DifficultyRule[] {
    return DIFFICULTY_RULES;
  }

  // The installed versions it changes from: those of the actions it fixes.
  protected changesFrom(): readonly SemverVersion[] {
    return this.items.map(({ action }) => action.from);
  }
}

// Refreshes package-lock.json alone: every range declared already admits the fix.
export class RefreshChange extends Change<typeof ChangeKind.Refresh> {
  private constructor(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency) {
    super(ChangeKind.Refresh, fields, scheme, urgency);
  }

  static of(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency): RefreshChange {
    const change = new RefreshChange(fields, scheme, urgency);
    Object.freeze(change); // freeze's return type would drop the private fields
    return change;
  }

  // The ranges stay as they are, so it drops in unless it removes a malicious package.
  protected override difficultyRules(): readonly DifficultyRule[] {
    return REFRESH_DIFFICULTY_RULES;
  }

  override get refreshed(): number {
    return this.items.filter((item) => fullyFixes(item) && !item.action.malicious).length;
  }
}

// Updates a direct dependency.
export class UpdateChange extends Change<typeof ChangeKind.Update> {
  private constructor(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency) {
    super(ChangeKind.Update, fields, scheme, urgency);
  }

  static of(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency): UpdateChange {
    const change = new UpdateChange(fields, scheme, urgency);
    Object.freeze(change); // freeze's return type would drop the private fields
    return change;
  }

  // The direct dependency's own installed version, when the lockfile names it.
  protected override changesFrom(): readonly SemverVersion[] {
    return this.from ? [this.from] : super.changesFrom();
  }
}

// Overrides a nested package that no release of its parents fixes.
export class OverrideChange extends Change<typeof ChangeKind.Override> {
  private constructor(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency) {
    super(ChangeKind.Override, fields, scheme, urgency);
  }

  static of(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency): OverrideChange {
    const change = new OverrideChange(fields, scheme, urgency);
    Object.freeze(change); // freeze's return type would drop the private fields
    return change;
  }

  // Blocked until the parents release a fix, however hard the override itself is.
  override get standing(): Standing {
    return Standing.Override;
  }
}

// Changes the package itself: removes or replaces it, or is its own update when the registry could not say more.
export class PackageChange extends Change<typeof ChangeKind.Package> {
  readonly #pastCap: boolean;

  private constructor(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency, pastCap: boolean) {
    super(ChangeKind.Package, fields, scheme, urgency);
    this.#pastCap = pastCap;
  }

  // `pastCap`: every way it covers needed a name the registry was not asked for, past the cap.
  static of(fields: ChangeFields, scheme: VersionScheme, urgency: Urgency, pastCap = false): PackageChange {
    const change = new PackageChange(fields, scheme, urgency, pastCap);
    Object.freeze(change); // freeze's return type would drop the private field
    return change;
  }

  override get pastCap(): boolean {
    return this.#pastCap;
  }
}

// A refresh keeps the ranges as they are: only removing a malicious package is harder than a drop-in.
const REFRESH_DIFFICULTY_RULES: readonly DifficultyRule[] = Object.freeze([REMOVE]);

// Every kind of change. A switch over it whose default takes `never` stops compiling when a kind is added.
export type AnyChange = RefreshChange | UpdateChange | OverrideChange | PackageChange;

// The change fixes the action on every way it comes in, not just some of them.
export const fullyFixes = ({ action, paths }: ChangeItem): boolean => paths.length >= action.ways.length;

// The paths an item shows, shortest first: those its change covers, or every way in when it covers none.
export const shownPaths = ({ action, paths }: ChangeItem): readonly Path[] =>
  Object.freeze((paths.length > 0 ? paths : action.ways.map(pathOf)).toSorted(comparePaths));

// Every range declared for it admits its target, so refreshing package-lock.json fixes it everywhere.
// shortcut: npm picks the highest version in range, which is taken to be clean when the lowest fixed one is in range.
const isRefresh = ({ to, wanted }: RemediationAction, scheme: VersionScheme): boolean =>
  to !== undefined && wanted.length > 0 && wanted.every((range) => scheme.satisfies(to, range) === InRange.Yes);

const NO_NAMES: readonly string[] = Object.freeze([]);

// The names whose releases the changes need: those on the ways of indirect actions a refresh does not fix.
export function registryNames(actions: readonly RemediationAction[], scheme: VersionScheme): string[] {
  const climbing = actions.filter((action) => action.to && !action.direct && !isRefresh(action, scheme));
  return [...new Set(climbing.flatMap(({ ways }) => ways.flatMap(pathOf)))];
}

// Where a walk up a way ends: see Climber.climb.
const ClimbKind = { Refresh: "refresh", Update: "update", None: "none", Unknown: "unknown", PastCap: "past cap" } as const;
type ClimbKind = (typeof ClimbKind)[keyof typeof ClimbKind];

// The paths in a change covers, each the names on one way in.
type Paths = readonly Path[];

// The action a walk climbed for, its target, the way's path, and every action in the list.
type ClimbContext = {
  readonly action: RemediationAction;
  readonly to: SemverVersion;
  readonly paths: Paths;
  readonly actions: readonly RemediationAction[];
};

// Like a sealed class, as Change is: one final class per kind, and AnyClimb is every one of them. Made only by
// Climber.climb, and frozen by each final class's `of`, since UpdateClimb and NoneClimb add fields after this
// constructor. Each kind says which share of a change its way needs.
abstract class Climb<K extends ClimbKind = ClimbKind> {
  readonly kind: K;

  protected constructor(kind: K) {
    this.kind = kind;
  }

  abstract shareFor(context: ClimbContext): Share;
}

// The way refreshes: its ranges already admit the fix, or the installed release of its direct dependency brings it.
class RefreshClimb extends Climb<typeof ClimbKind.Refresh> {
  private constructor() {
    super(ClimbKind.Refresh);
  }

  static of(): RefreshClimb {
    return Object.freeze(new RefreshClimb());
  }

  shareFor({ paths }: ClimbContext): Share {
    return refresh(paths);
  }
}

// The way's direct dependency, `top`, updates to `to`, its first release that brings the fix.
class UpdateClimb extends Climb<typeof ClimbKind.Update> {
  readonly top: Hop;
  readonly to: SemverVersion;

  private constructor(top: Hop, to: SemverVersion) {
    super(ClimbKind.Update);
    this.top = top;
    this.to = to;
  }

  static of(top: Hop, to: SemverVersion): UpdateClimb {
    return Object.freeze(new UpdateClimb(top, to));
  }

  shareFor({ paths }: ClimbContext): Share {
    return update(this.top.name, this.top.version, this.to, paths);
  }
}

// No release of the way's direct dependency, `top`, brings the fix: a package change when the direct dependency has no
// fix either, so the package rides along with it, else an override.
class NoneClimb extends Climb<typeof ClimbKind.None> {
  readonly top: Hop;

  private constructor(top: Hop) {
    super(ClimbKind.None);
    this.top = top;
  }

  static of(top: Hop): NoneClimb {
    return Object.freeze(new NoneClimb(top));
  }

  shareFor({ action, to, paths, actions }: ClimbContext): Share {
    const noFix = actions.find((other) => other.direct && other.name === this.top.name && !other.to);
    return noFix ? packageShare(noFix, paths) : override(action, to, paths);
  }
}

// The walk cannot tell: the package is its own change.
class UnknownClimb extends Climb<typeof ClimbKind.Unknown> {
  private constructor() {
    super(ClimbKind.Unknown);
  }

  static of(): UnknownClimb {
    return Object.freeze(new UnknownClimb());
  }

  shareFor({ action, paths }: ClimbContext): Share {
    return packageShare(action, paths);
  }
}

// The walk cannot tell only because it needed a name the registry was not asked for, past the cap: the package is its
// own change, marked so.
class PastCapClimb extends Climb<typeof ClimbKind.PastCap> {
  private constructor() {
    super(ClimbKind.PastCap);
  }

  static of(): PastCapClimb {
    return Object.freeze(new PastCapClimb());
  }

  shareFor({ action, paths }: ClimbContext): Share {
    return packageShare(action, paths, true);
  }
}

// Every kind of climb.
type AnyClimb = RefreshClimb | UpdateClimb | NoneClimb | UnknownClimb | PastCapClimb;

// Whether a release of a way's direct dependency brings the fix: yes, no, unknown when the walk cannot tell, or past
// the cap when it cannot tell only because a name it needed was not asked for.
const BringsFix = { Yes: "yes", No: "no", Unknown: "unknown", PastCap: "past cap" } as const;
type BringsFix = (typeof BringsFix)[keyof typeof BringsFix];

// How a walk that found no release bringing the fix ends, by what its releases answered.
type UnsureEnd = { readonly answer: BringsFix; readonly climb: () => AnyClimb };

// The first of these that some release answered, else no release brings the fix. A release the walk could not tell
// for, for any reason but the cap, makes it unknown before one it could not tell for only because of the cap, so a walk
// counts as past the cap only when the cap is all that stopped it.
const UNSURE_ENDS: readonly UnsureEnd[] = Object.freeze([
  { answer: BringsFix.Unknown, climb: UnknownClimb.of },
  { answer: BringsFix.PastCap, climb: PastCapClimb.of },
]);

// A release of the way's direct dependency, and whether it brings the fix.
type Answered = { readonly release: Release; readonly answer: BringsFix };

// Where a walk up a way starts: the way's direct dependency, its installed version, and every release of it.
type Start = { readonly top: Hop; readonly installed: SemverVersion; readonly listed: readonly Release[] };

// How npm resolves a way from a release of its direct dependency: each hop at the highest release its parent's range
// admits. It remembers each answer, because every release of the direct dependency asks the same questions.
class Climber {
  readonly #releases: Releases;
  readonly #scheme: VersionScheme;
  readonly #pastCap: readonly string[];
  readonly #highest = new Map<string, Release | undefined>(); // the memo of #highestIn, private to the walk

  constructor(releases: Releases, scheme: VersionScheme, pastCap: readonly string[]) {
    this.#releases = releases;
    this.#scheme = scheme;
    this.#pastCap = pastCap;
    Object.freeze(this); // the memo is a private Map, which this class alone changes
  }

  // A refresh when the range its parent declares already admits `target`. Otherwise the first stable release of the
  // way's direct dependency, from its installed version up, that brings at least `target` or no longer pulls the
  // package in: a refresh when it is the installed one, an update to it otherwise, none when no release does, and
  // unknown when the walk cannot tell, and past the cap when it cannot tell only because of the cap.
  // A release it cannot tell for is passed over: a later one that surely brings the fix is still the right advice.
  climb(way: readonly Hop[], target: SemverVersion): AnyClimb {
    if (this.#isRefreshAlready(way, target)) return RefreshClimb.of();
    const start = this.#startOf(way);
    if (!start) return this.#withoutStart(way);
    const below = way.slice(1);
    const candidates = this.#candidatesAbove(start.installed, start.listed);
    const answered: readonly Answered[] = candidates.map((release) => ({ release, answer: this.#bringsFix(release, below, target) }));
    const fixing = answered.find(({ answer }) => answer === BringsFix.Yes);
    if (fixing) return this.#fixedBy(fixing.release, start);
    const answers = answered.map(({ answer }) => answer);
    return UNSURE_ENDS.find(({ answer }) => answers.includes(answer))?.climb() ?? NoneClimb.of(start.top);
  }

  // The release that brings the fix: a refresh when it is the installed one, else an update to it.
  #fixedBy({ version }: Release, { top, installed }: Start): AnyClimb {
    return this.#scheme.compare(version, installed) === 0 ? RefreshClimb.of() : UpdateClimb.of(top, version);
  }

  // A walk that cannot start: past the cap when only the direct dependency's releases are missing, and it was not
  // asked for because of the cap; else unknown.
  #withoutStart(way: readonly Hop[]): AnyClimb {
    const [top] = way;
    const onlyPastCap = top?.version !== undefined && this.#canWalk(way) && this.#isPastCap(top.name);
    return onlyPastCap ? PastCapClimb.of() : UnknownClimb.of();
  }

  // The registry was not asked for the name, because of the cap.
  #isPastCap(name: string): boolean {
    return this.#pastCap.includes(name) && !this.#releases.has(name);
  }

  // The range the package's own parent declares already admits the target.
  #isRefreshAlready(way: readonly Hop[], target: SemverVersion): boolean {
    const last = way.at(-1)?.range;
    return last !== undefined && this.#scheme.satisfies(target, last) === InRange.Yes;
  }

  // Where the walk starts: the installed version of the way's direct dependency and every release of it. None when the
  // registry left it out or the walk cannot check the way.
  #startOf(way: readonly Hop[]): Start | undefined {
    const [top] = way;
    const listed = top && this.#releases.listed(top.name);
    if (!top?.version || !listed || !this.#canWalk(way)) return undefined;
    return { top, installed: top.version, listed };
  }

  // Every hop is one the lockfile lets it check: not a skipped entry, and with a range the scheme reads.
  #canWalk(way: readonly Hop[]): boolean {
    return way.every(
      ({ version, range }) =>
        version !== undefined && range !== undefined && this.#scheme.satisfies(version, range) !== InRange.Unread,
    );
  }

  // The stable releases from the installed version up, lowest first.
  #candidatesAbove(installed: SemverVersion, listed: readonly Release[]): Release[] {
    const scheme = this.#scheme;
    return listed
      .filter(({ version }) => scheme.stable(version) && scheme.compare(version, installed) >= 0)
      .sort((a, b) => scheme.compare(a.version, b.version));
  }

  // Resolves the hops below `parent` in turn. Yes once a parent no longer depends on the next hop; unknown for a hop no
  // release is known for, or when there is no hop below the direct dependency.
  // shortcut: the resolved version is taken as fixed when it is at least the target, as the refresh check does.
  #bringsFix(parent: Release, below: readonly Hop[], target: SemverVersion): BringsFix {
    const [hop, ...rest] = below;
    if (!hop) return BringsFix.Unknown;
    const range = parent.dependencies[hop.name];
    if (range === undefined) return BringsFix.Yes; // no longer pulled in
    const resolved = this.#highestIn(hop.name, range);
    if (!resolved) return this.#isPastCap(hop.name) ? BringsFix.PastCap : BringsFix.Unknown;
    if (rest.length > 0) return this.#bringsFix(resolved, rest, target);
    return this.#scheme.compare(resolved.version, target) >= 0 ? BringsFix.Yes : BringsFix.No;
  }

  // shortcut: the highest release in range, where npm prefers the `latest` tag when the range admits it; read the
  // dist-tags if a maintainer's older tagged line ever matters.
  #highestIn(name: string, range: string): Release | undefined {
    const key = `${name}\u0000${range}`;
    if (!this.#highest.has(key)) this.#highest.set(key, this.#findHighest(name, range));
    return this.#highest.get(key);
  }

  // The first of the highest releases of `name` that `range` admits.
  #findHighest(name: string, range: string): Release | undefined {
    const scheme = this.#scheme;
    const listed = this.#releases.listed(name) ?? [];
    const inRange = listed.filter(({ version }) => scheme.satisfies(version, range) === InRange.Yes);
    return inRange.reduce<Release | undefined>(
      (best, each) => (best && scheme.compare(each.version, best.version) <= 0 ? best : each),
      undefined,
    );
  }
}

// One action's share of a change: the change it needs, keyed by what that change touches, and the paths in it
// the change covers. Past the cap only when its walk could not tell only because of the cap.
type Share = Omit<ChangeFields, "items"> & {
  readonly make: MakeChange;
  readonly paths: Paths;
  readonly pastCap: boolean;
};
type MakeChange = (fields: ChangeFields, scheme: VersionScheme, urgency: Urgency, pastCap: boolean) => AnyChange;

const refresh = (paths: Paths): Share => ({ key: "refresh", make: RefreshChange.of, paths, pastCap: false });

const update = (name: string, from: SemverVersion | undefined, to: SemverVersion, paths: Paths): Share => ({
  key: `update ${name}`,
  make: UpdateChange.of,
  name,
  ...(from && { from }),
  to,
  paths,
  pastCap: false,
});

const override = ({ name, from }: RemediationAction, to: SemverVersion, paths: Paths): Share => ({
  key: `override ${name}`,
  make: OverrideChange.of,
  name,
  from,
  to,
  paths,
  pastCap: false,
});

// A package change: to remove or replace it, or its own update when the walk could not tell; a nested package with no
// fix under it rides along.
const packageShare = ({ name, from, to }: RemediationAction, paths: Paths, pastCap = false): Share => ({
  key: `package ${packageKey({ name, version: from })}`,
  make: PackageChange.of,
  name,
  from,
  ...(to && { to }),
  paths,
  pastCap,
});

// What an action's shares are worked out from.
type ShareContext = {
  readonly action: RemediationAction;
  readonly to: SemverVersion;
  readonly actions: readonly RemediationAction[];
  readonly climber: Climber;
  readonly scheme: VersionScheme;
};

type ShareRule = { readonly applies: (context: ShareContext) => boolean; readonly sharesOf: (context: ShareContext) => Share[] };

// An action with a target gets the shares of the first of these that applies, else one share per way in, from what
// npm's resolution of that way can do: an update of a direct dependency, a refresh when every declared range admits
// the target, and a package change for a nested package with no way in.
const SHARE_RULES: readonly ShareRule[] = Object.freeze([
  { applies: ({ action }: ShareContext) => action.direct, sharesOf: ({ action, to }: ShareContext) => [update(action.name, action.from, to, [])] },
  { applies: ({ action, scheme }: ShareContext) => isRefresh(action, scheme), sharesOf: ({ action }: ShareContext) => [refresh(action.ways.map(pathOf))] },
  { applies: ({ action }: ShareContext) => action.ways.length === 0, sharesOf: ({ action }: ShareContext) => [packageShare(action, [])] },
]);

// One share per way in, from the walk up that way.
const climbedShares = ({ action, to, actions, climber }: ShareContext): Share[] =>
  action.ways.map((way) => climber.climb(way, to).shareFor({ action, to, paths: [pathOf(way)], actions }));

// The changes one action needs, in order. One with no target is its own package change.
function sharesOf(
  action: RemediationAction,
  actions: readonly RemediationAction[],
  climber: Climber,
  scheme: VersionScheme,
): Share[] {
  const { to } = action;
  if (!to) return [packageShare(action, action.ways.map(pathOf))];
  const context: ShareContext = { action, to, actions, climber, scheme };
  return (SHARE_RULES.find(({ applies }) => applies(context))?.sharesOf ?? climbedShares)(context);
}

// A change taking shape: the shares with one key, merged, each action with the paths its shares cover.
type Draft = Omit<Share, "paths"> & { readonly items: readonly ChangeItem[] };

// The draft of a share's key with the share added, as a new frozen draft: the first share's fields, the highest
// target, the paths added up per action in first-seen order, and past the cap only while every share is.
function withShare(known: Draft | undefined, { paths, ...share }: Share, action: RemediationAction, scheme: VersionScheme): Draft {
  const base: Draft = known ?? { ...share, items: [] };
  const to = higherOf(base.to, share.to, scheme);
  return Object.freeze({ ...base, ...(to && { to }), pastCap: base.pastCap && share.pastCap, items: withPaths(base.items, action, paths) });
}

// The higher of two targets; either may be missing.
const higherOf = (held: SemverVersion | undefined, given: SemverVersion | undefined, scheme: VersionScheme): SemverVersion | undefined =>
  given && (!held || scheme.compare(given, held) > 0) ? given : held;

// The items with the paths added to the action's own, or with the action added last.
function withPaths(items: readonly ChangeItem[], action: RemediationAction, paths: Paths): readonly ChangeItem[] {
  const held = items.find((item) => item.action === action);
  const added: ChangeItem = Object.freeze({ action, paths: Object.freeze([...(held?.paths ?? []), ...paths]) });
  return Object.freeze(held ? items.map((item) => (item === held ? added : item)) : [...items, added]);
}

// The change a draft makes, its items in rank order.
function changeOf(
  { make, items, pastCap, ...fields }: Draft,
  rank: (action: RemediationAction) => number,
  scheme: VersionScheme,
  urgency: Urgency,
): AnyChange {
  const ranked = [...items].sort((a, b) => rank(a.action) - rank(b.action));
  return make({ ...fields, items: Object.freeze(ranked) }, scheme, urgency, pastCap);
}

// The changes that fix the given actions, each in the rank order of its top action: for Fix first, Do now first, then
// This week; for Can wait, all of them Can wait. Changes are keyed by what they change, so updates of one direct
// dependency merge, the highest target winning. `pastCap` holds the names the registry was not asked for because of
// the cap.
export function planChanges(
  actions: readonly RemediationAction[],
  urgency: Urgency,
  releases: Releases,
  scheme: VersionScheme,
  pastCap: readonly string[] = NO_NAMES,
): AnyChange[] {
  const climber = new Climber(releases, scheme, pastCap);
  const drafts = new Map<string, Draft>();
  for (const action of actions) {
    for (const share of sharesOf(action, actions, climber, scheme)) {
      drafts.set(share.key, withShare(drafts.get(share.key), share, action, scheme));
    }
  }
  const rank = (action: RemediationAction) => actions.indexOf(action);
  const byOrder = (a: AnyChange, b: AnyChange) => CHANGE_ORDER.map((compare) => compare(a, b, rank)).find((order) => order !== 0) ?? 0;
  return [...drafts.values()].map((draft) => changeOf(draft, rank, scheme, urgency)).sort(byOrder);
}

type ChangeComparator = (a: AnyChange, b: AnyChange, rank: (action: RemediationAction) => number) => number;

// Changes are sorted by the first of these that tells them apart: Do now first, then by the rank of the top action.
const CHANGE_ORDER: readonly ChangeComparator[] = Object.freeze([
  (a: AnyChange, b: AnyChange) => Number(b.group === Group.DoNow) - Number(a.group === Group.DoNow),
  (a: AnyChange, b: AnyChange, rank: (action: RemediationAction) => number) => rank(a.top) - rank(b.top),
]);
