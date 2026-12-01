import type { Advisory } from "./finding.ts";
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
export type ChangeFields = {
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
export const isRefresh = ({ to, wanted }: RemediationAction, scheme: VersionScheme): boolean =>
  to !== undefined && wanted.length > 0 && wanted.every((range) => scheme.satisfies(to, range) === InRange.Yes);
