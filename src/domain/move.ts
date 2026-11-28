import { type Hop, packageKey } from "./finding.ts";
import type { RemediationAction } from "./remediation-action.ts";
import { Severity } from "./severity.ts";
import { unreachable } from "./unreachable.ts";
import type { Version, VersionScheme } from "./version-scheme.ts";

// A version a package lists in the registry, with the ranges it depends on by name.
export type Release = { readonly version: Version; readonly dependencies: Readonly<Record<string, string>> };
// Every release per package name. A name left out could not be read.
export type Releases = ReadonlyMap<string, readonly Release[]>;

// What a move changes: package-lock.json alone, a direct dependency, an override of a nested package, or the
// package itself (to remove or replace it, or as its own update when the registry could not say more).
export const MoveKind = { Refresh: "refresh", Update: "update", Override: "override", Own: "own" } as const;
export type MoveKind = (typeof MoveKind)[keyof typeof MoveKind];

// Stable codes; the presenter words them.
export const Difficulty = {
  Remove: "remove",
  DropIn: "drop-in",
  CodeChanges: "code-changes",
  NoFix: "no-fix",
} as const;
export type Difficulty = (typeof Difficulty)[keyof typeof Difficulty];

// Which list a plan's moves fix: Fix first, whose moves are Do now or This week, or Can wait.
export const Urgency = { FixFirst: "fix-first", CanWait: "can-wait" } as const;
export type Urgency = (typeof Urgency)[keyof typeof Urgency];

export const Group = { DoNow: "do now", ThisWeek: "this week", CanWait: "can wait" } as const;
export type Group = (typeof Group)[keyof typeof Group];

// An action a move fixes, with the paths in it covers; none for a direct package.
export type MoveItem = { readonly action: RemediationAction; readonly paths: readonly (readonly string[])[] };

// What a move holds before it is judged: what it changes, as a key, the package it changes, if any, and the actions
// it fixes in rank order.
type MoveFields = {
  readonly key: string;
  readonly name?: string;
  readonly from?: Version;
  readonly to?: Version;
  readonly items: readonly MoveItem[];
};

// What the customer changes to fix one or more Fix first actions. Like a sealed class: one final class per kind,
// AnyMove is every one of them, and each kind answers for itself what differs. Immutable; made only by planMoves.
export abstract class Move<K extends MoveKind = MoveKind> {
  readonly kind: K;
  readonly key: string; // what it changes: one move per key in a plan
  readonly name: string | undefined; // the package it changes; none for a refresh
  readonly from: Version | undefined;
  readonly to: Version | undefined;
  readonly items: readonly MoveItem[]; // in rank order
  readonly difficulty: Difficulty;
  readonly group: Group;

  // The final classes add no fields, so the move is whole, and frozen, when this returns.
  protected constructor(kind: K, { key, name, from, to, items }: MoveFields, scheme: VersionScheme, urgency: Urgency) {
    this.kind = kind;
    this.key = key;
    this.name = name;
    this.from = from;
    this.to = to;
    this.items = items;
    this.difficulty = items.some(({ action }) => action.malicious) ? Difficulty.Remove : this.fixDifficulty(scheme);
    this.group = this.#groupFor(urgency);
    Object.freeze(this);
  }

  // Can wait for a Can wait action; else Do now when its top action is alarming or it drops in, else This week.
  #groupFor(urgency: Urgency): Group {
    if (urgency === Urgency.CanWait) return Group.CanWait;
    const { malicious, exploited, severity } = this.top;
    const now = malicious || exploited || severity === Severity.Critical || this.difficulty === Difficulty.DropIn;
    return now ? Group.DoNow : Group.ThisWeek;
  }

  // Its highest-ranked action, which sets its risk.
  get top(): RemediationAction {
    return (this.items[0] as MoveItem).action; // a move always fixes something
  }

  // How hard it is when nothing it fixes is malicious: no fix yet without a target, else whether the target crosses
  // a major version from any version it moves from.
  protected fixDifficulty(scheme: VersionScheme): Difficulty {
    const { to } = this;
    if (!to) return Difficulty.NoFix;
    const breaking = this.movesFrom().some((installed) => scheme.isBreaking(installed, to));
    return breaking ? Difficulty.CodeChanges : Difficulty.DropIn;
  }

  // The installed versions it moves from: those of the actions it fixes.
  protected movesFrom(): readonly Version[] {
    return this.items.map(({ action }) => action.from);
  }
}

// Refreshes package-lock.json alone: every range declared already admits the fix.
export class RefreshMove extends Move<typeof MoveKind.Refresh> {
  private constructor(fields: MoveFields, scheme: VersionScheme, urgency: Urgency) {
    super(MoveKind.Refresh, fields, scheme, urgency);
  }

  static of(fields: MoveFields, scheme: VersionScheme, urgency: Urgency): RefreshMove {
    return new RefreshMove(fields, scheme, urgency);
  }

  // The ranges stay as they are, so it always drops in.
  protected override fixDifficulty(): Difficulty {
    return Difficulty.DropIn;
  }
}

// Updates a direct dependency.
export class UpdateMove extends Move<typeof MoveKind.Update> {
  private constructor(fields: MoveFields, scheme: VersionScheme, urgency: Urgency) {
    super(MoveKind.Update, fields, scheme, urgency);
  }

  static of(fields: MoveFields, scheme: VersionScheme, urgency: Urgency): UpdateMove {
    return new UpdateMove(fields, scheme, urgency);
  }

  // The direct dependency's own installed version, when the lockfile names it.
  protected override movesFrom(): readonly Version[] {
    return this.from ? [this.from] : super.movesFrom();
  }
}

// Overrides a nested package that no release of its parents fixes.
export class OverrideMove extends Move<typeof MoveKind.Override> {
  private constructor(fields: MoveFields, scheme: VersionScheme, urgency: Urgency) {
    super(MoveKind.Override, fields, scheme, urgency);
  }

  static of(fields: MoveFields, scheme: VersionScheme, urgency: Urgency): OverrideMove {
    return new OverrideMove(fields, scheme, urgency);
  }
}

// Changes the package itself: removes or replaces it, or is its own update when the registry could not say more.
export class OwnMove extends Move<typeof MoveKind.Own> {
  private constructor(fields: MoveFields, scheme: VersionScheme, urgency: Urgency) {
    super(MoveKind.Own, fields, scheme, urgency);
  }

  static of(fields: MoveFields, scheme: VersionScheme, urgency: Urgency): OwnMove {
    return new OwnMove(fields, scheme, urgency);
  }
}

// Every kind of move. A switch over it whose default takes `never` stops compiling when a kind is added.
export type AnyMove = RefreshMove | UpdateMove | OverrideMove | OwnMove;

// The move fixes the action on every way it comes in, not just some of them.
export const fullyFixes = ({ action, paths }: MoveItem): boolean => paths.length >= action.ways.length;

const namesOf = (way: readonly Hop[]): string[] => way.map(({ name }) => name);

// Every range declared for it admits its target, so refreshing package-lock.json fixes it everywhere.
// shortcut: npm picks the highest version in range, which is taken to be clean when the lowest fixed one is in range.
const isRefresh = ({ to, wanted }: RemediationAction, scheme: VersionScheme): boolean =>
  to !== undefined && wanted.length > 0 && wanted.every((range) => scheme.satisfies(to, range) === true);

// The names whose releases the moves need: those on the ways of indirect actions a refresh does not fix.
export function registryNames(actions: readonly RemediationAction[], scheme: VersionScheme): string[] {
  const climbing = actions.filter((action) => action.to && !action.direct && !isRefresh(action, scheme));
  return [...new Set(climbing.flatMap(({ ways }) => ways.flatMap(namesOf)))];
}

// Where a walk up a way ends: see Climber.climb.
type Climb =
  | { readonly kind: "refresh" }
  | { readonly kind: "update"; readonly to: Version }
  | { readonly kind: "none" }
  | { readonly kind: "unknown" };

// How npm resolves a way from a release of its direct dependency: each hop at the highest release its parent's range
// admits. It remembers each answer, because every release of the direct dependency asks the same questions.
class Climber {
  readonly #releases: Releases;
  readonly #scheme: VersionScheme;
  readonly #highest = new Map<string, Release | undefined>();

  constructor(releases: Releases, scheme: VersionScheme) {
    this.#releases = releases;
    this.#scheme = scheme;
  }

  // A refresh when the range its parent declares already admits `target`. Otherwise the first stable release of the
  // way's direct dependency, from its installed version up, that brings at least `target` or no longer pulls the
  // package in: a refresh when it is the installed one, an update to it otherwise, none when no release does, and
  // unknown when the walk cannot tell.
  // A release it cannot tell for is passed over: a later one that surely brings the fix is still the right advice.
  climb(way: readonly Hop[], target: Version): Climb {
    const scheme = this.#scheme;
    const last = way.at(-1)?.range;
    if (last !== undefined && scheme.satisfies(target, last) === true) return { kind: "refresh" };
    const [top] = way;
    const listed = top && this.#releases.get(top.name);
    // A hop the lockfile does not let it check, a skipped entry or a range it cannot read, stops the walk.
    const readable = way.every(
      ({ version, range }) => version && range !== undefined && scheme.satisfies(version, range) !== undefined,
    );
    if (!top?.version || !listed || !readable) return { kind: "unknown" };
    const installed = top.version;
    const candidates = listed
      .filter(({ version }) => scheme.stable(version) && scheme.compare(version, installed) >= 0)
      .sort((a, b) => scheme.compare(a.version, b.version));
    let unsure = false;
    for (const release of candidates) {
      const fixed = this.#brings(release, way, target);
      if (fixed && scheme.compare(release.version, installed) === 0) return { kind: "refresh" };
      if (fixed) return { kind: "update", to: release.version };
      unsure ||= fixed === undefined;
    }
    return unsure ? { kind: "unknown" } : { kind: "none" };
  }

  // shortcut: the resolved version is taken as fixed when it is at least the target, as the refresh check does.
  #brings(release: Release, way: readonly Hop[], target: Version): boolean | undefined {
    let current = release;
    for (const [at, hop] of way.entries()) {
      if (at === 0) continue;
      const range = current.dependencies[hop.name];
      if (range === undefined) return true; // no longer pulled in
      const next = this.#highestIn(hop.name, range);
      if (!next) return undefined;
      if (at === way.length - 1) return this.#scheme.compare(next.version, target) >= 0;
      current = next;
    }
    return undefined;
  }

  // shortcut: the highest release in range, where npm prefers the `latest` tag when the range admits it; read the
  // dist-tags if a maintainer's older tagged line ever matters.
  #highestIn(name: string, range: string): Release | undefined {
    const key = `${name}\u0000${range}`;
    if (!this.#highest.has(key)) {
      const inRange = (this.#releases.get(name) ?? []).filter(
        ({ version }) => this.#scheme.satisfies(version, range) === true,
      );
      const highest = inRange.reduce<Release | undefined>(
        (best, each) => (!best || this.#scheme.compare(each.version, best.version) > 0 ? each : best),
        undefined,
      );
      this.#highest.set(key, highest);
    }
    return this.#highest.get(key);
  }
}

// One action's share of a move: the move it needs, keyed by what that move changes, and the paths in it the move
// covers.
type Share = Omit<MoveFields, "items"> & {
  readonly make: MakeMove;
  readonly paths: string[][];
};
type MakeMove = (fields: MoveFields, scheme: VersionScheme, urgency: Urgency) => AnyMove;

const refresh = (paths: string[][]): Share => ({ key: "refresh", make: RefreshMove.of, paths });

const update = (name: string, from: Version | undefined, to: Version, paths: string[][]): Share => ({
  key: `update ${name}`,
  make: UpdateMove.of,
  name,
  ...(from && { from }),
  to,
  paths,
});

const override = ({ name, from }: RemediationAction, to: Version, paths: string[][]): Share => ({
  key: `override ${name}`,
  make: OverrideMove.of,
  name,
  from,
  to,
  paths,
});

// Its own move: to remove or replace it, or its own update when the walk could not tell; a nested package with no
// fix under it rides along.
const own = ({ name, from, to }: RemediationAction, paths: string[][]): Share => ({
  key: `own ${packageKey({ name, version: from })}`,
  make: OwnMove.of,
  name,
  from,
  ...(to && { to }),
  paths,
});

// The move that fixes `action` on one way in, from what npm's resolution of that way can do.
function moveFor(
  action: RemediationAction,
  to: Version,
  way: readonly Hop[],
  climbed: Climb,
  actions: readonly RemediationAction[],
): Share {
  const top = way[0] as Hop;
  const paths = [namesOf(way)];
  switch (climbed.kind) {
    case "unknown":
      return own(action, paths);
    case "refresh":
      return refresh(paths);
    case "update":
      return update(top.name, top.version, climbed.to, paths);
    case "none": {
      // No release of the direct dependency brings the fix: its own move when it has no fix either, else an override.
      const noFix = actions.find((other) => other.direct && other.name === top.name && !other.to);
      return noFix ? own(noFix, paths) : override(action, to, paths);
    }
    default:
      return unreachable(climbed);
  }
}

// The moves one action needs, in order.
function sharesOf(
  action: RemediationAction,
  actions: readonly RemediationAction[],
  climber: Climber,
  scheme: VersionScheme,
): Share[] {
  const { to, ways } = action;
  if (!to) return [own(action, ways.map(namesOf))];
  if (action.direct) return [update(action.name, action.from, to, [])];
  if (isRefresh(action, scheme)) return [refresh(ways.map(namesOf))];
  if (ways.length === 0) return [own(action, [])];
  return ways.map((way) => moveFor(action, to, way, climber.climb(way, to), actions));
}

// A move taking shape: the shares with one key, merged.
type Draft = Omit<Share, "paths" | "to"> & {
  to?: Version;
  readonly items: Map<RemediationAction, string[][]>;
};

// Adds a share to the draft of its key, in first-seen order: the highest target wins, and the paths add up.
function addShare(
  drafts: Map<string, Draft>,
  { paths, ...share }: Share,
  action: RemediationAction,
  scheme: VersionScheme,
): void {
  const known: Draft = drafts.get(share.key) ?? { ...share, items: new Map() };
  if (share.to && (!known.to || scheme.compare(share.to, known.to) > 0)) known.to = share.to;
  known.items.set(action, [...(known.items.get(action) ?? []), ...paths]);
  drafts.set(share.key, known);
}

// The move a draft makes, its items in rank order.
function moveOf(
  { make, items, ...fields }: Draft,
  rank: (action: RemediationAction) => number,
  scheme: VersionScheme,
  urgency: Urgency,
): AnyMove {
  const ranked = [...items]
    .sort(([a], [b]) => rank(a) - rank(b))
    .map(([action, paths]) => Object.freeze({ action, paths: Object.freeze(paths) }));
  return make({ ...fields, items: Object.freeze(ranked) }, scheme, urgency);
}

// The moves that fix the given actions, each in the rank order of its top action: for Fix first, Do now first, then
// This week; for Can wait, all of them Can wait. Moves are keyed by what they change, so updates of one direct
// dependency merge, the highest target winning.
export function planMoves(
  actions: readonly RemediationAction[],
  urgency: Urgency,
  releases: Releases,
  scheme: VersionScheme,
): AnyMove[] {
  const climber = new Climber(releases, scheme);
  const drafts = new Map<string, Draft>();
  for (const action of actions) {
    for (const share of sharesOf(action, actions, climber, scheme)) addShare(drafts, share, action, scheme);
  }
  const rank = (action: RemediationAction) => actions.indexOf(action);
  const order = (move: AnyMove) => (move.group === Group.DoNow ? 0 : actions.length) + rank(move.top);
  return [...drafts.values()].map((draft) => moveOf(draft, rank, scheme, urgency)).sort((a, b) => order(a) - order(b));
}
