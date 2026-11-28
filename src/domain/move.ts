import type { Hop } from "./finding.ts";
import type { RemediationAction } from "./remediation-action.ts";
import { Severity } from "./severity.ts";
import type { Version, VersionScheme } from "./version-scheme.ts";

// A version a package lists in the registry, with the ranges it depends on by name.
export type Release = { readonly version: Version; readonly dependencies: Readonly<Record<string, string>> };
// Every release per package name. A name left out could not be read.
export type Releases = ReadonlyMap<string, readonly Release[]>;

// What a move changes: package-lock.json alone, a direct dependency, an override of a nested package, or the
// package itself (to remove or replace it, or as its own update when the registry could not say more).
export const MoveKind = { Refresh: "refresh", Update: "update", Override: "override", Own: "own" } as const;
export type MoveKind = (typeof MoveKind)[keyof typeof MoveKind];

export const Difficulty = { Remove: "remove", DropIn: "drop-in", CodeChanges: "may need code changes", NoFix: "no fix yet" } as const;
export type Difficulty = (typeof Difficulty)[keyof typeof Difficulty];

export const Group = { DoNow: "do now", ThisWeek: "this week", CanWait: "can wait" } as const;
export type Group = (typeof Group)[keyof typeof Group];

// An action a move fixes, with the paths in it covers; none for a direct package.
export type MoveItem = { readonly action: RemediationAction; readonly paths: readonly (readonly string[])[] };

type Draft = { kind: MoveKind; name?: string; from?: Version; to?: Version; items: Map<RemediationAction, string[][]> };

// What the customer changes to fix one or more Fix first actions. Immutable; made only by planMoves.
export class Move {
  readonly kind: MoveKind;
  readonly name: string | undefined; // the package it changes; none for a refresh
  readonly from: Version | undefined;
  readonly to: Version | undefined;
  readonly items: readonly MoveItem[]; // in rank order
  readonly difficulty: Difficulty;
  readonly group: Group;

  private constructor(draft: Draft, items: readonly MoveItem[], scheme: VersionScheme, waiting: boolean) {
    this.kind = draft.kind;
    this.name = draft.name;
    this.from = draft.from;
    this.to = draft.to;
    this.items = items;
    this.difficulty = difficultyOf(this, scheme);
    const { malicious, exploited, severity } = this.top;
    const now = malicious || exploited || severity === Severity.Critical || this.difficulty === Difficulty.DropIn;
    this.group = waiting ? Group.CanWait : now ? Group.DoNow : Group.ThisWeek;
    Object.freeze(this);
  }

  static of(draft: Draft, rank: (action: RemediationAction) => number, scheme: VersionScheme, waiting = false): Move {
    const items = [...draft.items].sort(([a], [b]) => rank(a) - rank(b)).map(([action, paths]) => Object.freeze({ action, paths: Object.freeze(paths) }));
    return new Move(draft, Object.freeze(items), scheme, waiting);
  }

  // Its highest-ranked action, which sets its risk.
  get top(): RemediationAction {
    return (this.items[0] as MoveItem).action; // a move always fixes something
  }
}

function difficultyOf({ kind, from, to, items }: Move, scheme: VersionScheme): Difficulty {
  if (items.some(({ action }) => action.malicious)) return Difficulty.Remove;
  if (kind === MoveKind.Refresh) return Difficulty.DropIn;
  if (!to) return Difficulty.NoFix;
  const froms = kind === MoveKind.Update && from ? [from] : items.map(({ action }) => action.from);
  return froms.some((installed) => scheme.isBreaking(installed, to)) ? Difficulty.CodeChanges : Difficulty.DropIn;
}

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

  // "refresh" when the range its parent declares already admits `target`. Otherwise the first stable release of the
  // way's direct dependency, from its installed version up, that brings at least `target` or no longer pulls the
  // package in: "refresh" when it is the installed one, "none" when no release does, undefined when the walk cannot tell.
  // A release it cannot tell for is passed over: a later one that surely brings the fix is still the right advice.
  climb(way: readonly Hop[], target: Version): Version | "refresh" | "none" | undefined {
    const scheme = this.#scheme;
    const last = way.at(-1)?.range;
    if (last !== undefined && scheme.satisfies(target, last) === true) return "refresh";
    const [top] = way;
    const listed = top && this.#releases.get(top.name);
    // A hop the lockfile does not let it check, a skipped entry or a range it cannot read, stops the walk.
    if (!top?.version || !listed || !way.every(({ version, range }) => version && range !== undefined && scheme.satisfies(version, range) !== undefined)) return undefined;
    const installed = top.version;
    const candidates = listed.filter(({ version }) => scheme.stable(version) && scheme.compare(version, installed) >= 0).sort((a, b) => scheme.compare(a.version, b.version));
    let unsure = false;
    for (const release of candidates) {
      const fixed = this.#brings(release, way, target);
      if (fixed) return scheme.compare(release.version, installed) === 0 ? "refresh" : release.version;
      unsure ||= fixed === undefined;
    }
    return unsure ? undefined : "none";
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
      const inRange = (this.#releases.get(name) ?? []).filter(({ version }) => this.#scheme.satisfies(version, range) === true);
      this.#highest.set(key, inRange.reduce<Release | undefined>((best, each) => (!best || this.#scheme.compare(each.version, best.version) > 0 ? each : best), undefined));
    }
    return this.#highest.get(key);
  }
}

// The moves that fix the given actions, each in the rank order of its top action: for Fix first, Do now first, then
// This week; for Can wait (`waiting`), all of them Can wait. Moves are keyed by what they change, so updates of one
// direct dependency merge, the highest target winning.
export function planMoves(fixFirst: readonly RemediationAction[], releases: Releases, scheme: VersionScheme, waiting = false): Move[] {
  const drafts = new Map<string, Draft>();
  const add = (key: string, draft: Omit<Draft, "items">, action: RemediationAction, paths: string[][]) => {
    const known = drafts.get(key) ?? { ...draft, items: new Map() };
    if (draft.to && (!known.to || scheme.compare(draft.to, known.to) > 0)) known.to = draft.to;
    known.items.set(action, [...(known.items.get(action) ?? []), ...paths]);
    drafts.set(key, known);
  };
  // Its own move: to remove or replace it, or its own update when the walk could not tell; a nested package with no
  // fix under it rides along.
  const own = (owner: RemediationAction, action: RemediationAction, paths: string[][]) =>
    add(`own ${owner.name}@${owner.from.value}`, { kind: MoveKind.Own, name: owner.name, from: owner.from, ...(owner.to && { to: owner.to }) }, action, paths);
  const climber = new Climber(releases, scheme);

  for (const action of fixFirst) {
    const { to, ways } = action;
    const allPaths = ways.map(namesOf);
    if (!to) own(action, action, allPaths);
    else if (action.direct) add(`update ${action.name}`, { kind: MoveKind.Update, name: action.name, from: action.from, to }, action, []);
    else if (isRefresh(action, scheme)) add("refresh", { kind: MoveKind.Refresh }, action, allPaths);
    else {
      if (ways.length === 0) own(action, action, []);
      for (const way of ways) {
        const climbed = climber.climb(way, to);
        const top = way[0] as Hop;
        const paths = [namesOf(way)];
        const noFix = fixFirst.find((other) => other.direct && other.name === top.name && !other.to);
        if (climbed === undefined) own(action, action, paths); // the walk cannot tell for this way
        else if (climbed === "refresh") add("refresh", { kind: MoveKind.Refresh }, action, paths);
        else if (climbed === "none" && noFix) own(noFix, action, paths);
        else if (climbed === "none") add(`override ${action.name}`, { kind: MoveKind.Override, name: action.name, from: action.from, to }, action, paths);
        else add(`update ${top.name}`, { kind: MoveKind.Update, name: top.name, ...(top.version && { from: top.version }), to: climbed }, action, paths);
      }
    }
  }
  const rank = (action: RemediationAction) => fixFirst.indexOf(action);
  const order = (move: Move) => (move.group === Group.DoNow ? 0 : fixFirst.length) + rank(move.top);
  return [...drafts.values()].map((draft) => Move.of(draft, rank, scheme, waiting)).sort((a, b) => order(a) - order(b));
}
