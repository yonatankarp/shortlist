import type { Release, Releases } from "./release.ts";
import type { Hop } from "./lockfile.ts";
import { InRange, type SemverVersion, type VersionScheme } from "./version-scheme.ts";

// Where a walk up a way ends: see Climber.climb.
export const ClimbKind = { Refresh: "refresh", Update: "update", None: "none", Unknown: "unknown", PastCap: "past cap" } as const;
export type ClimbKind = (typeof ClimbKind)[keyof typeof ClimbKind];

// One answer per kind of climb, with what it holds, so a caller that acts on a climb does not compile until it answers
// a new kind.
export type ClimbCases<T> = {
  readonly [ClimbKind.Refresh]: () => T;
  readonly [ClimbKind.Update]: (top: Hop, to: SemverVersion) => T;
  readonly [ClimbKind.None]: (top: Hop) => T;
  readonly [ClimbKind.Unknown]: () => T;
  readonly [ClimbKind.PastCap]: () => T;
};

// Like a sealed class, as Change is: one final class per kind, and AnyClimb is every one of them. Made only by
// Climber.climb, and frozen by each final class's `of`, since UpdateClimb and NoneClimb add fields after this
// constructor. Each kind picks its own case with what it holds.
abstract class Climb<K extends ClimbKind = ClimbKind> {
  readonly kind: K;

  protected constructor(kind: K) {
    this.kind = kind;
  }

  abstract match<T>(cases: ClimbCases<T>): T;
}

// The way refreshes: its ranges already admit the fix, or the installed release of its direct dependency brings it.
class RefreshClimb extends Climb<typeof ClimbKind.Refresh> {
  private constructor() {
    super(ClimbKind.Refresh);
  }

  static of(): RefreshClimb {
    return Object.freeze(new RefreshClimb());
  }

  match<T>(cases: ClimbCases<T>): T {
    return cases[ClimbKind.Refresh]();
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

  match<T>(cases: ClimbCases<T>): T {
    return cases[ClimbKind.Update](this.top, this.to);
  }
}

// No release of the way's direct dependency, `top`, brings the fix.
class NoneClimb extends Climb<typeof ClimbKind.None> {
  readonly top: Hop;

  private constructor(top: Hop) {
    super(ClimbKind.None);
    this.top = top;
  }

  static of(top: Hop): NoneClimb {
    return Object.freeze(new NoneClimb(top));
  }

  match<T>(cases: ClimbCases<T>): T {
    return cases[ClimbKind.None](this.top);
  }
}

// The walk cannot tell.
class UnknownClimb extends Climb<typeof ClimbKind.Unknown> {
  private constructor() {
    super(ClimbKind.Unknown);
  }

  static of(): UnknownClimb {
    return Object.freeze(new UnknownClimb());
  }

  match<T>(cases: ClimbCases<T>): T {
    return cases[ClimbKind.Unknown]();
  }
}

// The walk cannot tell only because it needed a name the registry was not asked for, past the cap.
class PastCapClimb extends Climb<typeof ClimbKind.PastCap> {
  private constructor() {
    super(ClimbKind.PastCap);
  }

  static of(): PastCapClimb {
    return Object.freeze(new PastCapClimb());
  }

  match<T>(cases: ClimbCases<T>): T {
    return cases[ClimbKind.PastCap]();
  }
}

// Every kind of climb.
export type AnyClimb = RefreshClimb | UpdateClimb | NoneClimb | UnknownClimb | PastCapClimb;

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
export class Climber {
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
