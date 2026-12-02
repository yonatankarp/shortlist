import type { Skipped } from "./skipped.ts";
import { compareText } from "./compare-text.ts";
import type { SemverVersion } from "./version-scheme.ts";

// An installed package version, by its name and version.
type PackageVersion = { readonly name: string; readonly version: SemverVersion };

// The one key for an installed package version: "name@version".
export const packageKey = ({ name, version }: PackageVersion): string => `${name}@${version.value}`;

// One package on a way in: its name, its installed version (none for an entry the scan skipped) and the range its
// parent, or the project, declares for it.
export type Hop = {
  readonly name: string;
  readonly version: SemverVersion | undefined;
  readonly range: string | undefined;
};

type LockfileContentsOf = { readonly dependencies: readonly Dependency[]; readonly skipped: readonly Skipped[] };

// What a lockfile holds: one Dependency per installed name and version, merged over its listings, and the entries not
// checked. LockfileContents.of freezes it and copies of its lists.
export class LockfileContents {
  readonly dependencies: readonly Dependency[];
  readonly skipped: readonly Skipped[];

  private constructor({ dependencies, skipped }: LockfileContentsOf) {
    this.dependencies = Object.freeze([...dependencies]);
    this.skipped = Object.freeze([...skipped]);
  }

  static of(contents: LockfileContentsOf): LockfileContents {
    return Object.freeze(new LockfileContents(contents));
  }

  // Each name and version once: the count does not lean on the reader having merged them.
  get packagesChecked(): number {
    return new Set(this.dependencies.map(packageKey)).size;
  }
}

// A way in: the hops from a direct dependency to a package.
export type Way = readonly Hop[];

// A path: the names on a way in, from the direct dependency to the package.
export type Path = readonly string[];

export const pathOf = (way: Way): Path => way.map(({ name }) => name);

type PathOrder = (a: Path, b: Path) => number;

// Lexicographic over the names, as a walk takes them.
function byNames(a: Path, b: Path): number {
  for (const [at, name] of a.entries()) {
    const order = compareText(name, b[at] ?? "");
    if (order !== 0) return order;
  }
  return 0;
}

// Paths, and so ways, are ordered by the first rule that tells them apart: the shorter first, then on a tie the first
// by name.
const PATH_ORDER: readonly PathOrder[] = Object.freeze([(a: Path, b: Path) => a.length - b.length, byNames]);

export const comparePaths: PathOrder = (a, b) => PATH_ORDER.reduce((order, rule) => order || rule(a, b), 0);

// The first of the ways in path order, the first given on a full tie; none when there are none.
export const shortestWay = (ways: readonly Way[]): Way | undefined =>
  ways.toSorted((a, b) => comparePaths(pathOf(a), pathOf(b)))[0];

type ListingOf = Pick<Listing, "direct" | "dev" | "wanted">;

// One lockfile listing of an installed version: whether a direct listing resolves to it, whether it is development
// only, and the ranges declared on edges into it. Listing.of freezes it and a copy of its ranges.
export class Listing {
  readonly direct: boolean;
  readonly dev: boolean;
  readonly wanted: readonly string[];

  private constructor({ direct, dev, wanted }: ListingOf) {
    this.direct = direct;
    this.dev = dev;
    this.wanted = Object.freeze([...wanted]);
  }

  static of(listing: ListingOf): Listing {
    return Object.freeze(new Listing(listing));
  }
}

type DependencyOf = Pick<Dependency, "name" | "version" | "direct" | "dev" | "ways" | "wanted">;

// One installed package version, merged over every lockfile listing of it. `dev` is true only for development-only
// packages. `ways` holds one way per direct dependency that reaches it, the shortest from it, empty when direct;
// `wanted` every range declared on an edge into any of its lockfile keys. Its Path and other ways follow from its ways.
// Dependency.of freezes it and copies of its lists, down to each way.
export class Dependency {
  readonly name: string;
  readonly version: SemverVersion;
  readonly direct: boolean;
  readonly dev: boolean;
  readonly ways: readonly Way[];
  readonly wanted: readonly string[];

  private constructor({ name, version, direct, dev, ways, wanted }: DependencyOf) {
    this.name = name;
    this.version = version;
    this.direct = direct;
    this.dev = dev;
    this.ways = Object.freeze(ways.map((way) => Object.freeze([...way])));
    this.wanted = Object.freeze([...wanted]);
  }

  static of(dependency: DependencyOf): Dependency {
    return Object.freeze(new Dependency(dependency));
  }

  // The names on its shortest way in, from the direct dependency to it; empty when direct.
  get path(): readonly string[] {
    const shortest = shortestWay(this.ways);
    return Object.freeze(shortest ? pathOf(shortest) : []);
  }

  // The other direct dependencies it also comes in through.
  get otherWays(): number {
    return Math.max(0, this.ways.length - 1);
  }
}

type InstalledVersionOf = Pick<InstalledVersion, "name" | "version" | "listings" | "ways">;

// One installed name and version as a lockfile format reads it: each listing of it, and its shortest way in from each
// direct dependency that reaches any of them. InstalledVersion.of freezes it and copies of its lists.
export class InstalledVersion {
  readonly name: string;
  readonly version: SemverVersion;
  readonly listings: readonly Listing[];
  readonly ways: readonly Way[];

  private constructor({ name, version, listings, ways }: InstalledVersionOf) {
    this.name = name;
    this.version = version;
    this.listings = Object.freeze([...listings]);
    this.ways = Object.freeze([...ways]);
  }

  static of(installed: InstalledVersionOf): InstalledVersion {
    return Object.freeze(new InstalledVersion(installed));
  }

  get direct(): boolean {
    return this.listings.some((listing) => listing.direct);
  }

  get dev(): boolean {
    return this.listings.every((listing) => listing.dev);
  }

  // Every declared range once.
  get wanted(): readonly string[] {
    return Object.freeze([...new Set(this.listings.flatMap((listing) => listing.wanted))]);
  }

  // A direct one has no ways in.
  get waysIn(): readonly Way[] {
    return this.direct ? Object.freeze([]) : this.ways;
  }

  get dependency(): Dependency {
    const { name, version, direct, dev, waysIn, wanted } = this;
    return Dependency.of({ name, version, direct, dev, ways: waysIn, wanted });
  }
}
