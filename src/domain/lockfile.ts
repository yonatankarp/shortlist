import { type Dependency, type Hop, packageKey } from "./finding.ts";
import type { Skipped } from "./skipped.ts";
import { compareText, type SemverVersion } from "./version-scheme.ts";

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

type WayOrder = (a: Way, b: Way) => number;

// Lexicographic over the names, as a walk takes them.
function byNames(a: Way, b: Way): number {
  for (const [at, hop] of a.entries()) {
    const order = compareText(hop.name, b[at]?.name ?? "");
    if (order !== 0) return order;
  }
  return 0;
}

// Ways are ordered by the first rule that tells them apart: the shorter first, then on a tie the first by name.
const WAY_ORDER: readonly WayOrder[] = [(a, b) => a.length - b.length, byNames];

const compareWays: WayOrder = (a, b) => WAY_ORDER.reduce((order, rule) => order || rule(a, b), 0);

// The first of the ways in way order, the first given on a full tie; none when there are none.
export const shortestWay = (ways: readonly Way[]): Way | undefined => ways.toSorted(compareWays)[0];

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

  // Its Path is its shortest way in, and the others count as other ways.
  get dependency(): Dependency {
    const { name, version, direct, dev, waysIn, wanted } = this;
    const path = Object.freeze(shortestWay(waysIn)?.map((hop) => hop.name) ?? []);
    return Object.freeze({ name, version, direct, dev, path, otherWays: Math.max(0, waysIn.length - 1), ways: waysIn, wanted });
  }
}
