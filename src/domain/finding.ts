import type { Severity } from "./severity.ts";
import type { SemverVersion, VersionScheme } from "./version-scheme.ts";

export class InvalidFinding extends Error {}

// The one key for an installed package version: "name@version".
export const packageKey = ({ name, version }: { readonly name: string; readonly version: SemverVersion }): string =>
  `${name}@${version.value}`;

// One package on a way in: its name, its installed version (none for an entry the scan skipped) and the range its
// parent, or the project, declares for it.
export type Hop = {
  readonly name: string;
  readonly version: SemverVersion | undefined;
  readonly range: string | undefined;
};

// One installed package version, merged over every lockfile listing of it. `dev` is true only for
// development-only packages. `path` is the shortest chain of names from a direct dependency to it, empty
// when it is direct; `otherWays` counts the other direct dependencies it also comes in through. `ways` holds one
// way per direct dependency that reaches it, the shortest from it, empty when direct; `wanted` every range declared
// on an edge into any of its lockfile keys.
export type Dependency = {
  readonly name: string;
  readonly version: SemverVersion;
  readonly direct: boolean;
  readonly dev: boolean;
  readonly path: readonly string[];
  readonly otherWays: number;
  readonly ways: readonly (readonly Hop[])[];
  readonly wanted: readonly string[];
};

export type Advisory = {
  readonly id: string;
  readonly cveAliases: readonly string[];
  readonly cweIds: readonly string[]; // the weaknesses it names, as the source gives them
  readonly summary: string;
  readonly severity: Severity;
  readonly exploited: boolean;
  readonly malicious: boolean; // a malicious-package record, decided by the adapter from the source's own format
};

// An advisory as its source lists it, with its ranges for one package. Whether it is exploited is the catalog's to say.
export type AdvisoryMatch = Omit<Advisory, "exploited"> & { readonly ranges: readonly AffectedRange[] };

// A range ends before a fixed version, at a last affected version, or not at all; never at both.
type RangeBounds = { readonly introduced?: SemverVersion } & (
  | { readonly fixed: SemverVersion; readonly lastAffected?: never }
  | { readonly lastAffected: SemverVersion; readonly fixed?: never }
  | { readonly fixed?: never; readonly lastAffected?: never }
);

// The versions of one package an advisory affects.
export class AffectedRange {
  readonly introduced: SemverVersion | undefined; // affected; none means from the first version
  readonly fixed: SemverVersion | undefined; // the first version no longer affected
  readonly lastAffected: SemverVersion | undefined; // the last version still affected

  private constructor(bounds: RangeBounds) {
    this.introduced = bounds.introduced;
    this.fixed = bounds.fixed;
    this.lastAffected = bounds.lastAffected;
  }

  static of(bounds: RangeBounds): AffectedRange {
    return new AffectedRange(bounds);
  }

  contains(version: SemverVersion, scheme: VersionScheme): boolean {
    if (this.introduced && scheme.compare(version, this.introduced) < 0) return false;
    if (this.fixed) return scheme.compare(version, this.fixed) < 0;
    if (this.lastAffected) return scheme.compare(version, this.lastAffected) <= 0;
    return true;
  }
}

const affects = (ranges: readonly AffectedRange[], version: SemverVersion, scheme: VersionScheme): boolean =>
  ranges.some((range) => range.contains(version, scheme));

// An Advisory that affects a Dependency, with the advisory's affected ranges for that package. One of
// them always contains the installed version. It keeps copies of what it is given, so a caller cannot
// change it afterwards.
export class Finding {
  readonly dependency: Dependency;
  readonly advisory: Advisory;
  readonly ranges: readonly AffectedRange[];

  private constructor(dependency: Dependency, advisory: Advisory, ranges: readonly AffectedRange[]) {
    this.dependency = dependency;
    this.advisory = advisory;
    this.ranges = ranges;
  }

  // `scheme` orders the dependency's versions, so the ranges can be checked against the installed one.
  static of(
    { dependency, advisory, ranges }: Pick<Finding, "dependency" | "advisory" | "ranges">,
    scheme: VersionScheme,
  ): Finding {
    // A stray advisory would otherwise count as resolved or unfixed, and could set the verdict.
    if (!affects(ranges, dependency.version, scheme)) {
      throw new InvalidFinding(
        `${advisory.id} does not affect ${packageKey(dependency)}: none of its ranges contains that version.`,
      );
    }
    return new Finding(
      {
        ...dependency,
        path: [...dependency.path],
        ways: dependency.ways.map((way) => [...way]),
        wanted: [...dependency.wanted],
      },
      { ...advisory, cveAliases: [...advisory.cveAliases], cweIds: [...advisory.cweIds] },
      [...ranges],
    );
  }

  // The finding of a matched advisory, exploited when one of its CVE aliases is in the catalog; none when no range of
  // it holds the installed version, which was checked and is not affected.
  static affecting(
    dependency: Dependency,
    { ranges, ...advisory }: AdvisoryMatch,
    exploited: ReadonlySet<string>,
    scheme: VersionScheme,
  ): Finding | undefined {
    if (!affects(ranges, dependency.version, scheme)) return undefined;
    const isExploited = advisory.cveAliases.some((cve) => exploited.has(cve));
    return Finding.of({ dependency, advisory: { ...advisory, exploited: isExploited }, ranges }, scheme);
  }
}
