import type { KnownExploited } from "./known-exploited.ts";
import type { Dependency } from "./lockfile.ts";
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

export type Advisory = {
  readonly id: string;
  readonly cveAliases: readonly string[];
  readonly cweIds: readonly string[]; // the weaknesses it names, as the source gives them
  readonly summary: string;
  readonly severity: Severity;
  readonly exploited: boolean;
  readonly malicious: boolean; // a malicious-package record, decided by the adapter from the source's own format
};

type AdvisoryMatchOf = Pick<AdvisoryMatch, "id" | "cveAliases" | "cweIds" | "summary" | "severity" | "malicious" | "ranges">;

// An advisory as its source lists it, with its ranges for one package. Whether it is exploited is the catalog's to say.
// AdvisoryMatch.of freezes it and copies of its lists.
export class AdvisoryMatch {
  readonly id: string;
  readonly cveAliases: readonly string[];
  readonly cweIds: readonly string[];
  readonly summary: string;
  readonly severity: Severity;
  readonly malicious: boolean;
  readonly ranges: readonly AffectedRange[];

  private constructor({ id, cveAliases, cweIds, summary, severity, malicious, ranges }: AdvisoryMatchOf) {
    this.id = id;
    this.cveAliases = Object.freeze([...cveAliases]);
    this.cweIds = Object.freeze([...cweIds]);
    this.summary = summary;
    this.severity = severity;
    this.malicious = malicious;
    this.ranges = Object.freeze([...ranges]);
  }

  static of(match: AdvisoryMatchOf): AdvisoryMatch {
    return Object.freeze(new AdvisoryMatch(match));
  }
}

// Where a range starts: at its introduced version, or, without one, at the first version.
export type RangeStart = { readonly introduced?: SemverVersion };

// A range ends before a fixed version, at a last affected version, or not at all; never at both.
export type RangeEnd =
  | { readonly fixed: SemverVersion; readonly lastAffected?: never }
  | { readonly lastAffected: SemverVersion; readonly fixed?: never }
  | { readonly fixed?: never; readonly lastAffected?: never };

type RangeBounds = RangeStart & RangeEnd;

// The versions of one package an advisory affects. AffectedRange.of freezes it.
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
    return Object.freeze(new AffectedRange(bounds));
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
// them always contains the installed version. It keeps copies of the advisory and ranges it is given, so a caller
// cannot change it afterwards; the Dependency is frozen already.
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
      dependency,
      { ...advisory, cveAliases: [...advisory.cveAliases], cweIds: [...advisory.cweIds] },
      [...ranges],
    );
  }

  // The finding of a matched advisory, exploited when one of its CVE aliases is in the catalog; none when no range of
  // it holds the installed version, which was checked and is not affected.
  static affecting(
    dependency: Dependency,
    { ranges, ...advisory }: AdvisoryMatch,
    exploited: KnownExploited,
    scheme: VersionScheme,
  ): Finding | undefined {
    if (!affects(ranges, dependency.version, scheme)) return undefined;
    const isExploited = advisory.cveAliases.some((cve) => exploited.has(cve));
    return Finding.of({ dependency, advisory: { ...advisory, exploited: isExploited }, ranges }, scheme);
  }
}
