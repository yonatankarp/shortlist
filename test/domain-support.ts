// Builders shared by the domain tests. Outside src, so the architecture check does not take it for domain
// code: it imports the npm adapter.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { AffectedRange, Finding, type Hop } from "../src/domain/finding.ts";
import type { DependencyRanges, Change, Release, Releases } from "../src/domain/change.ts";
import { advisoriesOf, type RemediationAction } from "../src/domain/remediation-action.ts";
import { type Scan, STEPS } from "../src/domain/scan.ts";
import type { ScanReport } from "../src/domain/scan-report.ts";
import { Severity } from "../src/domain/severity.ts";
import { upgradeTarget } from "../src/domain/upgrade-target.ts";
import { type SemverVersion, VersionKind } from "../src/domain/version-scheme.ts";

// The domain tests write versions as npm writes them; text that is not one is a mistake in the test.
export function v(raw: string): SemverVersion {
  const version = npmVersionScheme.parse(raw);
  if (version.kind === VersionKind.Other) throw new Error(`${raw} is not a version.`);
  return version;
}

// The step a scan is at, by its index into the steps.
export const stepOf = ({ stepIndex }: Scan) => (stepIndex === undefined ? undefined : STEPS[stepIndex]);

// How many distinct advisories a report's actions hold: one affecting two installed versions counts once.
export const distinctAdvisories = ({ actions }: ScanReport): number =>
  new Set(actions.flatMap(advisoriesOf).map(({ id }) => id)).size;

// A package's published versions, each with the ranges it depends on: { "3.1.13": { "mongodb-core": "3.1.11" } }.
export type Published = Readonly<Record<string, DependencyRanges>>;
// What the registry lists, per package name: { mongodb: { "3.1.13": { "mongodb-core": "3.1.11" } } }.
export type RegistryListing = Readonly<Record<string, Published>>;

const releasesOf = (published: Published): Release[] =>
  Object.entries(published).map(([version, dependencies]) => ({ version: v(version), dependencies }));

// The releases a registry listing holds.
export const registry = (listing: RegistryListing): Releases =>
  new Map(Object.entries(listing).map(([name, published]) => [name, releasesOf(published)]));

// "name@version range" for each hop, from the direct dependency to the package.
export const way = (...hops: string[]): Hop[] =>
  hops.map((hop) => {
    const [at, range] = hop.split(" ");
    const [name, version] = (at as string).split("@");
    return { name: name as string, version: version === "-" ? undefined : v(version as string), range };
  });

// Every version below `version` is affected, and `version` fixes it.
export const fixedIn = (version: string): AffectedRange[] => [AffectedRange.of({ fixed: v(version) })];

export type FindingSpec = {
  name?: string;
  version?: string;
  id?: string;
  cveAliases?: string[];
  cweIds?: string[];
  summary?: string;
  severity?: Severity;
  exploited?: boolean;
  malicious?: boolean;
  direct?: boolean;
  dev?: boolean;
  path?: string[];
  otherWays?: number;
  ways?: Hop[][];
  wanted?: string[];
  ranges?: AffectedRange[];
};

// A high, non-exploited, non-malicious finding in a direct runtime dependency, fixed in 99.0.0, unless told otherwise.
export function finding({
  name = "pkg",
  version = "1.0.0",
  id = `GHSA-${name}-${version}`,
  cveAliases = [],
  cweIds = [],
  summary = id,
  severity = Severity.High,
  exploited = false,
  malicious = false,
  direct = true,
  dev = false,
  path = [],
  otherWays = 0,
  ways = [],
  wanted = [],
  ranges = fixedIn("99.0.0"),
}: FindingSpec = {}): Finding {
  return Finding.of(
    {
      dependency: { name, version: v(version), direct, dev, path, otherWays, ways, wanted },
      advisory: { id, cveAliases, cweIds, summary, severity, exploited, malicious },
      ranges,
    },
    npmVersionScheme,
  );
}

// A malicious-package advisory as OSV.dev publishes one: no severity, no fix. Its default id is made up.
export const malicious = (spec: FindingSpec = {}): Finding =>
  finding({ id: "MAL-0000-0001", severity: Severity.Unrated, malicious: true, ranges: [AffectedRange.of({})], ...spec });

// The action the ranking makes of one finding's package, so changes can be planned from findings without ranking them.
export function actionFor(found: Finding): RemediationAction {
  const { dependency, advisory } = found;
  const { target, resolved, unfixed } = upgradeTarget(dependency.version, [found], npmVersionScheme);
  return {
    name: dependency.name,
    from: dependency.version,
    to: target,
    direct: dependency.direct,
    dev: dependency.dev,
    severity: advisory.severity,
    exploited: advisory.exploited,
    malicious: advisory.malicious,
    advisoriesResolved: resolved,
    unfixed,
    path: dependency.path,
    otherWays: dependency.otherWays,
    ways: dependency.ways,
    wanted: dependency.wanted,
  };
}

// What a change touches and fixes, in a line: "update mongodb 2.2.36 → 3.1.13: mongodb, bson".
export const line = ({ kind, name, from, to, items }: Change) =>
  `${kind} ${name ?? ""} ${from?.value ?? "-"} → ${to?.value ?? "-"}: ${items.map(({ action }) => action.name).join(", ")}`.replace("  ", " ");
