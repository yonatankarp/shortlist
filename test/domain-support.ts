// Builders shared by the domain tests. Outside src, so the architecture check does not take it for domain
// code: it imports the npm adapter.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { AffectedRange, Finding } from "../src/domain/finding.ts";
import { type AnyChange, type Change, Urgency } from "../src/domain/change.ts";
import { planChanges } from "../src/domain/plan-changes.ts";
import { reportOf } from "../src/domain/build-report.ts";
import { rankActions } from "../src/domain/prioritize.ts";
import { MAX_REGISTRY_NAMES } from "../src/domain/registry-names.ts";
import { type DependencyRanges, type Release, Releases } from "../src/domain/release.ts";
import { Dependency, type Hop, LockfileContents, type Way } from "../src/domain/lockfile.ts";
import { distinctAdvisoriesOf, RemediationAction } from "../src/domain/remediation-action.ts";
import type { ScanReport } from "../src/domain/scan-report.ts";
import type { Skipped } from "../src/domain/skipped.ts";
import { Severity } from "../src/domain/severity.ts";
import { upgradeTarget } from "../src/domain/upgrade-target.ts";
import { type SemverVersion, VersionKind } from "../src/domain/version-scheme.ts";

// The domain tests write versions as npm writes them; text that is not one is a mistake in the test.
export function v(raw: string): SemverVersion {
  const version = npmVersionScheme.parse(raw);
  if (version.kind === VersionKind.Other) throw new Error(`${raw} is not a version.`);
  return version;
}

// A scan's report from its findings, ranked and reviewed the way the scan runner does, under the default registry cap.
export const reportFrom = (findings: readonly Finding[], packagesChecked: number, skipped: readonly Skipped[], releases: Releases): ScanReport =>
  reportOf(rankActions(findings, npmVersionScheme), packagesChecked, skipped, npmVersionScheme, releases, MAX_REGISTRY_NAMES);

// How many distinct advisories a report's actions hold: one affecting two installed versions counts once.
export const distinctAdvisories = ({ actions }: ScanReport): number => distinctAdvisoriesOf(actions).length;

// A package's published versions, each with the ranges it depends on: { "3.1.13": { "mongodb-core": "3.1.11" } }.
export type Published = Readonly<Record<string, DependencyRanges>>;
// What the registry lists, per package name: { mongodb: { "3.1.13": { "mongodb-core": "3.1.11" } } }.
export type RegistryListing = Readonly<Record<string, Published>>;

const releasesOf = (published: Published): Release[] =>
  Object.entries(published).map(([version, dependencies]) => ({ version: v(version), dependencies }));

// The releases a registry listing holds.
export const registry = (listing: RegistryListing): Releases =>
  Releases.of(new Map(Object.entries(listing).map(([name, published]) => [name, releasesOf(published)])));

// "name@version range" for each hop, from the direct dependency to the package.
export const way = (...hops: string[]): Hop[] =>
  hops.map((hop) => {
    const [at, range] = hop.split(" ");
    const [name, version] = (at as string).split("@");
    return { name: name as string, version: version === "-" ? undefined : v(version as string), range };
  });

// Every version below `version` is affected, and `version` fixes it.
export const fixedIn = (version: string): AffectedRange[] => [AffectedRange.of({ fixed: v(version) })];

// A range's bounds as text, so a test compares ranges as plain data; a bound it does not have is undefined.
export type RangeText = { readonly introduced: string | undefined; readonly fixed: string | undefined; readonly lastAffected: string | undefined };

export const rangesOf = (ranges: readonly AffectedRange[]): RangeText[] =>
  ranges.map(({ introduced, fixed, lastAffected }) => ({ introduced: introduced?.value, fixed: fixed?.value, lastAffected: lastAffected?.value }));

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
  ways = [],
  wanted = [],
  ranges = fixedIn("99.0.0"),
}: FindingSpec = {}): Finding {
  return Finding.of(
    {
      dependency: Dependency.of({ name, version: v(version), direct, dev, ways, wanted }),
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
  const { dependency } = found;
  const { target, resolved, unfixed } = upgradeTarget(dependency.version, [found], npmVersionScheme);
  return RemediationAction.of({ dependency, to: target, advisoriesResolved: resolved, unfixed });
}

// The Fix first changes the planner makes for findings given in rank order, one action each. Which list a finding is
// on, and the rank order itself, are the ranking's rules.
export const changesOf = (findings: readonly Finding[], releases: Releases = Releases.none()): AnyChange[] =>
  planChanges(findings.map(actionFor), Urgency.FixFirst, releases, npmVersionScheme);

// What a change touches and fixes, in a line: "update mongodb 2.2.36 → 3.1.13: mongodb, bson".
export const line = ({ kind, name, from, to, items }: Change) =>
  `${kind} ${name ?? ""} ${from?.value ?? "-"} → ${to?.value ?? "-"}: ${items.map(({ action }) => action.name).join(", ")}`.replace("  ", " ");

// What a test says of a dependency beyond its name and version: direct and runtime unless told otherwise.
export type DependencySpec = {
  readonly direct?: boolean;
  readonly dev?: boolean;
  readonly ways?: readonly Way[];
  readonly wanted?: readonly string[];
};

// A dependency at a version, with no ways in and no declared ranges unless told otherwise.
export function dependency(name: string, version: string, { direct = true, dev = false, ways = [], wanted = [] }: DependencySpec = {}): Dependency {
  return Dependency.of({ name, version: v(version), direct, dev, ways, wanted });
}

// A lockfile that holds these dependencies and skipped nothing.
export function lockfile(...dependencies: Dependency[]): LockfileContents {
  return LockfileContents.of({ dependencies, skipped: [] });
}
