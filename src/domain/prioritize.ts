import { reportOf } from "./build-report.ts";
import type { Releases } from "./change.ts";
import { compareText } from "./compare-text.ts";
import { type Finding, packageKey } from "./finding.ts";
import type { Dependency } from "./lockfile.ts";
import { type Ranked, rankedOf } from "./ranked.ts";
import { MAX_REGISTRY_NAMES } from "./registry-names.ts";
import { RemediationAction } from "./remediation-action.ts";
import type { ScanReport } from "./scan-report.ts";
import { severityRank } from "./severity.ts";
import type { Skipped } from "./skipped.ts";
import { upgradeTarget } from "./upgrade-target.ts";
import type { VersionScheme } from "./version-scheme.ts";

// One installed package version and its findings, one per advisory.
type Group = { readonly dependency: Dependency; readonly findings: readonly Finding[] };

// The lockfile adapter already merged each name and version into one Dependency, so a group only collects
// its findings, keeping the first of each advisory.
function groupByInstalledVersion(findings: readonly Finding[]): Group[] {
  return [...Map.groupBy(findings, ({ dependency }) => packageKey(dependency)).values()].flatMap(groupOf);
}

// The group of findings of one installed version; none for no findings, which Map.groupBy never makes.
function groupOf(listed: readonly Finding[]): Group[] {
  const [first] = listed;
  return first ? [{ dependency: first.dependency, findings: firstOfEachAdvisory(listed) }] : [];
}

const firstOfEachAdvisory = (listed: readonly Finding[]): Finding[] =>
  [...Map.groupBy(listed, ({ advisory }) => advisory.id).values()].flatMap(([first]) => (first ? [first] : []));

function toAction({ dependency, findings }: Group, scheme: VersionScheme): RemediationAction {
  const { target, resolved, unfixed } = upgradeTarget(dependency.version, findings, scheme);
  return RemediationAction.of({ dependency, to: target, advisoriesResolved: resolved, unfixed });
}

type Comparator = (a: RemediationAction, b: RemediationAction, scheme: VersionScheme) => number;

const first =
  (has: (action: RemediationAction) => boolean): Comparator =>
  (a, b) =>
    Number(has(b)) - Number(has(a));

// Actions are sorted by the first comparator that tells them apart, so a new signal is one more entry.
// Severity comes before direct: the vulnerable code is just as present in an indirect dependency, so
// being indirect changes how to apply the fix, not the risk.
const RANKING: readonly Comparator[] = Object.freeze([
  first((action) => action.malicious),
  first((action) => action.exploited),
  (a, b) => severityRank(b.severity) - severityRank(a.severity),
  first((action) => !action.dev),
  first((action) => action.direct),
  first((action) => action.to !== undefined),
  (a, b) => compareText(a.name, b.name),
  (a, b, scheme) => scheme.compare(a.from, b.from),
]);

function byRank(scheme: VersionScheme): (a: RemediationAction, b: RemediationAction) => number {
  return (a, b) => {
    for (const comparator of RANKING) {
      const order = comparator(a, b, scheme);
      if (order !== 0) return order;
    }
    return 0;
  };
}

// Turns a scan's findings into its ranked actions. Pure: everything it needs is passed in.
export function rankActions(findings: readonly Finding[], scheme: VersionScheme): Ranked {
  return rankedOf(
    groupByInstalledVersion(findings)
      .map((group) => toAction(group, scheme))
      .sort(byRank(scheme)),
  );
}

// Ranks the findings and reviews them at once, for a caller that has the releases up front, under the default cap. An
// empty `releases` means the registry couldn't be read, as for reportOf.
export function prioritize(
  findings: readonly Finding[],
  packagesChecked: number,
  skipped: readonly Skipped[],
  scheme: VersionScheme,
  releases: Releases,
): ScanReport {
  return reportOf(rankActions(findings, scheme), packagesChecked, skipped, scheme, releases, MAX_REGISTRY_NAMES);
}
