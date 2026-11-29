import { type Dependency, type Finding, packageKey } from "./finding.ts";
import { planChanges, registryNames, type Releases, Urgency } from "./change.ts";
import { type RemediationAction, urgentSeverityOf } from "./remediation-action.ts";
import { ScanReport } from "./scan-report.ts";
import { mostSevere, severityRank } from "./severity.ts";
import type { Skipped } from "./skipped.ts";
import { upgradeTarget } from "./upgrade-target.ts";
import { compareText, type VersionScheme } from "./version-scheme.ts";

// One installed package version and its findings, one per advisory.
type Group = { readonly dependency: Dependency; readonly findings: readonly Finding[] };

// The lockfile adapter already merged each name and version into one Dependency, so a group only collects
// its findings, keeping the first of each advisory.
function groupByInstalledVersion(findings: readonly Finding[]): Group[] {
  const groups = Map.groupBy(findings, ({ dependency }) => packageKey(dependency));
  return [...groups.values()].map((listed) => ({
    dependency: listed[0]!.dependency, // Map.groupBy makes no empty group
    findings: [...Map.groupBy(listed, ({ advisory }) => advisory.id).values()].map(([first]) => first!),
  }));
}

function toAction({ dependency, findings }: Group, scheme: VersionScheme): RemediationAction {
  const { target, resolved, unfixed } = upgradeTarget(dependency.version, findings, scheme);
  return {
    name: dependency.name,
    from: dependency.version,
    to: target,
    direct: dependency.direct,
    dev: dependency.dev,
    severity: mostSevere(findings.map((finding) => finding.advisory.severity)),
    exploited: findings.some((finding) => finding.advisory.exploited),
    malicious: findings.some((finding) => finding.advisory.malicious),
    advisoriesResolved: resolved,
    unfixed,
    path: dependency.path,
    otherWays: dependency.otherWays,
    ways: dependency.ways,
    wanted: dependency.wanted,
  };
}

type Comparator = (a: RemediationAction, b: RemediationAction, scheme: VersionScheme) => number;

const first =
  (has: (action: RemediationAction) => boolean): Comparator =>
  (a, b) =>
    Number(has(b)) - Number(has(a));

// Actions are sorted by the first comparator that tells them apart, so a new signal is one more entry.
// Severity comes before direct: the vulnerable code is just as present in an indirect dependency, so
// being indirect changes how to apply the fix, not the risk.
const RANKING: readonly Comparator[] = [
  first((action) => action.malicious),
  first((action) => action.exploited),
  (a, b) => severityRank(b.severity) - severityRank(a.severity),
  first((action) => !action.dev),
  first((action) => action.direct),
  first((action) => action.to !== undefined),
  (a, b) => compareText(a.name, b.name),
  (a, b, scheme) => scheme.compare(a.from, b.from),
];

function byRank(scheme: VersionScheme): (a: RemediationAction, b: RemediationAction) => number {
  return (a, b) => {
    for (const comparator of RANKING) {
      const order = comparator(a, b, scheme);
      if (order !== 0) return order;
    }
    return 0;
  };
}

const isFixFirst = (action: RemediationAction): boolean => urgentSeverityOf(action) !== undefined;

// A scan's actions, each list in rank order.
export type Ranked = {
  readonly fixFirst: readonly RemediationAction[];
  readonly canWait: readonly RemediationAction[];
};

// Turns a scan's findings into its ranked actions. Pure: everything it needs is passed in.
export function rankActions(findings: readonly Finding[], scheme: VersionScheme): Ranked {
  const ranked = groupByInstalledVersion(findings)
    .map((group) => toAction(group, scheme))
    .sort(byRank(scheme));
  return { fixFirst: ranked.filter(isFixFirst), canWait: ranked.filter((action) => !isFixFirst(action)) };
}

// A scan asks the registry for at most this many names unless the server is set otherwise.
export const MAX_REGISTRY_NAMES = 150;

// The names a scan asks the registry for, at most `max`: those the urgent changes need first, then the can-wait
// changes'. A package whose names fall past the cap is its own change.
export function registryNamesOf({ fixFirst, canWait }: Ranked, scheme: VersionScheme, max: number): readonly string[] {
  const needed = new Set([...registryNames(fixFirst, scheme), ...registryNames(canWait, scheme)]);
  return Object.freeze([...needed].slice(0, max));
}

// The review of ranked actions: their changes, and what the scan checked and skipped. An empty `releases` means
// the registry couldn't be read, so every nested action a refresh does not fix is a package change.
export function reportOf(
  { fixFirst, canWait }: Ranked,
  packagesChecked: number,
  skipped: readonly Skipped[],
  scheme: VersionScheme,
  releases: Releases,
): ScanReport {
  return ScanReport.of({
    fixFirst,
    canWait,
    changes: planChanges(fixFirst, Urgency.FixFirst, releases, scheme),
    canWaitChanges: planChanges(canWait, Urgency.CanWait, releases, scheme),
    packagesChecked,
    skipped,
  });
}

// Ranks the findings and reviews them at once, for a caller that has the releases up front. An empty `releases`
// means the registry couldn't be read, as for reportOf.
export function prioritize(
  findings: readonly Finding[],
  packagesChecked: number,
  skipped: readonly Skipped[],
  scheme: VersionScheme,
  releases: Releases,
): ScanReport {
  return reportOf(rankActions(findings, scheme), packagesChecked, skipped, scheme, releases);
}
