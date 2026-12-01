import { type Finding, packageKey } from "./finding.ts";
import { planChanges, registryNames, type Releases, Urgency } from "./change.ts";
import type { Dependency } from "./lockfile.ts";
import { RemediationAction, urgentSeverityOf } from "./remediation-action.ts";
import { ScanReport } from "./scan-report.ts";
import { severityRank } from "./severity.ts";
import type { Skipped } from "./skipped.ts";
import { upgradeTarget } from "./upgrade-target.ts";
import { compareText, type VersionScheme } from "./version-scheme.ts";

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
export function registryNamesOf(ranked: Ranked, scheme: VersionScheme, max: number): readonly string[] {
  return Object.freeze(neededNamesOf(ranked, scheme).slice(0, max));
}

// Every name the changes need, the urgent changes' first, each once.
function neededNamesOf({ fixFirst, canWait }: Ranked, scheme: VersionScheme): readonly string[] {
  return [...new Set([...registryNames(fixFirst, scheme), ...registryNames(canWait, scheme)])];
}

// The review of ranked actions: their changes, and what the scan checked and skipped. An empty `releases` means
// the registry couldn't be read, so every nested action a refresh does not fix is a package change. `maxRegistryNames`
// is the cap the registry was asked under: a change that names its package only because of it is counted.
export function reportOf(
  ranked: Ranked,
  packagesChecked: number,
  skipped: readonly Skipped[],
  scheme: VersionScheme,
  releases: Releases,
  maxRegistryNames: number,
): ScanReport {
  const { fixFirst, canWait } = ranked;
  const pastCap = Object.freeze(neededNamesOf(ranked, scheme).slice(maxRegistryNames));
  return ScanReport.of({
    fixFirst,
    canWait,
    changes: planChanges(fixFirst, Urgency.FixFirst, releases, scheme, pastCap),
    canWaitChanges: planChanges(canWait, Urgency.CanWait, releases, scheme, pastCap),
    packagesChecked,
    skipped,
    maxRegistryNames,
  });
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
