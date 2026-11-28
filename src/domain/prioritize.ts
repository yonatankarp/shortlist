import type { Dependency, Finding } from "./finding.ts";
import { planMoves, type Releases } from "./move.ts";
import type { RemediationAction } from "./remediation-action.ts";
import { ScanReport, Verdict } from "./scan-report.ts";
import { mostSevere, Severity, severityRank } from "./severity.ts";
import type { Skipped } from "./skipped.ts";
import { upgradeTarget } from "./upgrade-target.ts";
import { compareText, type VersionScheme } from "./version-scheme.ts";

// One installed package version and its findings, one per advisory.
type Group = { readonly dependency: Dependency; readonly findings: readonly Finding[] };

// The lockfile adapter already merged each name and version into one Dependency, so a group only collects
// its findings, keeping the first of each advisory.
function groupByInstalledVersion(findings: readonly Finding[]): Group[] {
  const groups = Map.groupBy(findings, ({ dependency }) => `${dependency.name}@${dependency.version.value}`);
  return [...groups.values()].map((listed) => {
    const seen = new Set<string>();
    return {
      dependency: listed[0]!.dependency, // Map.groupBy makes no empty group
      findings: listed.filter(({ advisory }) => {
        if (seen.has(advisory.id)) return false;
        seen.add(advisory.id);
        return true;
      }),
    };
  });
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
    mayNeedCodeChanges: target !== undefined && scheme.isBreaking(dependency.version, target),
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

const isCriticalOrHigh = (severity: Severity) => severity === Severity.Critical || severity === Severity.High;

// Malicious and exploited stay urgent even when development only: development tools run in CI next to secrets.
function isFixFirst(action: RemediationAction): boolean {
  return action.malicious || action.exploited || (!action.dev && isCriticalOrHigh(action.severity));
}

function verdictOf(findings: readonly Finding[], fixFirst: readonly RemediationAction[]): Verdict {
  if (findings.length === 0) return Verdict.Clean;
  if (fixFirst.length === 0) return Verdict.NothingUrgent;
  if (fixFirst.some((action) => action.malicious || action.exploited || action.severity === Severity.Critical)) return Verdict.Critical;
  return Verdict.High;
}

// So the verdict is never read as hiding a critical advisory it set aside. A runtime critical is always in
// Fix first, so these are critical advisories in development-only packages.
function criticalWaiting(canWait: readonly RemediationAction[], verdict: Verdict): number {
  if (verdict === Verdict.Critical) return 0;
  const advisories = canWait.flatMap((action) => [...action.advisoriesResolved, ...action.unfixed]);
  return new Set(advisories.filter(({ severity }) => severity === Severity.Critical).map(({ id }) => id)).size;
}

// Turns a scan's findings into its review. Pure: everything it needs is passed in. Without the registry's releases,
// every nested action a refresh does not fix is its own move.
export function prioritize(findings: readonly Finding[], packagesChecked: number, skipped: readonly Skipped[], scheme: VersionScheme, releases: Releases = new Map()): ScanReport {
  const ranked = groupByInstalledVersion(findings)
    .map((group) => toAction(group, scheme))
    .sort(byRank(scheme));
  const fixFirst = ranked.filter(isFixFirst);
  const canWait = ranked.filter((action) => !isFixFirst(action));
  const verdict = verdictOf(findings, fixFirst);
  return ScanReport.of({
    verdict,
    criticalWaiting: criticalWaiting(canWait, verdict),
    fixFirst,
    canWait,
    moves: planMoves(fixFirst, releases, scheme),
    canWaitMoves: planMoves(canWait, releases, scheme, true),
    packagesChecked,
    advisoryCount: new Set(findings.map((finding) => finding.advisory.id)).size,
    skipped,
  });
}
