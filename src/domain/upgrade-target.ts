import type { Advisory, Finding } from "./finding.ts";
import type { SemverVersion, VersionScheme } from "./version-scheme.ts";

export type UpgradeTarget = {
  readonly target: SemverVersion | undefined;
  readonly resolved: readonly Advisory[];
  readonly unfixed: readonly Advisory[]; // the advisories the target still affects, or all without a target
};

// Fixable: every range that contains the installed version, and a Finding always has one, ends before a
// fixed version.
function isFixable(finding: Finding, installed: SemverVersion, scheme: VersionScheme): boolean {
  return finding.ranges
    .filter((range) => range.contains(installed, scheme))
    .every((range) => range.fixed !== undefined);
}

function affects(finding: Finding, version: SemverVersion, scheme: VersionScheme): boolean {
  return finding.ranges.some((range) => range.contains(version, scheme));
}

// The findings of one installed package version. The target is the lowest fixed version above the
// installed one that no fixable advisory affects. Taking the highest fix instead can land on a version an
// advisory with a backported fix still affects.
export function upgradeTarget(
  installed: SemverVersion,
  findings: readonly Finding[],
  scheme: VersionScheme,
): UpgradeTarget {
  const fixable = findings.filter((finding) => isFixable(finding, installed, scheme));
  const candidates = findings
    .flatMap((finding) => finding.ranges.map((range) => range.fixed))
    .filter((fixed): fixed is SemverVersion => fixed !== undefined && scheme.compare(fixed, installed) > 0)
    .sort((a, b) => scheme.compare(a, b));
  const target = candidates.find((candidate) => !fixable.some((finding) => affects(finding, candidate, scheme)));
  const stillAffected = (finding: Finding): boolean => target === undefined || affects(finding, target, scheme);
  const advisoriesOf = (list: readonly Finding[]) => list.map(({ advisory }) => advisory);
  return {
    target,
    resolved: advisoriesOf(findings.filter((finding) => !stillAffected(finding))),
    unfixed: advisoriesOf(findings.filter(stillAffected)),
  };
}
