import type { Advisory, Finding } from "./finding.ts";
import type { Version, VersionScheme } from "./version-scheme.ts";

export type UpgradeTarget = {
  readonly target: Version | undefined;
  readonly resolved: readonly Advisory[];
  readonly unfixed: readonly Advisory[]; // the advisories the target still affects, or all without a target
};

// Fixable: every range that contains the installed version, and a Finding always has one, ends before a
// fixed version.
function isFixable(finding: Finding, installed: Version, scheme: VersionScheme): boolean {
  return finding.ranges
    .filter((range) => range.contains(installed, scheme))
    .every((range) => range.fixed !== undefined);
}

function affects(finding: Finding, version: Version, scheme: VersionScheme): boolean {
  return finding.ranges.some((range) => range.contains(version, scheme));
}

// The findings of one installed package version. The target is the lowest fixed version above the
// installed one that no fixable advisory affects. Taking the highest fix instead can land on a version an
// advisory with a backported fix still affects.
export function upgradeTarget(installed: Version, findings: readonly Finding[], scheme: VersionScheme): UpgradeTarget {
  const fixable = findings.filter((finding) => isFixable(finding, installed, scheme));
  const candidates = findings
    .flatMap((finding) => finding.ranges.map((range) => range.fixed))
    .filter((fixed): fixed is Version => fixed !== undefined && scheme.compare(fixed, installed) > 0)
    .sort((a, b) => scheme.compare(a, b));
  const target = candidates.find((candidate) => !fixable.some((finding) => affects(finding, candidate, scheme)));
  const resolved: Advisory[] = [];
  const unfixed: Advisory[] = [];
  for (const finding of findings) {
    const stillAffected = target === undefined || affects(finding, target, scheme);
    (stillAffected ? unfixed : resolved).push(finding.advisory);
  }
  return { target, resolved, unfixed };
}
