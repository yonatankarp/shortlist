// Builders shared by the presenter's tests: reports from findings, and nested findings by the names on their ways.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { type Release, Releases } from "../src/domain/change.ts";
import type { Finding, Hop } from "../src/domain/finding.ts";
import { prioritize } from "../src/domain/prioritize.ts";
import type { ScanReport } from "../src/domain/scan-report.ts";
import { finding, type FindingSpec, fixedIn, v } from "./domain-support.ts";

// The releases the registry lists, per package name.
export type ReleaseList = ReadonlyMap<string, readonly Release[]>;

export const reportOf = (findings: readonly Finding[], packagesChecked = 10, releases: ReleaseList = new Map()): ScanReport =>
  prioritize(findings, packagesChecked, [], npmVersionScheme, Releases.of(releases));

export const hop = (name: string, version: string, range: string): Hop => ({ name, version: v(version), range });

// A nested finding: each way by name, its parents at 1.0.0 under ^1.0.0, the package at `version` under the first
// wanted range.
export function nested(name: string, version: string, target: string, ways: string[][], wanted: string[], spec: FindingSpec = {}): Finding {
  const hopsOf = (names: string[]) => names.map((each, at) => (at === names.length - 1 ? hop(each, version, wanted[0] as string) : hop(each, "1.0.0", "^1.0.0")));
  return finding({ name, version, direct: false, ways: ways.map(hopsOf), wanted, ranges: fixedIn(target), ...spec });
}
