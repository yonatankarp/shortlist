// Builders shared by the presenter's tests: reports from findings, nested findings by the names on their ways, and
// bson under mongodb, whose fix only a mongodb release brings.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { type DependencyRanges, type Release, Releases } from "../src/domain/change.ts";
import type { Finding, Hop } from "../src/domain/finding.ts";
import { prioritize } from "../src/domain/prioritize.ts";
import type { ScanReport } from "../src/domain/scan-report.ts";
import { Severity } from "../src/domain/severity.ts";
import { finding, type FindingSpec, fixedIn, v } from "./domain-support.ts";

// The releases the registry lists, per package name.
export type ReleaseList = ReadonlyMap<string, readonly Release[]>;

export const reportOf = (findings: readonly Finding[], packagesChecked = 10, releases: ReleaseList = new Map()): ScanReport =>
  prioritize(findings, packagesChecked, [], npmVersionScheme, Releases.of(releases));

export const hop = (name: string, version: string, range: string): Hop => ({ name, version: v(version), range });

export const release = (version: string, dependencies: DependencyRanges = {}): Release => ({ version: v(version), dependencies });

// A nested finding: each way by name, its parents at 1.0.0 under ^1.0.0, the package at `version` under the first
// wanted range.
export function nested(name: string, version: string, target: string, ways: string[][], wanted: string[], spec: FindingSpec = {}): Finding {
  const hopsOf = (names: string[]) => names.map((each, at) => (at === names.length - 1 ? hop(each, version, wanted[0] as string) : hop(each, "1.0.0", "^1.0.0")));
  return finding({ name, version, direct: false, ways: ways.map(hopsOf), wanted, ranges: fixedIn(target), ...spec });
}

// bson comes in through mongodb → mongodb-core; only mongodb 3.1.3 and later bring a fixed one.
export const bsonUnderMongodb = (spec: FindingSpec = {}): Finding =>
  finding({
    name: "bson",
    version: "1.0.9",
    id: "GHSA-bson",
    summary: "Deserialization of Untrusted Data in bson",
    cweIds: ["CWE-502"],
    severity: Severity.Critical,
    direct: false,
    ways: [[hop("mongodb", "2.2.36", "^2.2.0"), hop("mongodb-core", "2.1.20", "2.1.20"), hop("bson", "1.0.9", "~1.0.4")]],
    wanted: ["~1.0.4"],
    ranges: fixedIn("1.1.4"),
    ...spec,
  });

export const MONGODB = finding({ name: "mongodb", version: "2.2.36", id: "GHSA-mongodb", summary: "Denial of Service in mongodb", cweIds: ["CWE-248"], ranges: fixedIn("3.1.13") });

export const MONGODB_RELEASES: ReleaseList = new Map([
  ["mongodb", [release("2.2.36", { "mongodb-core": "2.1.20" }), release("3.1.3", { "mongodb-core": "3.1.2" })]],
  ["mongodb-core", [release("2.1.20", { bson: "~1.0.4" }), release("3.1.2", { bson: "^1.1.0" })]],
  ["bson", [release("1.0.9"), release("1.1.4")]],
]);
