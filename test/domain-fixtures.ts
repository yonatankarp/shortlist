// Named situations from the npm ecosystem, built with the builders in domain-support.ts. A test that describes one of
// them uses it; a test of a rule's edge cases builds its own minimal case. Each takes changes for a test that needs a
// variant. Each models one advisory of its package: its id, aliases, severity and ranges as OSV.dev publishes them, and
// the versions and dependency ranges as the npm registry lists them.
import { AffectedRange, type Finding } from "../src/domain/finding.ts";
import { Severity } from "../src/domain/severity.ts";
import { finding, type FindingSpec, fixedIn, malicious, v, way } from "./domain-support.ts";

// Packages that come in through a direct dependency, and what the registry lists for the packages on their ways.

// bson 1.0.9 comes in through mongodb 3.1.1 and mongodb-core 3.1.0, whose ~1.0.4 keeps it below its fix, 1.1.4.
export const bsonViaMongodb = (changes: FindingSpec = {}): Finding =>
  finding({
    name: "bson",
    version: "1.0.9",
    id: "GHSA-v8w9-2789-6hhr",
    cveAliases: ["CVE-2020-7610"],
    severity: Severity.Critical,
    direct: false,
    path: ["mongodb", "mongodb-core", "bson"],
    ways: [way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4")],
    wanted: ["~1.0.4"],
    ranges: fixedIn("1.1.4"),
    ...changes,
  });

// minimist 1.2.5 and its prototype pollution, through mkdirp 0.5.5 and rc 1.2.8, whose ranges already allow the fix.
export const minimistViaMkdirpAndRc = (changes: FindingSpec = {}): Finding =>
  finding({
    name: "minimist",
    version: "1.2.5",
    id: "GHSA-xvch-5gv4-984h",
    cveAliases: ["CVE-2021-44906"],
    severity: Severity.Critical,
    direct: false,
    ways: [way("mkdirp@0.5.5 ^0.5.5", "minimist@1.2.5 ^1.2.5"), way("rc@1.2.8 ^1.2.8", "minimist@1.2.5 ^1.2.0")],
    wanted: ["^1.2.5", "^1.2.0"],
    ranges: [AffectedRange.of({ fixed: v("0.2.4") }), AffectedRange.of({ introduced: v("1.0.0"), fixed: v("1.2.6") })],
    ...changes,
  });

// flatmap-stream 0.1.1, which event-stream 3.3.6 pulled in: the whole package is malicious, so no version is clean.
export const flatmapStreamViaEventStream = (changes: FindingSpec = {}): Finding =>
  malicious({
    name: "flatmap-stream",
    version: "0.1.1",
    id: "MAL-2025-20690",
    direct: false,
    ways: [way("event-stream@3.3.6 3.3.6", "flatmap-stream@0.1.1 ^0.1.0")],
    ...changes,
  });
