// Named situations from the npm ecosystem, built with the builders in domain-support.ts. A test that describes one of
// them uses it; a test of a rule's edge cases builds its own minimal case. Each takes a variant for a test that needs
// one. Each models one advisory of its package: its id, aliases, severity and ranges as OSV.dev publishes them, and
// the versions and dependency ranges as the npm registry lists them.
import { AffectedRange, type Finding } from "../src/domain/finding.ts";
import { Severity } from "../src/domain/severity.ts";
import { finding, type FindingSpec, fixedIn, malicious, type RegistryListing, v, way } from "./domain-support.ts";

// Packages that come in through a direct dependency, and what the registry lists for the packages on their ways.

// bson 1.0.9 comes in through mongodb 3.1.1 and mongodb-core 3.1.0, whose ~1.0.4 keeps it below its fix, 1.1.4.
export const bsonViaMongodb = (variant: FindingSpec = {}): Finding =>
  finding({
    name: "bson",
    version: "1.0.9",
    id: "GHSA-v8w9-2789-6hhr",
    cveAliases: ["CVE-2020-7610"],
    severity: Severity.Critical,
    direct: false,
    ways: [way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4")],
    wanted: ["~1.0.4"],
    ranges: fixedIn("1.1.4"),
    ...variant,
  });

// mongodb's releases: 3.1.3 is the first whose mongodb-core, 3.1.2, allows bson 1.1.4.
export const MONGODB_RELEASES = {
  mongodb: {
    "3.1.0": { "mongodb-core": "3.1.0" },
    "3.1.1": { "mongodb-core": "3.1.0" },
    "3.1.2": { "mongodb-core": "3.1.1" },
    "3.1.3": { "mongodb-core": "3.1.2" },
    "3.1.13": { "mongodb-core": "3.1.11" },
  },
  "mongodb-core": { "3.1.0": { bson: "~1.0.4" }, "3.1.1": { bson: "~1.0.4" }, "3.1.2": { bson: "^1.1.0" }, "3.1.11": { bson: "^1.1.0" } },
  bson: { "1.0.4": {}, "1.0.9": {}, "1.1.0": {}, "1.1.4": {}, "1.1.6": {}, "2.0.0": {} },
} satisfies RegistryListing;

// tough-cookie 2.4.3 and its prototype pollution, through request 2.88.0; request's last release asks for ~2.5.0, so the
// fix, 4.1.3, needs an override.
export const toughCookieViaRequest = (variant: FindingSpec = {}): Finding =>
  finding({
    name: "tough-cookie",
    version: "2.4.3",
    id: "GHSA-72xf-g2v4-qvf3",
    cveAliases: ["CVE-2023-26136"],
    severity: Severity.Moderate,
    direct: false,
    ways: [way("request@2.88.0 ^2.88.0", "tough-cookie@2.4.3 ~2.4.3")],
    wanted: ["~2.4.3"],
    ranges: fixedIn("4.1.3"),
    ...variant,
  });

// request's releases from 2.88.0 to its last, 2.88.2, none of which allows tough-cookie 4.1.3.
export const REQUEST_RELEASES = {
  request: { "2.88.0": { "tough-cookie": "~2.4.3" }, "2.88.2": { "tough-cookie": "~2.5.0" } },
  "tough-cookie": { "2.4.3": {}, "2.5.0": {}, "4.1.3": {} },
} satisfies RegistryListing;

// minimist 1.2.5 and its prototype pollution, through mkdirp 0.5.5 and rc 1.2.8, whose ranges already allow the fix.
export const minimistViaMkdirpAndRc = (variant: FindingSpec = {}): Finding =>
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
    ...variant,
  });

// flatmap-stream 0.1.1, which event-stream 3.3.6 pulled in: the whole package is malicious, so no version is clean.
export const flatmapStreamViaEventStream = (variant: FindingSpec = {}): Finding =>
  malicious({
    name: "flatmap-stream",
    version: "0.1.1",
    id: "MAL-2025-20690",
    direct: false,
    ways: [way("event-stream@3.3.6 3.3.6", "flatmap-stream@0.1.1 ^0.1.0")],
    ...variant,
  });

// qs 6.5.2, moderate, comes in through express 4.0.0, which pins it, so only an express release can bring 6.5.3, its fix.
export const qsViaExpress = (variant: FindingSpec = {}): Finding =>
  finding({
    name: "qs",
    version: "6.5.2",
    severity: Severity.Moderate,
    direct: false,
    ways: [way("express@4.0.0 ^4.0.0", "qs@6.5.2 6.5.2")],
    wanted: ["6.5.2"],
    ranges: fixedIn("6.5.3"),
    ...variant,
  });

// Direct dependencies with a well-known advisory.

// lodash 4.17.15 and its command injection through template, fixed in 4.17.21: a drop-in update.
export const lodashCommandInjection = (variant: FindingSpec = {}): Finding =>
  finding({
    name: "lodash",
    version: "4.17.15",
    id: "GHSA-35jh-r3h4-6jhm",
    cveAliases: ["CVE-2021-23337"],
    severity: Severity.High,
    ranges: fixedIn("4.17.21"),
    ...variant,
  });

// ejs 1.0.0 and its template injection through outputFunctionName, fixed in 3.1.7: an update across majors.
export const ejsTemplateInjection = (variant: FindingSpec = {}): Finding =>
  finding({
    name: "ejs",
    version: "1.0.0",
    id: "GHSA-phwq-j96m-2c2q",
    cveAliases: ["CVE-2022-29078"],
    severity: Severity.Critical,
    ranges: fixedIn("3.1.7"),
    ...variant,
  });
