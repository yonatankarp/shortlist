// The findings, skipped items, model lines and registry releases the page's mock scenarios are built from.
import { AffectedRange, type Finding } from "../src/domain/finding.ts";
import type { Hop } from "../src/domain/lockfile.ts";
import { Severity } from "../src/domain/severity.ts";
import { type Skipped, skip, SkippedKind } from "../src/domain/skipped.ts";
import { finding, type FindingSpec, fixedIn, type RegistryListing, way } from "./domain-support.ts";

export const TYPICAL: readonly Finding[] = [
  finding({ name: "lodash", version: "4.17.20", summary: "Command injection in lodash", severity: Severity.High, exploited: true, ranges: fixedIn("4.17.21") }),
  finding({ name: "express", version: "4.17.1", summary: "Open redirect in express", severity: Severity.Critical, ranges: fixedIn("4.19.2") }),
  finding({ name: "qs", version: "6.5.2", summary: "Prototype pollution in qs", direct: false, ways: [way("express@4.17.1 ^4.17.1", "body-parser@1.19.0 1.19.0", "qs@6.5.2 6.5.2"), way("request@2.88.0 ^2.88.0", "qs@6.5.2 6.5.2"), way("superagent@3.8.3 ^3.8.3", "qs@6.5.2 6.5.2")], ranges: fixedIn("6.5.3") }),
  finding({ name: "ejs", version: "2.7.4", summary: "Template injection in ejs", ranges: fixedIn("3.1.7") }),
  finding({ name: "minimist", version: "1.2.5", summary: "Prototype pollution in minimist", severity: Severity.Critical, dev: true, ranges: fixedIn("1.2.6") }),
  finding({ name: "debug", version: "2.6.8", summary: "Regular expression denial of service in debug", severity: Severity.Moderate, ranges: fixedIn("2.6.9") }),
  finding({ name: "ms", version: "2.0.0", summary: "Inefficient regular expression in ms", severity: Severity.Low, direct: false, ways: [way("debug@2.6.8 ^2.6.8", "ms@2.0.0 2.0.0")], ranges: fixedIn("2.1.1") }),
  finding({ name: "mocha", version: "9.2.0", summary: "Denial of service in mocha", severity: Severity.High, dev: true, ranges: fixedIn("10.1.0") }),
];

// A model's rewording of the typical repository's plan, one line per line, grounded in its changes. It names a
// package only by its change's marker: [1] is lodash and [4] is ejs.
export const MODEL_LINES: readonly string[] = [
  "Today: update [1] to 4.17.21 first, because attackers are already using its flaw.",
  "Then the easy part: three updates drop in with no code changes.",
  "Plan time for [4], whose update to 3.1.7 crosses a major version.",
];

// The bulky repository: urgent runtime packages with high or critical issues first, then those that can wait, with
// moderate or low issues or used in development only.
export const BULKY_URGENT = 32;
export const BULKY_WAITING = 100;
const NAME_DIGITS = 3;

// Patterns that repeat down the bulky repository's packages, by each package's place in it.
const URGENT_SEVERITIES = [Severity.Critical, Severity.High, Severity.High, Severity.High];
const WAITING_SEVERITIES = [Severity.Moderate, Severity.Low, Severity.High];
const DEV_ONLY = [false, false, true]; // among those that can wait
const DIRECT = [true, false];
const FIXED_IN = ["2.0.0", "1.2.1", "1.2.1", "1.2.1", "1.2.1"];

const cycled = <T>(pattern: readonly T[], place: number): T => pattern[place % pattern.length] as T;

export const BULKY: readonly Finding[] = Array.from({ length: BULKY_URGENT + BULKY_WAITING }, (_, place) => {
  const urgent = place < BULKY_URGENT;
  const n = String(place + 1).padStart(NAME_DIGITS, "0");
  const name = `${urgent ? "server" : "tool"}-lib-${n}`;
  const direct = cycled(DIRECT, place);
  return finding({
    name,
    version: "1.2.0",
    summary: `Issue ${n}`,
    severity: cycled(urgent ? URGENT_SEVERITIES : WAITING_SEVERITIES, place),
    dev: !urgent && cycled(DEV_ONLY, place),
    direct,
    ways: direct ? [] : [way("app-core@1.0.0 ^1.0.0", `${name}@1.2.0 1.2.0`)],
    ranges: fixedIn(cycled(FIXED_IN, place)),
  });
});

export const SKIPPED: readonly Skipped[] = [
  skip(SkippedKind.Link, "local-utils"),
  skip(SkippedKind.Git, "forked-parser"),
  skip(SkippedKind.FileOrTarball, "vendored-widget"),
  skip(SkippedKind.InvalidVersion, "odd-version", "latest"),
  skip(SkippedKind.Withdrawn, "GHSA-wthd-rawn-0001"),
  skip(SkippedKind.NoReadableRange, "GHSA-nore-adab-0002"),
  skip(SkippedKind.RangeNotRead, "GHSA-rang-enot-0003"),
  skip(SkippedKind.NotFound, "GHSA-notf-ound-0004"),
];

// A nested package: its ways, the ranges its parents want it in, and the version that fixes it.
type Nested = FindingSpec & { readonly ways: Hop[][]; readonly wanted: string[]; readonly target: string };
const nested = ({ ways, target, ...spec }: Nested): Finding => finding({ direct: false, ways, ranges: fixedIn(target), ...spec });

// Shaped like a real Node app's scan: a malicious package a refresh removes along with others, a parent upgrade that
// folds into a direct update, an override, a package with no fix, and drop-ins and code changes in both groups.
const FSEVENTS = nested({ name: "fsevents", version: "1.2.9", id: "MAL-2023-462", summary: "Malicious code in fsevents", malicious: true, severity: Severity.Unrated, ways: [way("nodemon@1.19.4 ^1.19.1", "chokidar@2.1.8 ^2.1.5", "fsevents@1.2.9 ^1.2.7")], wanted: ["^1.2.7"], target: "1.2.11" });
export const REFRESHED: readonly Finding[] = ["minimist@1.2.5", "mixin-deep@1.3.1", "set-value@2.0.0", "kind-of@6.0.2", "ini@1.3.5"].map((at, index) => {
  const [name = "", version = ""] = at.split("@");
  const target = version.replace(/\d+$/, (patch) => String(Number(patch) + 1));
  return nested({ name, version, id: `GHSA-${name}`, summary: `Prototype pollution in ${name}`, cweIds: ["CWE-1321"], severity: index < 2 ? Severity.Critical : Severity.High, ways: [way("grunt@1.0.3 ^1.0.3", `${name}@${version} ^${version}`)], wanted: [`^${version}`], target });
});
export const BSON = nested({ name: "bson", version: "1.0.9", id: "GHSA-4jwp-vfvf-657p", summary: "Deserialization of Untrusted Data in bson", cweIds: ["CWE-502"], severity: Severity.Critical, ways: [way("mongodb@2.2.36 ^2.2.36", "mongodb-core@2.1.20 2.1.20", "bson@1.0.9 ~1.0.4")], wanted: ["~1.0.4"], target: "1.1.4" });
export const MONGODB = finding({ name: "mongodb", version: "2.2.36", id: "GHSA-mh5c-679w-hh4r", summary: "Denial of Service in mongodb", cweIds: ["CWE-248"], ranges: fixedIn("3.1.13") });
export const UNDERSCORE = finding({ name: "underscore", version: "1.9.1", id: "GHSA-cf4h-3jhx-xvhq", summary: "Arbitrary Code Execution in underscore", cweIds: ["CWE-94"], severity: Severity.Critical, ranges: fixedIn("1.13.8") });
const PATH_TO_REGEXP = nested({ name: "path-to-regexp", version: "0.1.7", id: "GHSA-9wv6-86v2-598j", summary: "path-to-regexp outputs backtracking regular expressions", cweIds: ["CWE-1333"], ways: [way("express@4.16.4 ^4.16.4", "path-to-regexp@0.1.7 0.1.7")], wanted: ["0.1.7"], target: "0.1.12" });
export const NCONF = nested({ name: "nconf", version: "0.10.0", id: "GHSA-cg8c-pxmv-w7cf", summary: "Prototype pollution in nconf", cweIds: ["CWE-1321"], ways: [way("forever@2.0.0 ^2.0.0", "nconf@0.10.0 ^0.10.0")], wanted: ["^0.10.0"], target: "0.11.4" });
const MARKED = finding({ name: "marked", version: "0.3.5", id: "GHSA-rrrm-qjm4-v8hf", summary: "Inefficient Regular Expression Complexity in marked", cweIds: ["CWE-400"], ranges: fixedIn("4.0.10") });
export const SWIG = finding({ name: "swig", version: "1.4.2", id: "GHSA-7mg4-w3w5-x5pc", summary: "Arbitrary local file read in swig", cweIds: ["CWE-22"], ranges: [AffectedRange.of({})] });
export const UGLIFY = nested({ name: "uglify-js", version: "2.4.24", id: "GHSA-34r7-q49f-h37c", summary: "Incorrect Handling of Non-Boolean Comparisons During Minification in uglify-js", ways: [way("swig@1.4.2 ^1.4.2", "uglify-js@2.4.24 ~2.4.10")], wanted: ["~2.4.10"], target: "2.6.0" });
const BODY_PARSER = finding({ name: "body-parser", version: "1.18.3", id: "GHSA-qwcr-r2fm-qrc7", summary: "body-parser vulnerable to denial of service when url encoding is enabled", cweIds: ["CWE-405"], ranges: fixedIn("1.20.3") });

// What the registry lists for the app's nested packages and their parents.
export const LISTING: RegistryListing = {
  mongodb: { "2.2.36": { "mongodb-core": "2.1.20" }, "3.1.3": { "mongodb-core": "3.1.2" }, "3.1.13": { "mongodb-core": "3.1.11" } },
  "mongodb-core": { "2.1.20": { bson: "~1.0.4" }, "3.1.2": { bson: "^1.1.0" }, "3.1.11": { bson: "^1.1.0" } },
  bson: { "1.0.9": {}, "1.1.4": {} },
  express: { "4.16.4": { "path-to-regexp": "0.1.7" }, "4.21.2": { "path-to-regexp": "0.1.12" } },
  "path-to-regexp": { "0.1.7": {}, "0.1.12": {} },
  forever: { "2.0.0": { nconf: "^0.10.0" }, "4.0.3": { nconf: "^0.10.0" } },
  nconf: { "0.10.0": {}, "0.11.4": {} },
  swig: { "1.4.2": { "uglify-js": "~2.4.10" } },
  "uglify-js": { "2.4.24": {}, "2.6.0": {} },
};

export const APP: readonly Finding[] = [FSEVENTS, ...REFRESHED, BSON, MONGODB, UNDERSCORE, PATH_TO_REGEXP, NCONF, MARKED, SWIG, UGLIFY, BODY_PARSER, ...TYPICAL.slice(4)];
