import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { actionFor, finding, fixedIn, line, malicious, v, way } from "../../test/domain-support.ts";
import {
  bsonViaMongodb,
  flatmapStreamViaEventStream,
  minimistViaMkdirpAndRc,
} from "../../test/domain-fixtures.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import {
  type AnyChange,
  Difficulty,
  Group,
  ChangeKind,
  planChanges,
  registryNames,
  type Releases,
  Urgency,
} from "./change.ts";
import { Severity } from "./severity.ts";

// The changes for findings given in rank order, one action each. Which list a finding is on, and the rank order itself,
// are the ranking's rules: prioritize.test.ts checks them.
const changesOf = (findings: Finding[], releases: Releases = new Map()) =>
  planChanges(findings.map(actionFor), Urgency.FixFirst, releases, npmVersionScheme);
const waitingOf = (findings: Finding[], releases: Releases = new Map()) =>
  planChanges(findings.map(actionFor), Urgency.CanWait, releases, npmVersionScheme);

const BSON = bsonViaMongodb();

describe("Requirement: Fix first actions become changes", () => {
  test("Scenario: Refresh", () => {
    const minimist = minimistViaMkdirpAndRc();
    const [change] = changesOf([minimist]);
    assert.equal(line(change!), "refresh - → -: minimist");
    assert.deepEqual(change!.items[0]!.paths, [["mkdirp", "minimist"], ["rc", "minimist"]]);
    assert.equal(change!.difficulty, Difficulty.DropIn);
    assert.deepEqual(registryNames([actionFor(minimist)], npmVersionScheme), []);
  });

  test("a direct package is its own update", () => {
    const changes = changesOf([finding({ name: "underscore", version: "1.9.1", severity: Severity.Critical, ranges: fixedIn("1.13.8") })]);
    assert.deepEqual(changes.map(line), ["update underscore 1.9.1 → 1.13.8: underscore"]);
    assert.equal(changes[0]?.difficulty, Difficulty.DropIn);
  });

  test("Scenario: No fix", () => {
    const changes = changesOf([finding({ name: "swig", version: "1.4.2", ranges: [AffectedRange.of({})] })]);
    assert.deepEqual(changes.map(line), ["package swig 1.4.2 → -: swig"]);
    assert.equal(changes[0]?.difficulty, Difficulty.NoFix);
  });

  test("a malicious package with no clean version is a package change, to remove", () => {
    const changes = changesOf([flatmapStreamViaEventStream()]);
    assert.deepEqual(changes.map(line), ["package flatmap-stream 0.1.1 → -: flatmap-stream"]);
    assert.equal(changes[0]?.difficulty, Difficulty.Remove);
  });
});

describe("Requirement: An indirect action climbs its ways", () => {
  test("the registry is asked only for the names on the ways of actions a refresh does not fix", () => {
    const refreshable = finding({ name: "ms", direct: false, ways: [way("debug@2.6.9 ^2.6.0", "ms@1.0.0 ^1.0.0")], wanted: ["^1.0.0"], ranges: fixedIn("1.0.1") });
    const fixFirst = [BSON, refreshable, finding({ name: "direct-one" })].map(actionFor);
    assert.deepEqual(registryNames(fixFirst, npmVersionScheme).sort(), ["bson", "mongodb", "mongodb-core"]);
  });

  test("Scenario: Registry unavailable", () => {
    const changes = changesOf([BSON]);
    assert.deepEqual(changes.map(line), ["package bson 1.0.9 → 1.1.4: bson"]);
    assert.deepEqual(changes[0]?.items[0]?.paths, [["mongodb", "mongodb-core", "bson"]]);
  });
});

describe("Requirement: Each change has a difficulty", () => {
  test("Scenario: Malicious refresh", () => {
    const fsevents = malicious({ name: "fsevents", version: "1.2.9", direct: false, ways: [way("nodemon@1.19.4 ^1.19.0", "chokidar@2.1.8 ^2.1.8", "fsevents@1.2.9 ^1.2.7")], wanted: ["^1.2.7"], ranges: [AffectedRange.of({ fixed: v("1.2.11") })] });
    const changes = changesOf([fsevents]);
    assert.deepEqual(changes.map(line), ["refresh - → -: fsevents"]);
    assert.equal(changes[0]?.difficulty, Difficulty.Remove);
  });

  test("an update within npm's compatible line is a drop-in, and one from 0.x to the next minor may need code changes", () => {
    assert.equal(changesOf([finding({ name: "a", version: "1.2.0", ranges: fixedIn("1.9.0") })])[0]?.difficulty, Difficulty.DropIn);
    assert.equal(changesOf([finding({ name: "a", version: "0.3.5", ranges: fixedIn("0.4.0") })])[0]?.difficulty, Difficulty.CodeChanges);
  });
});

describe("Requirement: Changes are grouped into Do now and This week", () => {
  test("Scenario: High with code changes waits a week", () => {
    const changes = changesOf([
      finding({ name: "major-high", version: "1.0.0", ranges: fixedIn("2.0.0") }),
      finding({ name: "minor-high", version: "1.0.0", ranges: fixedIn("1.1.0") }),
    ]);
    assert.deepEqual(
      changes.map(({ name, group }) => `${name} ${group}`),
      ["minor-high do now", "major-high this week"],
    );
  });

  test("malicious, exploited and critical changes are done now, whatever their difficulty, in rank order", () => {
    const changes = changesOf([
      malicious({ name: "bad", version: "1.0.0" }),
      finding({ name: "exploited-major", version: "1.0.0", severity: Severity.Low, exploited: true, ranges: fixedIn("2.0.0") }),
      finding({ name: "critical-major", version: "1.0.0", severity: Severity.Critical, ranges: fixedIn("2.0.0") }),
      finding({ name: "high-drop-in", version: "1.0.0", ranges: fixedIn("1.0.1") }),
    ]);
    assert.deepEqual(
      changes.map(({ name, group }) => `${name} ${group}`),
      ["bad do now", "exploited-major do now", "critical-major do now", "high-drop-in do now"],
    );
  });
});

describe("Requirement: Can wait counts updates too", () => {
  test("can-wait actions become changes of their own, grouped can wait, in rank order", () => {
    const refreshable = (name: string) =>
      finding({ name, version: "1.2.0", severity: Severity.Moderate, direct: false, ways: [way("grunt@1.0.0 ^1.0.0", `${name}@1.2.0 ^1.2.0`)], wanted: ["^1.2.0"], ranges: fixedIn("1.2.1") });
    const waiting = waitingOf([refreshable("ini"), refreshable("kind-of"), finding({ name: "debug", version: "2.6.8", severity: Severity.Low, ranges: fixedIn("2.6.9") })]);
    assert.deepEqual(waiting.map(line), ["refresh - → -: ini, kind-of", "update debug 2.6.8 → 2.6.9: debug"]);
    assert.deepEqual(waiting.map(({ group }) => group), [Group.CanWait, Group.CanWait]);
  });
});

describe("the kinds of change are a closed set", () => {
  test("a switch over a change that leaves out a kind does not compile", () => {
    // Typecheck proves this one: the directive fails the build if the left-out kind ever stops being an error.
    const word = (change: AnyChange): string => {
      switch (change.kind) {
        case ChangeKind.Refresh:
        case ChangeKind.Update:
        case ChangeKind.Override:
          return change.kind;
        default: {
          // @ts-expect-error: a Package change reaches the default, so it is not `never`
          const missed: never = change;
          return `no case for ${(missed as AnyChange).kind}`;
        }
      }
    };
    assert.equal(word(changesOf([BSON])[0] as AnyChange), "no case for package");
  });
});
