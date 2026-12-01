import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { actionFor, finding, fixedIn, line, registry, way } from "../../test/domain-support.ts";
import {
  bsonViaMongodb,
  flatmapStreamViaEventStream,
  minimistViaMkdirpAndRc,
  MONGODB_RELEASES,
  REQUEST_RELEASES,
  toughCookieViaRequest,
} from "../../test/domain-fixtures.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import { Difficulty, Group, Urgency, Releases } from "./change.ts";
import { planChanges } from "./plan-changes.ts";
import { Severity } from "./severity.ts";

// The changes for findings given in rank order, one action each. Which list a finding is on, and the rank order itself,
// are the ranking's rules: prioritize.test.ts checks them.
const changesOf = (findings: Finding[], releases: Releases = Releases.none()) =>
  planChanges(findings.map(actionFor), Urgency.FixFirst, releases, npmVersionScheme);
const waitingOf = (findings: Finding[], releases: Releases = Releases.none()) =>
  planChanges(findings.map(actionFor), Urgency.CanWait, releases, npmVersionScheme);

const BSON = bsonViaMongodb();

describe("Requirement: Fix first actions become changes", () => {
  test("Scenario: Refresh", () => {
    const minimist = minimistViaMkdirpAndRc();
    const [change] = changesOf([minimist]);
    assert.equal(line(change!), "refresh - → -: minimist");
    assert.deepEqual(change!.items[0]!.paths, [["mkdirp", "minimist"], ["rc", "minimist"]]);
    assert.equal(change!.difficulty, Difficulty.DropIn);
  });

  test("a package with no fix is its own change, with no fix yet", () => {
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
  test("Scenario: Parent upgrade", () => {
    const changes = changesOf([BSON], registry(MONGODB_RELEASES));
    assert.deepEqual(changes.map(line), ["update mongodb 3.1.1 → 3.1.3: bson"]);
    assert.deepEqual(changes[0]?.items[0]?.paths, [["mongodb", "mongodb-core", "bson"]]);
    assert.equal(changes[0]?.difficulty, Difficulty.DropIn);
  });

  test("a way that re-resolves to a fixed version at the installed release is a refresh for that way", () => {
    const qs = finding({
      name: "qs",
      version: "6.5.2",
      direct: false,
      ways: [way("express@4.16.4 ^4.16.0", "body-parser@1.18.3 1.18.3", "qs@6.5.2 6.5.2")],
      wanted: ["6.5.2", "~6.5.0"], // another parent pins it, so the lockfile alone does not settle it
      ranges: fixedIn("6.5.3"),
    });
    const releases = registry({ express: { "4.16.4": { "body-parser": "^1.18.3" } }, "body-parser": { "1.18.3": { qs: "6.5.2" }, "1.18.4": { qs: "~6.5.2" } }, qs: { "6.5.2": {}, "6.5.3": {} } });
    assert.deepEqual(changesOf([qs], releases).map(line), ["refresh - → -: qs"]);
  });

  test("a release that no longer pulls the package in fixes it", () => {
    const releases = registry({ ...MONGODB_RELEASES, mongodb: { "3.1.1": { "mongodb-core": "3.1.0" }, "3.1.2": {} } });
    assert.deepEqual(changesOf([BSON], releases).map(line), ["update mongodb 3.1.1 → 3.1.2: bson"]);
  });

  test("Scenario: Override fallback", () => {
    const [change] = changesOf([toughCookieViaRequest()], registry(REQUEST_RELEASES));
    assert.equal(line(change!), "override tough-cookie 2.4.3 → 4.1.3: tough-cookie");
    assert.deepEqual(change!.items[0]!.paths, [["request", "tough-cookie"]], "the path names the direct dependency that has no fix yet");
    assert.equal(change!.difficulty, Difficulty.CodeChanges);
  });

  test("an override under a direct package with no fix at all folds into its Replace change", () => {
    const swig = finding({ name: "swig", version: "1.4.2", id: "GHSA-swig", ranges: [AffectedRange.of({})] });
    const uglify = finding({ name: "uglify-js", version: "2.4.24", direct: false, ways: [way("swig@1.4.2 ^1.4.2", "uglify-js@2.4.24 ~2.4.10")], wanted: ["~2.4.10"], ranges: fixedIn("2.6.0") });
    const releases = registry({ swig: { "1.4.2": { "uglify-js": "~2.4.10" } }, "uglify-js": { "2.4.24": {}, "2.6.0": {} } });
    assert.deepEqual(changesOf([swig, uglify], releases).map(line), ["package swig 1.4.2 → -: swig, uglify-js"]);
  });

  test("with no answer from the registry, the package is its own change", () => {
    const changes = changesOf([BSON]);
    assert.deepEqual(changes.map(line), ["package bson 1.0.9 → 1.1.4: bson"]);
    assert.deepEqual(changes[0]?.items[0]?.paths, [["mongodb", "mongodb-core", "bson"]]);
  });

  test("a range the walk cannot read, a skipped entry on the way, or a name the registry left out makes that way a package change", () => {
    const cases = [
      way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 npm:mongodb-core@3.1.0", "bson@1.0.9 ~1.0.4"),
      way("mongodb@- github:org/mongodb", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4"),
    ];
    for (const ways of cases) {
      const bson = bsonViaMongodb({ ways: [ways] });
      assert.deepEqual(changesOf([bson], registry(MONGODB_RELEASES)).map(line), ["package bson 1.0.9 → 1.1.4: bson"]);
    }
    const { "mongodb-core": _, ...withoutCore } = MONGODB_RELEASES;
    assert.deepEqual(changesOf([BSON], registry(withoutCore)).map(line), ["package bson 1.0.9 → 1.1.4: bson"]);
  });

  test("a way whose last range admits the target is a refresh for that way, even when the walk could not climb it", () => {
    const minimist = finding({
      name: "minimist",
      version: "1.2.0",
      direct: false,
      ways: [way("cypress@3.3.1 ^3.3.1", "minimist@1.2.0 1.2.0"), way("grunt-if@- https://example.com/grunt-if.tgz", "meow@3.7.0 ^3.3.0", "minimist@1.2.0 ^1.1.3")],
      wanted: ["1.2.0", "^1.1.3"],
      ranges: fixedIn("1.2.6"),
    });
    const releases = registry({ cypress: { "3.3.1": { minimist: "1.2.0" }, "4.12.0": { minimist: "^1.2.5" } }, minimist: { "1.2.0": {}, "1.2.6": {} } });
    assert.deepEqual(changesOf([minimist], releases).map(line), ["refresh - → -: minimist", "update cypress 3.3.1 → 4.12.0: minimist"]);
  });

  test("a release the walk cannot tell for is passed over for a later one that surely brings the fix", () => {
    const passedOver = registry({ ...MONGODB_RELEASES, mongodb: { ...MONGODB_RELEASES.mongodb, "3.1.2": { "mongodb-core": "github:org/mongodb-core" } } });
    assert.deepEqual(changesOf([BSON], passedOver).map(line), ["update mongodb 3.1.1 → 3.1.3: bson"]);
    const onlyUnknown = registry({ ...MONGODB_RELEASES, mongodb: { "3.1.1": { "mongodb-core": "3.1.0" }, "3.1.13": { "mongodb-core": "github:org/mongodb-core" } } });
    assert.deepEqual(changesOf([BSON], onlyUnknown).map(line), ["package bson 1.0.9 → 1.1.4: bson"], "no release surely fixes it, and one might: the walk cannot say none");
  });

  test("with no stable release from the installed one up, no release brings the fix, so the package is overridden", () => {
    const older = registry({ ...MONGODB_RELEASES, mongodb: { "3.1.0": { "mongodb-core": "3.1.0" }, "4.0.0-beta.1": {} } });
    assert.deepEqual(changesOf([BSON], older).map(line), ["override bson 1.0.9 → 1.1.4: bson"]);
  });

  test("a release whose last parent no longer depends on the package fixes it", () => {
    const dropped = registry({ ...MONGODB_RELEASES, "mongodb-core": { ...MONGODB_RELEASES["mongodb-core"], "3.1.1": {} } });
    assert.deepEqual(changesOf([BSON], dropped).map(line), ["update mongodb 3.1.1 → 3.1.2: bson"]);
  });

  test("a way of one hop, or a hop with no declared range, is a package change", () => {
    const cases = [way("bson@1.0.9 ~1.0.4"), way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0", "bson@1.0.9 ~1.0.4")];
    for (const ways of cases) {
      const bson = bsonViaMongodb({ ways: [ways] });
      assert.deepEqual(changesOf([bson], registry(MONGODB_RELEASES)).map(line), ["package bson 1.0.9 → 1.1.4: bson"]);
    }
  });

  test("a way the walk cannot tell for is a package change, and its other ways still climb", () => {
    const bson = bsonViaMongodb({
      ways: [way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4"), way("vendored@- file:vendor/vendored.tgz", "bson@1.0.9 ~1.0.4")],
    });
    const changes = changesOf([bson], registry(MONGODB_RELEASES));
    assert.deepEqual(changes.map(line), ["update mongodb 3.1.1 → 3.1.3: bson", "package bson 1.0.9 → 1.1.4: bson"]);
    assert.deepEqual(changes[1]?.items[0]?.paths, [["vendored", "bson"]]);
  });
});

describe("Requirement: Changes merge by what they touch", () => {
  test("Scenario: Folding", () => {
    const mongodb = finding({ name: "mongodb", version: "3.1.1", severity: Severity.High, ranges: fixedIn("3.1.13") });
    const changes = changesOf([BSON, mongodb], registry(MONGODB_RELEASES));
    assert.deepEqual(changes.map(line), ["update mongodb 3.1.1 → 3.1.13: bson, mongodb"]);
  });

  test("updates of the same direct dependency merge into one change with the highest target", () => {
    const debug = finding({ name: "debug", version: "2.2.0", direct: false, ways: [way("mocha@3.5.3 ^3.0.0", "debug@2.2.0 2.2.0")], wanted: ["2.2.0"], ranges: fixedIn("2.6.9") });
    const ms = finding({ name: "ms", version: "0.7.1", direct: false, ways: [way("mocha@3.5.3 ^3.0.0", "debug@2.2.0 2.2.0", "ms@0.7.1 0.7.1")], wanted: ["0.7.1"], ranges: fixedIn("2.0.0") });
    const releases = registry({
      mocha: { "3.5.3": { debug: "2.2.0" }, "4.0.0": { debug: "3.0.0" }, "4.1.0": { debug: "3.1.0" }, "5.0.0": { debug: "3.1.0" } },
      debug: { "2.2.0": { ms: "0.7.1" }, "3.0.0": { ms: "0.7.1" }, "3.1.0": { ms: "2.0.0" } },
      ms: { "0.7.1": {}, "2.0.0": {} },
    });
    const changes = changesOf([debug, ms], releases);
    assert.deepEqual(changes.map(line), ["update mocha 3.5.3 → 4.1.0: debug, ms"]);
    assert.equal(changes[0]?.difficulty, Difficulty.CodeChanges);
  });

  test("Scenario: Several ways", () => {
    const minimist = finding({
      name: "minimist",
      version: "0.0.10",
      severity: Severity.Critical,
      direct: false,
      ways: [way("forever@3.0.0 ^3.0.0", "minimist@0.0.10 ~0.0.1"), way("nodemon@1.19.4 ^1.19.0", "minimist@0.0.10 ~0.0.1")],
      wanted: ["~0.0.1"],
      ranges: fixedIn("0.2.4"),
    });
    const releases = registry({
      forever: { "3.0.0": { minimist: "~0.0.1" }, "3.0.1": { minimist: "^0.2.1" } },
      nodemon: { "1.19.4": { minimist: "~0.0.1" }, "2.0.0": {} },
      minimist: { "0.0.10": {}, "0.2.4": {} },
    });
    const changes = changesOf([minimist], releases);
    assert.deepEqual(changes.map(line).sort(), ["update forever 3.0.0 → 3.0.1: minimist", "update nodemon 1.19.4 → 2.0.0: minimist"]);
    assert.deepEqual(changes.map((change) => change.items[0]?.paths).sort(), [[["forever", "minimist"]], [["nodemon", "minimist"]]]);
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

describe("Requirement: Registry lookups are bounded", () => {
  test("a package change is past the cap only when its walk needed a name the registry was not asked for because of the cap", () => {
    const planned = (releases: Releases, pastCap: string[]) =>
      planChanges([actionFor(BSON)], Urgency.FixFirst, releases, npmVersionScheme, pastCap).map((change) => `${line(change)} ${change.pastCap}`);
    const { "mongodb-core": _, ...withoutCore } = MONGODB_RELEASES;
    assert.deepEqual(planned(registry({}), ["mongodb", "mongodb-core", "bson"]), ["package bson 1.0.9 → 1.1.4: bson true"]);
    assert.deepEqual(planned(registry(withoutCore), ["mongodb-core"]), ["package bson 1.0.9 → 1.1.4: bson true"], "a name further down the way");
    assert.deepEqual(planned(registry(withoutCore), []), ["package bson 1.0.9 → 1.1.4: bson false"], "asked for, but not read");
    assert.deepEqual(planned(registry({}), ["mongodb-core", "bson"]), ["package bson 1.0.9 → 1.1.4: bson false"], "the walk stopped at a name it asked for");
    assert.deepEqual(planned(registry(MONGODB_RELEASES), []), ["update mongodb 3.1.1 → 3.1.3: bson false"]);
  });

  test("a walk the cap stopped on one release and something else stopped on another is unknown, not past the cap", () => {
    // mongodb 3.1.1 reaches bson, past the cap; 3.1.13 needs a mongodb-core 3.1.11 the registry did not list.
    const releases = registry({ mongodb: { "3.1.1": { "mongodb-core": "3.1.0" }, "3.1.13": { "mongodb-core": "3.1.11" } }, "mongodb-core": { "3.1.0": { bson: "~1.0.4" } } });
    const [change] = planChanges([actionFor(BSON)], Urgency.FixFirst, releases, npmVersionScheme, ["bson"]);
    assert.equal(line(change!), "package bson 1.0.9 → 1.1.4: bson");
    assert.equal(change?.pastCap, false);
  });

  test("a change stays past the cap only while every way it covers is", () => {
    const twoWays = bsonViaMongodb({ ways: [way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4"), way("other@1.0.0 ^1.0.0", "bson@1.0.9 ~1.0.4")] });
    const planned = (pastCap: string[]) => planChanges([actionFor(twoWays)], Urgency.FixFirst, Releases.none(), npmVersionScheme, pastCap);
    assert.deepEqual(planned(["mongodb", "other"]).map((change) => change.pastCap), [true]);
    assert.deepEqual(planned(["mongodb"]).map((change) => change.pastCap), [false], "the way through other was asked for, and not read");
  });
});
