import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { actionFor, finding, fixedIn, line, malicious, registry, v, way } from "../../test/domain-support.ts";
import {
  bsonViaMongodb,
  flatmapStreamViaEventStream,
  minimistViaMkdirpAndRc,
  MONGODB_RELEASES,
  REQUEST_RELEASES,
  toughCookieViaRequest,
} from "../../test/domain-fixtures.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import { type AnyChange, Difficulty, Group, ChangeKind, OverrideChange, PackageChange, planChanges, RefreshChange, registryNames, shownPaths, UpdateChange, Urgency, Releases } from "./change.ts";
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
    assert.deepEqual(registryNames([actionFor(minimist)], npmVersionScheme), []);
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

  test("the registry is asked only for the names on the ways of actions a refresh does not fix", () => {
    const refreshable = finding({ name: "ms", direct: false, ways: [way("debug@2.6.9 ^2.6.0", "ms@1.0.0 ^1.0.0")], wanted: ["^1.0.0"], ranges: fixedIn("1.0.1") });
    const fixFirst = [BSON, refreshable, finding({ name: "direct-one" })].map(actionFor);
    assert.deepEqual(registryNames(fixFirst, npmVersionScheme).sort(), ["bson", "mongodb", "mongodb-core"]);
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

describe("Requirement: Each change has a difficulty", () => {
  test("Scenario: Major parent upgrade", () => {
    const braces = finding({ name: "braces", version: "2.3.2", direct: false, ways: [way("nodemon@1.19.4 ^1.19.0", "braces@2.3.2 ^2.3.1")], wanted: ["^2.3.1"], ranges: fixedIn("3.0.3") });
    const releases = registry({ nodemon: { "1.19.4": { braces: "^2.3.1" }, "2.0.0": { braces: "~3.0.2" } }, braces: { "2.3.2": {}, "3.0.3": {} } });
    assert.equal(changesOf([braces], releases)[0]?.difficulty, Difficulty.CodeChanges);
  });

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

describe("each change says where the plan counts it", () => {
  test("a refresh counts the packages it fixes on every way in, other than malicious ones; another change counts none", () => {
    const refreshable = (name: string, spec: Parameters<typeof finding>[0] = {}) =>
      finding({ name, version: "1.2.9", direct: false, ways: [way("nodemon@1.19.4 ^1.19.0", `${name}@1.2.9 ^1.2.7`)], wanted: ["^1.2.7"], ranges: fixedIn("1.2.11"), ...spec });
    const changes = changesOf([refreshable("fsevents", { malicious: true, severity: Severity.Unrated }), refreshable("minimist"), refreshable("ini"), finding({ name: "qs" })]);
    assert.deepEqual(changes.map(({ kind, refreshed }) => `${kind} ${refreshed}`), ["refresh 2", "update 0"]);
  });

  test("a drop-in drops in; one across a major version needs work, unless it is an override, which is blocked as one with no fix is", () => {
    const changes = changesOf(
      [finding({ name: "a", version: "1.2.0", ranges: fixedIn("1.9.0") }), finding({ name: "b", ranges: fixedIn("2.0.0") }), finding({ name: "swig", ranges: [AffectedRange.of({})] }), toughCookieViaRequest()],
      registry(REQUEST_RELEASES),
    );
    const where = Object.fromEntries(changes.map(({ name, dropsIn, standing }) => [name, `${dropsIn} ${standing}`]));
    assert.deepEqual(where, { a: "true none", b: "false needs work", swig: "false no fix", "tough-cookie": "false override" });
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

  test("a change's risk is its highest-ranked action, which comes first", () => {
    const mongodb = finding({ name: "mongodb", version: "3.1.1", severity: Severity.High, ranges: fixedIn("3.1.13") });
    const [change] = changesOf([BSON, mongodb], registry(MONGODB_RELEASES));
    assert.equal(change?.top.name, "bson");
    assert.equal(change?.group, Group.DoNow);
  });

  test("changes are immutable", () => {
    const [change] = changesOf([BSON], registry(MONGODB_RELEASES));
    assert.ok(Object.isFrozen(change) && Object.isFrozen(change?.items) && Object.isFrozen(change?.items[0]));
    assert.equal(change?.kind, ChangeKind.Update);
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
  test("each change is made as the class of its kind", () => {
    const CLASS_OF: Readonly<Record<ChangeKind, Function>> = {
      [ChangeKind.Refresh]: RefreshChange,
      [ChangeKind.Update]: UpdateChange,
      [ChangeKind.Override]: OverrideChange,
      [ChangeKind.Package]: PackageChange,
    };
    const changes = [...changesOf([finding({ name: "qs" }), minimistViaMkdirpAndRc(), toughCookieViaRequest()], registry(REQUEST_RELEASES)), ...changesOf([BSON])];
    assert.deepEqual(changes.map(({ kind }) => kind).sort(), Object.values(ChangeKind).sort(), "one change of every kind");
    for (const change of changes) assert.ok(change instanceof CLASS_OF[change.kind], `${change.kind} is made as its own class`);
  });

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

describe("Releases", () => {
  test("lists each name's releases, keeps its own copy, and cannot be changed", () => {
    const given = new Map([["ms", [{ version: v("2.1.3"), dependencies: {} }]]]);
    const releases = Releases.of(given);
    given.set("debug", []);
    assert.equal(releases.has("ms"), true);
    assert.equal(releases.has("debug"), false);
    assert.deepEqual(releases.listed("ms")?.map(({ version }) => version.value), ["2.1.3"]);
    assert.equal(releases.listed("debug"), undefined);
    assert.ok(Object.isFrozen(releases));
    assert.equal(Releases.none().has("ms"), false);
  });
});

describe("Change", () => {
  test("every kind of change is frozen when it is made", () => {
    const changes = [
      ...changesOf([minimistViaMkdirpAndRc()]),
      ...changesOf([finding({ name: "lodash" })]),
      ...changesOf([BSON], registry({ ...MONGODB_RELEASES, mongodb: { "3.1.1": { "mongodb-core": "3.1.0" } } })),
      ...changesOf([finding({ name: "swig", ranges: [AffectedRange.of({})] })]),
    ];
    assert.deepEqual(changes.map(({ kind }) => kind), [ChangeKind.Refresh, ChangeKind.Update, ChangeKind.Override, ChangeKind.Package]);
    for (const change of changes) assert.ok(Object.isFrozen(change), change.kind);
  });

  test("names the release lines it crosses, and none for a version it does not have", () => {
    const [update] = changesOf([finding({ name: "minimist", version: "0.0.8", ranges: fixedIn("1.2.6") })]);
    const [refresh] = changesOf([minimistViaMkdirpAndRc()]);
    assert.deepEqual([update?.fromLine, update?.toLine, refresh?.fromLine, refresh?.toLine], ["0.0.8", "1", undefined, undefined]);
  });

  test("names the direct dependencies its paths come in through, each once, and a direct package as its own", () => {
    const underGrunt = (name: string) =>
      finding({ name, version: "1.2.0", direct: false, ways: [way("grunt@1.0.0 ^1.0.0", `${name}@1.2.0 ^1.2.0`)], wanted: ["^1.2.0"], ranges: fixedIn("1.2.6") });
    const [grunt] = changesOf([underGrunt("ini"), underGrunt("kind-of")]);
    const [refresh] = changesOf([minimistViaMkdirpAndRc()]);
    const [lodash] = changesOf([finding({ name: "lodash" })]);
    assert.deepEqual([grunt?.parents, refresh?.parents, lodash?.parents], [["grunt"], ["mkdirp", "rc"], ["lodash"]]);
    assert.ok(Object.isFrozen(grunt?.parents));
  });

  test("names the malicious package it removes, if any", () => {
    const [removal] = changesOf([flatmapStreamViaEventStream()]);
    const [update] = changesOf([finding({ name: "lodash" })]);
    assert.deepEqual([removal?.removes?.name, update?.removes], ["flatmap-stream", undefined]);
  });

  test("holds each advisory of the actions it fixes once", () => {
    const lodash = [finding({ name: "lodash", id: "A", ranges: fixedIn("4.17.19") }), finding({ name: "lodash", id: "B", ranges: fixedIn("4.17.21") })];
    const [change] = changesOf(lodash);
    assert.deepEqual(change?.advisories.map(({ id }) => id), ["A", "B"]);
    assert.ok(Object.isFrozen(change?.advisories));
  });
});

describe("Requirement: An indirect package shows how it got in", () => {
  const qs = actionFor(
    finding({ name: "qs", direct: false, ways: [way("express@1.0.0 ^1.0.0", "body-parser@1.0.0 ^1.0.0", "qs@1.0.0 ^1.0.0"), way("request@1.0.0 ^1.0.0", "qs@1.0.0 ^1.0.0")] }),
  );

  test("an item shows the paths its change covers, the shortest first", () => {
    const shown = shownPaths({ action: qs, paths: [["express", "body-parser", "qs"], ["request", "qs"]] });
    assert.deepEqual(shown, [["request", "qs"], ["express", "body-parser", "qs"]]);
    assert.ok(Object.isFrozen(shown));
  });

  test("an item whose change covers none of its ways shows every way in, the Path first", () => {
    assert.deepEqual(shownPaths({ action: qs, paths: [] }), [["request", "qs"], ["express", "body-parser", "qs"]]);
  });

  test("a package with no way in shows none", () => {
    assert.deepEqual(shownPaths({ action: actionFor(finding({ name: "qs", direct: false })), paths: [] }), []);
  });
});
