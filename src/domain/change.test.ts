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
import { type AnyChange, Difficulty, Group, ChangeKind, OverrideChange, PackageChange, RefreshChange, shownPaths, UpdateChange, Urgency, Releases } from "./change.ts";
import { planChanges } from "./plan-changes.ts";
import { Severity } from "./severity.ts";

// The changes for findings given in rank order, one action each, as the planner makes them: how it plans them is
// plan-changes.test.ts's to check.
const changesOf = (findings: Finding[], releases: Releases = Releases.none()) =>
  planChanges(findings.map(actionFor), Urgency.FixFirst, releases, npmVersionScheme);

const BSON = bsonViaMongodb();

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
