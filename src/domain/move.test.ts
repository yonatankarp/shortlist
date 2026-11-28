import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, fixedIn, malicious, v } from "../../test/domain-support.ts";
import { AffectedRange, type Finding, type Hop } from "./finding.ts";
import {
  type AnyMove,
  Difficulty,
  Group,
  type Move,
  MoveKind,
  OverrideMove,
  OwnMove,
  RefreshMove,
  registryNames,
  type Releases,
  UpdateMove,
} from "./move.ts";
import { prioritize } from "./prioritize.ts";
import { Severity } from "./severity.ts";

// "name@version range" for each hop, from the direct dependency to the package.
const way = (...hops: string[]): Hop[] =>
  hops.map((hop) => {
    const [at, range] = hop.split(" ");
    const [name, version] = (at as string).split("@");
    return { name: name as string, version: version === "-" ? undefined : v(version as string), range };
  });

// Per name, each version and the ranges it depends on.
const registry = (listed: Record<string, Record<string, Record<string, string>>>): Releases =>
  new Map(Object.entries(listed).map(([name, versions]) => [name, Object.entries(versions).map(([version, dependencies]) => ({ version: v(version), dependencies }))]));

const movesOf = (findings: Finding[], releases: Releases = new Map()) => prioritize(findings, 100, [], npmVersionScheme, releases).moves;
const waitingOf = (findings: Finding[], releases: Releases = new Map()) => prioritize(findings, 100, [], npmVersionScheme, releases).canWaitMoves;

// What a move changes and fixes, in a line: "update mongodb 2.2.36 → 3.1.13: mongodb, bson".
const line = ({ kind, name, from, to, items }: Move) =>
  `${kind} ${name ?? ""} ${from?.value ?? "-"} → ${to?.value ?? "-"}: ${items.map(({ action }) => action.name).join(", ")}`.replace("  ", " ");

// bson comes in through mongodb → mongodb-core; mongodb 3.1.13 is the first release whose mongodb-core allows bson 1.1.4.
const BSON = finding({
  name: "bson",
  version: "1.0.9",
  severity: Severity.Critical,
  direct: false,
  path: ["mongodb", "mongodb-core", "bson"],
  ways: [way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4")],
  wanted: ["~1.0.4"],
  ranges: fixedIn("1.1.4"),
});
const MONGODB_RELEASES = {
  mongodb: {
    "3.1.0": { "mongodb-core": "3.1.0" },
    "3.1.1": { "mongodb-core": "3.1.0" },
    "3.1.12": { "mongodb-core": "3.1.10" },
    "3.1.13": { "mongodb-core": "3.1.11" },
    "3.2.0": { "mongodb-core": "^3.2.0" },
    "4.0.0-beta.1": {},
  },
  "mongodb-core": { "3.1.0": { bson: "~1.0.4" }, "3.1.10": { bson: "~1.0.4" }, "3.1.11": { bson: "^1.1.0" }, "3.2.0": { bson: "^1.1.1" } },
  bson: { "1.0.4": {}, "1.0.9": {}, "1.1.0": {}, "1.1.4": {}, "1.1.6": {}, "2.0.0": {} },
};

describe("Requirement: Fix first actions become moves", () => {
  test("Scenario: Refresh", () => {
    const minimist = finding({
      name: "minimist",
      version: "1.2.5",
      severity: Severity.Critical,
      direct: false,
      ways: [way("a@1.0.0 ^1.0.0", "minimist@1.2.5 ^1.2.5"), way("b@1.0.0 ^1.0.0", "minimist@1.2.5 ^1.2.5")],
      wanted: ["^1.2.5"],
      ranges: fixedIn("1.2.6"),
    });
    const [move] = movesOf([minimist]);
    assert.equal(line(move!), "refresh - → -: minimist");
    assert.deepEqual(move!.items[0]!.paths, [["a", "minimist"], ["b", "minimist"]]);
    assert.equal(move!.difficulty, Difficulty.DropIn);
    assert.deepEqual(registryNames(prioritize([minimist], 1, [], npmVersionScheme).fixFirst, npmVersionScheme), []);
  });

  test("a direct package is its own update", () => {
    const moves = movesOf([finding({ name: "underscore", version: "1.9.1", severity: Severity.Critical, ranges: fixedIn("1.13.8") })]);
    assert.deepEqual(moves.map(line), ["update underscore 1.9.1 → 1.13.8: underscore"]);
    assert.equal(moves[0]?.difficulty, Difficulty.DropIn);
  });

  test("Scenario: No fix", () => {
    const moves = movesOf([finding({ name: "swig", version: "1.4.2", ranges: [AffectedRange.of({})] })]);
    assert.deepEqual(moves.map(line), ["own swig 1.4.2 → -: swig"]);
    assert.equal(moves[0]?.difficulty, Difficulty.NoFix);
  });

  test("a malicious package with no clean version is its own move, to remove", () => {
    const moves = movesOf([malicious({ name: "flatmap-stream", version: "0.1.1", direct: false, ways: [way("event-stream@3.3.6 3.3.6", "flatmap-stream@0.1.1 ^0.1.0")] })]);
    assert.deepEqual(moves.map(line), ["own flatmap-stream 0.1.1 → -: flatmap-stream"]);
    assert.equal(moves[0]?.difficulty, Difficulty.Remove);
  });
});

describe("Requirement: An indirect action climbs its ways", () => {
  test("Scenario: Parent upgrade", () => {
    const moves = movesOf([BSON], registry(MONGODB_RELEASES));
    assert.deepEqual(moves.map(line), ["update mongodb 3.1.1 → 3.1.13: bson"]);
    assert.deepEqual(moves[0]?.items[0]?.paths, [["mongodb", "mongodb-core", "bson"]]);
    assert.equal(moves[0]?.difficulty, Difficulty.DropIn);
  });

  test("the registry is asked only for the names on the ways of actions a refresh does not fix", () => {
    const refreshable = finding({ name: "ms", direct: false, ways: [way("debug@2.6.9 ^2.6.0", "ms@1.0.0 ^1.0.0")], wanted: ["^1.0.0"], ranges: fixedIn("1.0.1") });
    const { fixFirst } = prioritize([BSON, refreshable, finding({ name: "direct-one" })], 1, [], npmVersionScheme);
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
    assert.deepEqual(movesOf([qs], releases).map(line), ["refresh - → -: qs"]);
  });

  test("a release that no longer pulls the package in fixes it", () => {
    const releases = registry({ ...MONGODB_RELEASES, mongodb: { "3.1.1": { "mongodb-core": "3.1.0" }, "3.1.2": {} } });
    assert.deepEqual(movesOf([BSON], releases).map(line), ["update mongodb 3.1.1 → 3.1.2: bson"]);
  });

  test("Scenario: Override fallback", () => {
    const nconf = finding({
      name: "nconf",
      version: "0.10.0",
      direct: false,
      ways: [way("forever@3.0.4 ^3.0.0", "nconf@0.10.0 ^0.10.0")],
      wanted: ["^0.10.0"],
      ranges: fixedIn("0.11.4"),
    });
    const releases = registry({ forever: { "3.0.4": { nconf: "^0.10.0" }, "4.0.0": { nconf: "^0.10.0" } }, nconf: { "0.10.0": {}, "0.11.4": {} } });
    const [move] = movesOf([nconf], releases);
    assert.equal(line(move!), "override nconf 0.10.0 → 0.11.4: nconf");
    assert.deepEqual(move!.items[0]!.paths, [["forever", "nconf"]], "the path names the direct dependency that has no fix yet");
    assert.equal(move!.difficulty, Difficulty.CodeChanges);
  });

  test("an override under a direct package with no fix at all folds into its Replace move", () => {
    const swig = finding({ name: "swig", version: "1.4.2", id: "GHSA-swig", ranges: [AffectedRange.of({})] });
    const uglify = finding({ name: "uglify-js", version: "2.4.24", direct: false, ways: [way("swig@1.4.2 ^1.4.2", "uglify-js@2.4.24 ~2.4.10")], wanted: ["~2.4.10"], ranges: fixedIn("2.6.0") });
    const releases = registry({ swig: { "1.4.2": { "uglify-js": "~2.4.10" } }, "uglify-js": { "2.4.24": {}, "2.6.0": {} } });
    assert.deepEqual(movesOf([swig, uglify], releases).map(line), ["own swig 1.4.2 → -: swig, uglify-js"]);
  });

  test("Scenario: Registry unavailable", () => {
    const moves = movesOf([BSON]);
    assert.deepEqual(moves.map(line), ["own bson 1.0.9 → 1.1.4: bson"]);
    assert.deepEqual(moves[0]?.items[0]?.paths, [["mongodb", "mongodb-core", "bson"]]);
  });

  test("a range the walk cannot read, a skipped entry on the way, or a name the registry left out makes that way the package's own move", () => {
    const cases = [
      way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 npm:mongodb-core@3.1.0", "bson@1.0.9 ~1.0.4"),
      way("mongodb@- github:org/mongodb", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4"),
    ];
    for (const ways of cases) {
      const bson = finding({ name: "bson", version: "1.0.9", direct: false, ways: [ways], wanted: ["~1.0.4"], ranges: fixedIn("1.1.4") });
      assert.deepEqual(movesOf([bson], registry(MONGODB_RELEASES)).map(line), ["own bson 1.0.9 → 1.1.4: bson"]);
    }
    const { "mongodb-core": _, ...withoutCore } = MONGODB_RELEASES;
    assert.deepEqual(movesOf([BSON], registry(withoutCore)).map(line), ["own bson 1.0.9 → 1.1.4: bson"]);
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
    assert.deepEqual(movesOf([minimist], releases).map(line), ["refresh - → -: minimist", "update cypress 3.3.1 → 4.12.0: minimist"]);
  });

  test("a release the walk cannot tell for is passed over for a later one that surely brings the fix", () => {
    const passedOver = registry({ ...MONGODB_RELEASES, mongodb: { ...MONGODB_RELEASES.mongodb, "3.1.12": { "mongodb-core": "github:org/mongodb-core" } } });
    assert.deepEqual(movesOf([BSON], passedOver).map(line), ["update mongodb 3.1.1 → 3.1.13: bson"]);
    const onlyUnknown = registry({ ...MONGODB_RELEASES, mongodb: { "3.1.1": { "mongodb-core": "3.1.0" }, "3.1.13": { "mongodb-core": "github:org/mongodb-core" } } });
    assert.deepEqual(movesOf([BSON], onlyUnknown).map(line), ["own bson 1.0.9 → 1.1.4: bson"], "no release surely fixes it, and one might: the walk cannot say none");
  });

  test("a way the walk cannot tell for is the package's own move, and its other ways still climb", () => {
    const bson = finding({
      name: "bson",
      version: "1.0.9",
      direct: false,
      ways: [way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4"), way("vendored@- file:vendor/vendored.tgz", "bson@1.0.9 ~1.0.4")],
      wanted: ["~1.0.4"],
      ranges: fixedIn("1.1.4"),
    });
    const moves = movesOf([bson], registry(MONGODB_RELEASES));
    assert.deepEqual(moves.map(line), ["update mongodb 3.1.1 → 3.1.13: bson", "own bson 1.0.9 → 1.1.4: bson"]);
    assert.deepEqual(moves[1]?.items[0]?.paths, [["vendored", "bson"]]);
  });
});

describe("Requirement: Moves merge by what they change", () => {
  test("Scenario: Folding", () => {
    const mongodb = finding({ name: "mongodb", version: "3.1.1", severity: Severity.High, ranges: fixedIn("3.1.13") });
    const early = registry({ ...MONGODB_RELEASES, mongodb: { ...MONGODB_RELEASES.mongodb, "3.1.3": { "mongodb-core": "3.1.11" } } });
    const moves = movesOf([BSON, mongodb], early);
    assert.deepEqual(moves.map(line), ["update mongodb 3.1.1 → 3.1.13: bson, mongodb"]);
  });

  test("updates of the same direct dependency merge into one move with the highest target", () => {
    const debug = finding({ name: "debug", version: "2.2.0", direct: false, ways: [way("mocha@3.5.3 ^3.0.0", "debug@2.2.0 2.2.0")], wanted: ["2.2.0"], ranges: fixedIn("2.6.9") });
    const ms = finding({ name: "ms", version: "0.7.1", direct: false, ways: [way("mocha@3.5.3 ^3.0.0", "debug@2.2.0 2.2.0", "ms@0.7.1 0.7.1")], wanted: ["0.7.1"], ranges: fixedIn("2.0.0") });
    const releases = registry({
      mocha: { "3.5.3": { debug: "2.2.0" }, "4.0.0": { debug: "3.0.0" }, "4.1.0": { debug: "3.1.0" }, "5.0.0": { debug: "3.1.0" } },
      debug: { "2.2.0": { ms: "0.7.1" }, "3.0.0": { ms: "0.7.1" }, "3.1.0": { ms: "2.0.0" } },
      ms: { "0.7.1": {}, "2.0.0": {} },
    });
    const moves = movesOf([debug, ms], releases);
    assert.deepEqual(moves.map(line), ["update mocha 3.5.3 → 4.1.0: debug, ms"]);
    assert.equal(moves[0]?.difficulty, Difficulty.CodeChanges);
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
    const moves = movesOf([minimist], releases);
    assert.deepEqual(moves.map(line).sort(), ["update forever 3.0.0 → 3.0.1: minimist", "update nodemon 1.19.4 → 2.0.0: minimist"]);
    assert.deepEqual(moves.map((move) => move.items[0]?.paths).sort(), [[["forever", "minimist"]], [["nodemon", "minimist"]]]);
  });
});

describe("Requirement: Each move has a difficulty", () => {
  test("Scenario: Major parent upgrade", () => {
    const braces = finding({ name: "braces", version: "2.3.2", direct: false, ways: [way("nodemon@1.19.4 ^1.19.0", "braces@2.3.2 ^2.3.1")], wanted: ["^2.3.1"], ranges: fixedIn("3.0.3") });
    const releases = registry({ nodemon: { "1.19.4": { braces: "^2.3.1" }, "2.0.0": { braces: "~3.0.2" } }, braces: { "2.3.2": {}, "3.0.3": {} } });
    assert.equal(movesOf([braces], releases)[0]?.difficulty, Difficulty.CodeChanges);
  });

  test("Scenario: Malicious refresh", () => {
    const fsevents = malicious({ name: "fsevents", version: "1.2.9", direct: false, ways: [way("nodemon@1.19.4 ^1.19.0", "chokidar@2.1.8 ^2.1.8", "fsevents@1.2.9 ^1.2.7")], wanted: ["^1.2.7"], ranges: [AffectedRange.of({ fixed: v("1.2.11") })] });
    const moves = movesOf([fsevents]);
    assert.deepEqual(moves.map(line), ["refresh - → -: fsevents"]);
    assert.equal(moves[0]?.difficulty, Difficulty.Remove);
  });

  test("an update within npm's compatible line is a drop-in, and one from 0.x to the next minor may need code changes", () => {
    assert.equal(movesOf([finding({ name: "a", version: "1.2.0", ranges: fixedIn("1.9.0") })])[0]?.difficulty, Difficulty.DropIn);
    assert.equal(movesOf([finding({ name: "a", version: "0.3.5", ranges: fixedIn("0.4.0") })])[0]?.difficulty, Difficulty.CodeChanges);
  });
});

describe("Requirement: Moves are grouped into Do now and This week", () => {
  test("Scenario: High with code changes waits a week", () => {
    const moves = movesOf([
      finding({ name: "major-high", version: "1.0.0", ranges: fixedIn("2.0.0") }),
      finding({ name: "minor-high", version: "1.0.0", ranges: fixedIn("1.1.0") }),
    ]);
    assert.deepEqual(
      moves.map(({ name, group }) => `${name} ${group}`),
      ["minor-high do now", "major-high this week"],
    );
  });

  test("malicious, exploited and critical moves are done now, whatever their difficulty, in rank order", () => {
    const moves = movesOf([
      finding({ name: "critical-major", version: "1.0.0", severity: Severity.Critical, ranges: fixedIn("2.0.0") }),
      finding({ name: "exploited-major", version: "1.0.0", severity: Severity.Low, exploited: true, ranges: fixedIn("2.0.0") }),
      malicious({ name: "bad", version: "1.0.0" }),
      finding({ name: "high-drop-in", version: "1.0.0", ranges: fixedIn("1.0.1") }),
    ]);
    assert.deepEqual(
      moves.map(({ name, group }) => `${name} ${group}`),
      ["bad do now", "exploited-major do now", "critical-major do now", "high-drop-in do now"],
    );
  });

  test("a move's risk is its highest-ranked action, which comes first", () => {
    const mongodb = finding({ name: "mongodb", version: "3.1.1", severity: Severity.High, ranges: fixedIn("3.1.13") });
    const [move] = movesOf([mongodb, BSON], registry(MONGODB_RELEASES));
    assert.equal(move?.top.name, "bson");
    assert.equal(move?.group, Group.DoNow);
  });

  test("moves are immutable", () => {
    const [move] = movesOf([BSON], registry(MONGODB_RELEASES));
    assert.ok(Object.isFrozen(move) && Object.isFrozen(move?.items) && Object.isFrozen(move?.items[0]));
    assert.equal(move?.kind, MoveKind.Update);
  });
});

describe("Requirement: Can wait counts updates too", () => {
  test("can-wait actions become moves of their own, grouped can wait, in rank order, and urgent moves are unchanged", () => {
    const refreshable = (name: string) =>
      finding({ name, version: "1.2.0", severity: Severity.Moderate, direct: false, ways: [way("grunt@1.0.0 ^1.0.0", `${name}@1.2.0 ^1.2.0`)], wanted: ["^1.2.0"], ranges: fixedIn("1.2.1") });
    const findings = [finding({ name: "urgent" }), refreshable("ini"), refreshable("kind-of"), finding({ name: "debug", version: "2.6.8", severity: Severity.Low, ranges: fixedIn("2.6.9") })];
    assert.deepEqual(movesOf(findings).map(line), ["update urgent 1.0.0 → 99.0.0: urgent"]);
    const waiting = waitingOf(findings);
    assert.deepEqual(waiting.map(line), ["refresh - → -: ini, kind-of", "update debug 2.6.8 → 2.6.9: debug"]);
    assert.deepEqual(waiting.map(({ group }) => group), [Group.CanWait, Group.CanWait]);
  });

  test("a can-wait package climbs its ways as an urgent one does", () => {
    const bson = finding({ name: "bson", version: "1.0.9", severity: Severity.Moderate, direct: false, ways: BSON.dependency.ways.map((hops) => [...hops]), wanted: ["~1.0.4"], ranges: fixedIn("1.1.4") });
    assert.deepEqual(waitingOf([bson], registry(MONGODB_RELEASES)).map(line), ["update mongodb 3.1.1 → 3.1.13: bson"]);
  });
});

describe("the kinds of move are a closed set", () => {
  test("each move is made as the class of its kind", () => {
    const CLASS_OF: Readonly<Record<MoveKind, Function>> = {
      [MoveKind.Refresh]: RefreshMove,
      [MoveKind.Update]: UpdateMove,
      [MoveKind.Override]: OverrideMove,
      [MoveKind.Own]: OwnMove,
    };
    const nconf = finding({
      name: "nconf",
      version: "0.10.0",
      direct: false,
      ways: [way("forever@3.0.4 ^3.0.0", "nconf@0.10.0 ^0.10.0")],
      wanted: ["^0.10.0"],
      ranges: fixedIn("0.11.4"),
    });
    const minimist = finding({
      name: "minimist",
      version: "1.2.5",
      direct: false,
      ways: [way("a@1.0.0 ^1.0.0", "minimist@1.2.5 ^1.2.5")],
      wanted: ["^1.2.5"],
      ranges: fixedIn("1.2.6"),
    });
    const releases = registry({ forever: { "3.0.4": { nconf: "^0.10.0" } }, nconf: { "0.10.0": {}, "0.11.4": {} } });
    const moves = [...movesOf([minimist, nconf, finding({ name: "qs" })], releases), ...movesOf([BSON])];
    assert.deepEqual(moves.map(({ kind }) => kind).sort(), Object.values(MoveKind).sort(), "one move of every kind");
    for (const move of moves) assert.ok(move instanceof CLASS_OF[move.kind], `${move.kind} is made as its own class`);
  });

  test("a switch over a move that leaves out a kind does not compile", () => {
    // Typecheck proves this one: the directive fails the build if the left-out kind ever stops being an error.
    const word = (move: AnyMove): string => {
      switch (move.kind) {
        case MoveKind.Refresh:
        case MoveKind.Update:
        case MoveKind.Override:
          return move.kind;
        default: {
          // @ts-expect-error: an Own move reaches the default, so it is not `never`
          const missed: never = move;
          return `no case for ${(missed as AnyMove).kind}`;
        }
      }
    };
    assert.equal(word(movesOf([BSON])[0] as AnyMove), "no case for own");
  });
});
