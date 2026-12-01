import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { registry, v, way } from "../../test/domain-support.ts";
import { MONGODB_RELEASES, REQUEST_RELEASES } from "../../test/domain-fixtures.ts";
import { Releases } from "./change.ts";
import { type AnyClimb, type ClimbCases, Climber, ClimbKind } from "./climber.ts";
import type { Hop } from "./finding.ts";

// bson 1.0.9 through mongodb 3.1.1 and mongodb-core 3.1.0; 1.1.4 fixes it.
const BSON_WAY = way("mongodb@3.1.1 ^3.1.0", "mongodb-core@3.1.0 3.1.0", "bson@1.0.9 ~1.0.4");
const BSON_FIX = v("1.1.4");

const climbOf = (releases: Releases, hops: readonly Hop[], target = BSON_FIX, pastCap: readonly string[] = []): AnyClimb =>
  new Climber(releases, npmVersionScheme, pastCap).climb(hops, target);

// Each end in words, with what it holds, so a test reads which end a walk reached.
const SAID: ClimbCases<string> = {
  [ClimbKind.Refresh]: () => "refresh",
  [ClimbKind.Update]: (top, to) => `update ${top.name} to ${to.value}`,
  [ClimbKind.None]: (top) => `none for ${top.name}`,
  [ClimbKind.Unknown]: () => "unknown",
  [ClimbKind.PastCap]: () => "past cap",
};

const said = (climb: AnyClimb): string => climb.match(SAID);

describe("Climber", () => {
  test("a way whose last range already admits the target refreshes, with no release read", () => {
    assert.equal(said(climbOf(Releases.none(), way("mkdirp@0.5.5 ^0.5.0", "minimist@1.2.5 ^1.2.5"), v("1.2.6"))), "refresh");
  });

  test("the way's direct dependency updates to its first release that brings the fix", () => {
    assert.equal(said(climbOf(registry(MONGODB_RELEASES), BSON_WAY)), "update mongodb to 3.1.3");
  });

  test("the installed release that brings the fix once re-resolved refreshes", () => {
    const releases = registry({ ...MONGODB_RELEASES, mongodb: { "3.1.1": { "mongodb-core": "^3.1.0" } }, "mongodb-core": { ...MONGODB_RELEASES["mongodb-core"], "3.1.2": { bson: "^1.1.0" } } });
    assert.equal(said(climbOf(releases, BSON_WAY)), "refresh");
  });

  test("no release of the direct dependency brings the fix", () => {
    assert.equal(said(climbOf(registry(REQUEST_RELEASES), way("request@2.88.0 ^2.88.0", "tough-cookie@2.4.3 ~2.4.3"), v("4.1.3"))), "none for request");
  });

  test("the walk cannot tell without the direct dependency's releases", () => {
    assert.equal(said(climbOf(Releases.none(), BSON_WAY)), "unknown");
  });

  test("the walk is past the cap only when the cap alone kept a name it needed from the registry", () => {
    assert.equal(said(climbOf(Releases.none(), BSON_WAY, BSON_FIX, ["mongodb"])), "past cap");
    const { "mongodb-core": _core, ...withoutCore } = MONGODB_RELEASES;
    assert.equal(said(climbOf(registry(withoutCore), BSON_WAY, BSON_FIX, ["mongodb-core"])), "past cap");
    assert.equal(said(climbOf(registry(withoutCore), BSON_WAY)), "unknown");
  });

  test("each end is frozen and has its kind; the climber cannot be changed", () => {
    const climber = new Climber(registry(MONGODB_RELEASES), npmVersionScheme, []);
    const climb = climber.climb(BSON_WAY, BSON_FIX);
    assert.equal(climb.kind, ClimbKind.Update);
    assert.ok(Object.isFrozen(climb) && Object.isFrozen(climber));
  });
});
