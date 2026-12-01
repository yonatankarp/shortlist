import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { actionFor, finding, fixedIn, way } from "../../test/domain-support.ts";
import { bsonViaMongodb, minimistViaMkdirpAndRc } from "../../test/domain-fixtures.ts";
import { rankActions } from "./prioritize.ts";
import { namesPastCap, registryNames, registryNamesOf } from "./registry-names.ts";
import { Severity } from "./severity.ts";

// qs comes in through express and can wait; bson comes in through mongodb and mongodb-core, and is Fix first.
const QS = finding({ name: "qs", version: "6.5.2", severity: Severity.Moderate, direct: false, ways: [way("express@4.0.0 ^4.0.0", "qs@6.5.2 6.5.2")], wanted: ["6.5.2"], ranges: fixedIn("6.5.3") });

describe("registryNames", () => {
  test("a refresh needs no release", () => {
    assert.deepEqual(registryNames([actionFor(minimistViaMkdirpAndRc())], npmVersionScheme), []);
  });

  test("the registry is asked only for the names on the ways of actions a refresh does not fix", () => {
    const refreshable = finding({ name: "ms", direct: false, ways: [way("debug@2.6.9 ^2.6.0", "ms@1.0.0 ^1.0.0")], wanted: ["^1.0.0"], ranges: fixedIn("1.0.1") });
    const fixFirst = [bsonViaMongodb(), refreshable, finding({ name: "direct-one" })].map(actionFor);
    assert.deepEqual(registryNames(fixFirst, npmVersionScheme).sort(), ["bson", "mongodb", "mongodb-core"]);
  });
});

describe("Requirement: Registry lookups are bounded", () => {
  test("the urgent changes' names come first, then the can-wait changes', each once, up to the cap", () => {
    const ranked = rankActions([QS, bsonViaMongodb()], npmVersionScheme);
    assert.deepEqual(registryNamesOf(ranked, npmVersionScheme, 10), ["mongodb", "mongodb-core", "bson", "express", "qs"]);
    const capped = registryNamesOf(ranked, npmVersionScheme, 4);
    assert.deepEqual(capped, ["mongodb", "mongodb-core", "bson", "express"]);
    assert.ok(Object.isFrozen(capped));
  });

  test("the names past the cap are the ones the registry is not asked for, in the same order", () => {
    const ranked = rankActions([QS, bsonViaMongodb()], npmVersionScheme);
    assert.deepEqual(namesPastCap(ranked, npmVersionScheme, 3), ["express", "qs"]);
    assert.deepEqual(namesPastCap(ranked, npmVersionScheme, 10), []);
    assert.ok(Object.isFrozen(namesPastCap(ranked, npmVersionScheme, 3)));
  });
});
