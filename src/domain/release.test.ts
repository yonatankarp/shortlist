import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../test/domain-support.ts";
import { Releases } from "./release.ts";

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
