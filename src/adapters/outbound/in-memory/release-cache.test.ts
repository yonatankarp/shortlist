import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../../../test/domain-support.ts";
import type { Release } from "../../../domain/change.ts";
import { ReleaseCache } from "./release-cache.ts";

const releases = (version: string): readonly Release[] => [{ version: v(version), dependencies: {} }];

function cache(maxNames = 3) {
  let now = 0;
  const made = new ReleaseCache({ maxAgeMs: 100, maxNames, now: () => now });
  return { made, later: (ms: number) => (now += ms) };
}

describe("ReleaseCache", () => {
  test("gives a name's releases while they are younger than the maximum age, and none after", () => {
    const { made, later } = cache();
    made.remember("ms", releases("2.1.3"));
    later(99);
    assert.deepEqual(made.fresh("ms"), releases("2.1.3"));
    later(1);
    assert.equal(made.fresh("ms"), undefined);
    assert.equal(made.fresh("never-read"), undefined);
  });

  test("drops the name remembered longest ago once it holds the maximum, and remembering again makes a name newest", () => {
    const { made } = cache(2);
    made.remember("a", releases("1.0.0"));
    made.remember("b", releases("1.0.0"));
    made.remember("a", releases("1.0.1"));
    made.remember("c", releases("1.0.0"));
    assert.equal(made.fresh("b"), undefined);
    assert.deepEqual(made.fresh("a"), releases("1.0.1"));
    assert.deepEqual(made.fresh("c"), releases("1.0.0"));
  });
});
