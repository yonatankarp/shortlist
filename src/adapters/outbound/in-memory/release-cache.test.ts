import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../../../test/domain-support.ts";
import type { Release } from "../../../domain/release.ts";
import { InMemoryReleaseCache } from "./release-cache.ts";

const releases = (version: string): readonly Release[] => [{ version: v(version), dependencies: {} }];

// A cache on a clock the test moves forward.
type Clocked = { readonly made: InMemoryReleaseCache; readonly later: (ms: number) => number };

function cache(maxNames = 3): Clocked {
  let now = 0;
  const made = new InMemoryReleaseCache({ maxAgeMs: 100, maxNames, now: () => now });
  return { made, later: (ms: number) => (now += ms) };
}

describe("InMemoryReleaseCache", () => {
  test("gives a name's releases while they are younger than the maximum age, and none after", async () => {
    const { made, later } = cache();
    await made.remember("ms", releases("2.1.3"));
    later(99);
    assert.deepEqual(await made.fresh("ms"), releases("2.1.3"));
    later(1);
    assert.equal(await made.fresh("ms"), undefined);
    assert.equal(await made.fresh("never-read"), undefined);
  });

  test("drops the name remembered longest ago once it holds the maximum, and remembering again makes a name newest", async () => {
    const { made } = cache(2);
    await made.remember("a", releases("1.0.0"));
    await made.remember("b", releases("1.0.0"));
    await made.remember("a", releases("1.0.1"));
    await made.remember("c", releases("1.0.0"));
    assert.equal(await made.fresh("b"), undefined);
    assert.deepEqual(await made.fresh("a"), releases("1.0.1"));
    assert.deepEqual(await made.fresh("c"), releases("1.0.0"));
  });
});
