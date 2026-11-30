import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { eachAtMost } from "./at-once.ts";

const settle = () => new Promise((resolve) => setImmediate(resolve));

describe("eachAtMost", () => {
  test("runs each item once, in order, with at most the limit at a time", async () => {
    const started: number[] = [];
    let inFlight = 0;
    let mostInFlight = 0;
    await eachAtMost([1, 2, 3, 4, 5, 6, 7], 3, async (item) => {
      started.push(item);
      inFlight++;
      mostInFlight = Math.max(mostInFlight, inFlight);
      await settle();
      inFlight--;
    });
    assert.deepEqual(started, [1, 2, 3, 4, 5, 6, 7]);
    assert.equal(mostInFlight, 3);
  });

  test("the first failure rejects with it, and the items not yet started never start", async () => {
    const started: number[] = [];
    const failure = new Error("item 2 failed");
    const work = async (item: number) => {
      started.push(item);
      await settle();
      if (item === 2) throw failure;
    };
    await assert.rejects(eachAtMost([1, 2, 3, 4, 5, 6], 2, work), failure);
    await settle();
    assert.deepEqual(started, [1, 2, 3]);
  });
});
