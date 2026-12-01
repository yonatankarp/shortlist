import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { compareText } from "./compare-text.ts";

describe("compareText", () => {
  test("orders by UTF-16 code units, whatever the locale: capitals first, then lower case, then other letters", () => {
    assert.deepEqual(["é", "b", "B", "a"].toSorted(compareText), ["B", "a", "b", "é"]);
  });

  test("is negative for the first, positive for the second and 0 for the same text", () => {
    assert.equal(compareText("a", "b"), -1);
    assert.equal(compareText("b", "a"), 1);
    assert.equal(compareText("a", "a"), 0);
  });
});
