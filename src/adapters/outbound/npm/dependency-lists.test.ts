import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { ENTRY_LISTS, rangesIn, requiresIn, ROOT_LISTS } from "./dependency-lists.ts";

const ENTRY = {
  dependencies: { a: "^1.0.0", odd: 7 },
  devDependencies: { tool: "^2.0.0" },
  optionalDependencies: { b: "~1.2.0" },
  peerDependencies: "not a list",
};

describe("rangesIn", () => {
  test("the range each name is declared with in the lists asked for, only where both are text and object", () => {
    assert.deepEqual(rangesIn(ENTRY, ENTRY_LISTS), { a: "^1.0.0", b: "~1.2.0" });
    assert.deepEqual(rangesIn(ENTRY, ROOT_LISTS), { a: "^1.0.0", tool: "^2.0.0", b: "~1.2.0" });
  });

  test("something that is not an object lists nothing", () => {
    assert.deepEqual(rangesIn("1.0.0", ENTRY_LISTS), {});
  });
});

describe("requiresIn", () => {
  test("every name required, with its range when that is text", () => {
    assert.deepEqual([...requiresIn(ENTRY, ENTRY_LISTS)], [["a", "^1.0.0"], ["odd", undefined], ["b", "~1.2.0"]]);
  });
});

describe("the dependency lists", () => {
  test("a project folder requires its development dependencies too; an installed package does not", () => {
    assert.ok(ROOT_LISTS.includes("devDependencies"));
    assert.ok(!(ENTRY_LISTS as readonly string[]).includes("devDependencies"));
  });
});
