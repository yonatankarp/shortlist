import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { plural } from "./plural.ts";

describe("plural", () => {
  test("a count of one takes the singular noun; any other count, none included, the plural", () => {
    assert.deepEqual([0, 1, 2].map((count) => plural(count, "package", "packages")), ["0 packages", "1 package", "2 packages"]);
  });
});
