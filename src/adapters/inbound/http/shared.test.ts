import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { errorBody } from "./shared.ts";

describe("an error body", () => {
  test("holds only its message, and cannot be changed", () => {
    const body = errorBody("Not found.");
    assert.deepEqual(body, { message: "Not found." });
    assert.ok(Object.isFrozen(body));
  });
});
