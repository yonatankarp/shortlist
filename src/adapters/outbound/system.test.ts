import { test } from "node:test";
import assert from "node:assert/strict";
import { uuidV7Ids } from "./system.ts";

test("ids are UUIDv7s, each one new", () => {
  const first = uuidV7Ids.next();
  const second = uuidV7Ids.next();
  assert.match(first.value, /^[\da-f]{8}-[\da-f]{4}-7/);
  assert.ok(!first.equals(second));
});

test("the id generator cannot be changed", () => {
  assert.ok(Object.isFrozen(uuidV7Ids));
});

