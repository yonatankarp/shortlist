import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { skip, SkippedKind } from "./skipped.ts";

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("each item keeps its kind and what it is", () => {
    const skipped = skip(SkippedKind.Withdrawn, "GHSA-1");
    assert.deepEqual({ kind: skipped.kind, subject: skipped.subject }, { kind: SkippedKind.Withdrawn, subject: "GHSA-1" });
  });

  test("a version that cannot be checked keeps the version as the lockfile wrote it; any other item keeps none", () => {
    assert.equal(skip(SkippedKind.InvalidVersion, "left-pad", "github:user/repo").raw, "github:user/repo");
    assert.equal(skip(SkippedKind.Git, "left-pad").raw, "");
  });

  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(skip(SkippedKind.Git, "left-pad")));
  });
});
