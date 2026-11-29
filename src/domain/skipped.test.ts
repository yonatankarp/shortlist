import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { firstCauses, skip, SkippedKind } from "./skipped.ts";

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("each kind gives its reason", () => {
    const reasons = {
      [SkippedKind.Link]: "is a link to a local folder, not a package from the npm registry",
      [SkippedKind.Git]: "comes from a git repository, so there's no registry version to check",
      [SkippedKind.FileOrTarball]: "comes from a file or tarball, so there's no registry version to check",
      [SkippedKind.Withdrawn]: "advisory was withdrawn by its publisher",
      [SkippedKind.NoReadableRange]: "advisory has no affected range we can read",
      [SkippedKind.RangeNotRead]: "one of the advisory's affected ranges can't be read; the others were checked",
    };
    for (const [kind, reason] of Object.entries(reasons)) {
      assert.equal(skip(kind as SkippedKind, "subject").reason, reason, kind);
    }
  });

  test("Scenario: Version that cannot be checked", () => {
    assert.equal(skip(SkippedKind.InvalidVersion, "left-pad", "github:user/repo").reason, "version `github:user/repo` isn't a version number we can check");
  });

  test("a skipped advisory is listed once, in the order first seen, under its first cause", () => {
    const skipped = firstCauses([
      { id: "GHSA-lost", kind: SkippedKind.RangeNotRead },
      { id: "GHSA-gone", kind: SkippedKind.Withdrawn },
      { id: "GHSA-lost", kind: SkippedKind.NoReadableRange },
      { id: "GHSA-gone", kind: SkippedKind.Withdrawn },
    ]);
    assert.deepEqual(skipped, [skip(SkippedKind.NoReadableRange, "GHSA-lost"), skip(SkippedKind.Withdrawn, "GHSA-gone")]);
    assert.ok(Object.isFrozen(skipped));
  });

  test("each item keeps its kind and what it is", () => {
    const skipped = skip(SkippedKind.Withdrawn, "GHSA-1");
    assert.deepEqual({ kind: skipped.kind, subject: skipped.subject }, { kind: SkippedKind.Withdrawn, subject: "GHSA-1" });
  });
});
