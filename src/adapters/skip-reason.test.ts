import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { skip, SkippedKind } from "../domain/skipped.ts";
import { skipReason } from "./skip-reason.ts";

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("each kind gives its reason", () => {
    const reasons = {
      [SkippedKind.Link]: "is a link to a local folder, not a package from the npm registry",
      [SkippedKind.Git]: "comes from a git repository, so there's no registry version to check",
      [SkippedKind.FileOrTarball]: "comes from a file or tarball, so there's no registry version to check",
      [SkippedKind.Withdrawn]: "advisory was withdrawn by its publisher",
      [SkippedKind.NoReadableRange]: "advisory has no affected range we can read",
      [SkippedKind.RangeNotRead]: "one of the advisory's affected ranges can't be read; the others were checked",
      [SkippedKind.NotFound]: "advisory details could not be found",
    };
    for (const [kind, reason] of Object.entries(reasons)) {
      assert.equal(skipReason(skip(kind as SkippedKind, "subject")), reason, kind);
    }
  });

  test("Scenario: Version that cannot be checked", () => {
    assert.equal(skipReason(skip(SkippedKind.InvalidVersion, "left-pad", "github:user/repo")), "version `github:user/repo` isn't a version number we can check");
  });
});
