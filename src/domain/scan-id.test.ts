import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { InvalidScanId, ScanId } from "./scan-id.ts";

const V7 = "019a6c2e-7c1f-7e3a-9b1d-4f2a8c3e5d10";

describe("Requirement: Scans are identified by time-ordered, unguessable ids", () => {
  test("Scenario: Valid id", () => {
    assert.equal(ScanId.of(V7).value, V7);
  });

  test("Scenario: Invalid id", () => {
    const v4 = "3b241101-e2bb-4255-8caf-4136c566a962";
    for (const value of ["scan-1", v4, "", `${V7}0`]) {
      assert.throws(() => ScanId.of(value), InvalidScanId, value);
    }
  });

  test("ids are compared ignoring letter case", () => {
    assert.ok(ScanId.of(V7.toUpperCase()).equals(ScanId.of(V7)));
    assert.equal(ScanId.of(V7.toUpperCase()).value, V7);
  });
});
