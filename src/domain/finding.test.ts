import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, v } from "../../test/domain-support.ts";
import { AffectedRange, Finding, InvalidFinding } from "./finding.ts";
import { Severity } from "./severity.ts";

function affects(range: AffectedRange, version: string): boolean {
  return range.contains(v(version), npmVersionScheme);
}

describe("AffectedRange", () => {
  test("starts at its introduced version, which is affected", () => {
    const range = AffectedRange.of({ introduced: v("5.0.0"), fixed: v("5.0.1") });
    assert.ok(!affects(range, "4.17.21"));
    assert.ok(affects(range, "5.0.0"));
  });

  test("without an introduced version, starts at the first version", () => {
    const range = AffectedRange.of({ fixed: v("4.17.21") });
    assert.ok(affects(range, "0.0.0"));
    assert.ok(affects(range, "0.0.1-alpha"));
  });

  test("ends before its fixed version, which is not affected", () => {
    const range = AffectedRange.of({ fixed: v("4.17.21") });
    assert.ok(affects(range, "4.17.20"));
    assert.ok(affects(range, "4.17.21-rc.1"));
    assert.ok(!affects(range, "4.17.21"));
  });

  test("ends at its last affected version, which is affected", () => {
    const range = AffectedRange.of({ lastAffected: v("1.2.5") });
    assert.ok(affects(range, "1.2.5"));
    assert.ok(!affects(range, "1.2.6"));
  });

  test("without an end, affects every version from where it starts", () => {
    const range = AffectedRange.of({ introduced: v("2.0.0") });
    assert.ok(!affects(range, "1.9.9"));
    assert.ok(affects(range, "99.0.0"));
    assert.ok(affects(AffectedRange.of({}), "0.0.0"));
  });
});

describe("Finding", () => {
  test("cannot be changed through the dependency, advisory or arrays it was given", () => {
    const dependency = { name: "lodash", version: v("4.17.15"), direct: false, dev: false, path: ["express", "lodash"], otherWays: 1, ways: [], wanted: [] };
    const advisory = { id: "GHSA-1", cveAliases: ["CVE-2020-8203"], cweIds: [], summary: "Prototype pollution", severity: Severity.High, exploited: false, malicious: false };
    const ranges = [AffectedRange.of({ fixed: v("4.17.19") })];
    const finding = Finding.of({ dependency, advisory, ranges }, npmVersionScheme);

    dependency.name = "changed";
    dependency.path.push("changed");
    advisory.cveAliases.push("CVE-0000-0000");
    advisory.exploited = true;
    ranges.pop();

    assert.equal(finding.dependency.name, "lodash");
    assert.deepEqual(finding.dependency.path, ["express", "lodash"]);
    assert.deepEqual(finding.advisory.cveAliases, ["CVE-2020-8203"]);
    assert.equal(finding.advisory.exploited, false);
    assert.equal(finding.ranges.length, 1);
  });
});

describe("Requirement: An upgrade targets the lowest version no fixable advisory affects", () => {
  test("Scenario: Advisory that does not affect the installed version", () => {
    for (const ranges of [[AffectedRange.of({ fixed: v("4.17.21") })], []]) {
      assert.throws(() => finding({ name: "lodash", version: "4.17.21", ranges }), InvalidFinding, `${ranges.length} ranges`);
    }
  });
});
