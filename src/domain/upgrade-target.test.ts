import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, v } from "../../test/domain-support.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import { upgradeTarget } from "./upgrade-target.ts";

function targetOf(installed: string, findings: Finding[]) {
  const { target, resolved } = upgradeTarget(v(installed), findings, npmVersionScheme);
  return { target: target?.value, resolved: resolved.map((advisory) => advisory.id) };
}

describe("Requirement: An upgrade targets the lowest version no fixable advisory affects", () => {
  test("Scenario: Two advisories, one upgrade", () => {
    const findings = [
      finding({ name: "lodash", version: "4.17.15", id: "A", ranges: [AffectedRange.of({ fixed: v("4.17.19") })] }),
      finding({ name: "lodash", version: "4.17.15", id: "B", ranges: [AffectedRange.of({ fixed: v("4.17.21") })] }),
    ];
    assert.deepEqual(targetOf("4.17.15", findings), { target: "4.17.21", resolved: ["A", "B"] });
  });

  test("Scenario: Backported fix", () => {
    const findings = [
      finding({ name: "lodash", version: "4.17.15", id: "A", ranges: [AffectedRange.of({ fixed: v("4.17.21") }), AffectedRange.of({ introduced: v("5.0.0"), fixed: v("5.0.1") })] }),
      finding({ name: "lodash", version: "4.17.15", id: "B", ranges: [AffectedRange.of({ fixed: v("5.0.0") })] }),
    ];
    assert.deepEqual(targetOf("4.17.15", findings), { target: "5.0.1", resolved: ["A", "B"] });
  });

  test("no target when every fixed version is still affected", () => {
    const findings = [
      finding({ name: "lodash", version: "1.0.0", id: "A", ranges: [AffectedRange.of({ fixed: v("1.5.0") })] }),
      finding({ name: "lodash", version: "1.0.0", id: "B", ranges: [AffectedRange.of({ fixed: v("2.0.0") }), AffectedRange.of({ introduced: v("2.0.0") })] }),
    ];
    assert.deepEqual(targetOf("1.0.0", findings), { target: undefined, resolved: [] });
  });

  test("fixed versions at or below the installed one are not targets", () => {
    const findings = [finding({ name: "lodash", version: "4.17.15", id: "A", ranges: [AffectedRange.of({ fixed: v("3.0.0") }), AffectedRange.of({ introduced: v("4.0.0"), fixed: v("4.17.21") })] })];
    assert.deepEqual(targetOf("4.17.15", findings), { target: "4.17.21", resolved: ["A"] });
  });
});
