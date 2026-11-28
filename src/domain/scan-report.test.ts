import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../test/domain-support.ts";
import type { RemediationAction } from "./remediation-action.ts";
import { ScanReport, Verdict } from "./scan-report.ts";
import { Severity } from "./severity.ts";

// Object.isFrozen is also true for undefined, so a missing list must not pass as a frozen one.
function assertFrozen(...values: unknown[]): void {
  for (const value of values) assert.ok(typeof value === "object" && value !== null && Object.isFrozen(value), String(value));
}

function action(name: string): RemediationAction {
  return {
    name,
    from: v("1.0.0"),
    to: v("1.0.1"),
    direct: true,
    dev: false,
    severity: Severity.High,
    exploited: false,
    malicious: false,
    advisoriesResolved: [],
    unfixed: [],
    path: [],
    otherWays: 0,
    ways: [],
    wanted: [],
    mayNeedCodeChanges: false,
  };
}

function report(fixFirst = [action("a")], canWait = [action("b")]): ScanReport {
  return ScanReport.of({ verdict: Verdict.High, criticalWaiting: 0, fixFirst, canWait, moves: [], canWaitMoves: [], packagesChecked: 10, advisoryCount: 2, skipped: [] });
}

describe("ScanReport", () => {
  test("lists every action: Fix first, then Can wait", () => {
    assert.deepEqual(report().actions.map((listed) => listed.name), ["a", "b"]);
  });

  test("a report, its lists and the actions in them cannot be changed", () => {
    const made = report();
    assertFrozen(made, made.fixFirst, made.canWait, made.skipped, made.actions, ...made.actions);
  });

  test("cannot be changed through the lists it was given", () => {
    const fixFirst = [action("a")];
    const made = report(fixFirst, []);
    fixFirst.push(action("z"));
    assert.deepEqual(made.fixFirst.map((listed) => listed.name), ["a"]);
    assert.deepEqual(made.actions.map((listed) => listed.name), ["a"]);
  });
});
