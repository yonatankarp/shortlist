import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { reportOf } from "../../test/presenter-support.ts";
import { EJS, GROUNDED, GROUNDED_SHOWN } from "../../test/summary-support.ts";
import { flatmapStreamViaEventStream } from "../../test/domain-fixtures.ts";
import { planOf } from "./plan.ts";
import type { ScanReport } from "./scan-report.ts";
import { InvalidSummary, SUMMARY_LIMITS } from "./summary-check.ts";
import { Summary } from "./summary.ts";

// The model's lines checked at the default limits, as the server checks them unless it is set otherwise. Each line's
// own check is summary-check.test.ts's.
const summaryOf = (from: ScanReport, lines: readonly string[]) => Summary.of(from, lines, SUMMARY_LIMITS);

// A model's answer whose first line is `first`, and one plain line for each other line of the plan.
const answer = (from: ScanReport, first: string): string[] => [first, ...planOf(from).slice(1).map(() => "Then make the other changes.")];

describe("Requirement: The model's plan is grounded", () => {
  test("a grounded answer is kept, each marker shown as its package, and marked as the model's", () => {
    const summary = summaryOf(EJS, answer(EJS, GROUNDED));
    assert.deepEqual({ lines: summary.lines, byModel: summary.byModel }, { lines: answer(EJS, GROUNDED_SHOWN), byModel: true });
  });

  test("the plan's own words are not the model's", () => {
    assert.deepEqual({ lines: Summary.plan().lines, byModel: Summary.plan().byModel }, { lines: [], byModel: false });
  });
});

describe("Requirement: A model's plan is plain and short", () => {
  test("Scenario: One line per line of the plan", () => {
    assert.equal(planOf(EJS).length, 2);
    assert.throws(() => summaryOf(EJS, [GROUNDED]), InvalidSummary);
    assert.throws(() => summaryOf(EJS, [...answer(EJS, GROUNDED), "One more."]), InvalidSummary);
  });
});

describe("Requirement: A malicious or clean report keeps the plan's own words", () => {
  test("a malicious or clean report gets no model summary", () => {
    const malicious = reportOf([flatmapStreamViaEventStream()]);
    assert.throws(() => summaryOf(malicious, ["Remove flatmap-stream first."]), InvalidSummary);
    assert.throws(() => summaryOf(reportOf([]), ["Nothing was found."]), InvalidSummary);
  });
});
