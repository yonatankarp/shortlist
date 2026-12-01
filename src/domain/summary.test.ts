import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { ejsTemplateInjection, flatmapStreamViaEventStream } from "../../test/domain-fixtures.ts";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import type { Finding } from "./finding.ts";
import { planOf } from "./plan.ts";
import { prioritize } from "./prioritize.ts";
import type { ScanReport } from "./scan-report.ts";
import { InvalidSummary } from "./summary-check.ts";
import { Summary, SUMMARY_LIMITS } from "./summary.ts";
import { Releases } from "./change.ts";

function report(...findings: Finding[]): ScanReport {
  return prioritize(findings, 10, [], npmVersionScheme, Releases.none());
}

// ejs 1.0.0 → 3.1.7, resolving GHSA-phwq-j96m-2c2q, whose CVE alias is CVE-2022-29078.
const EJS = report(ejsTemplateInjection());
const GROUNDED = "Update [1] from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";
const GROUNDED_SHOWN = "Update ejs from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";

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

  test("Scenario: One line per line of the plan", () => {
    assert.equal(planOf(EJS).length, 2);
    assert.throws(() => summaryOf(EJS, [GROUNDED]), InvalidSummary);
    assert.throws(() => summaryOf(EJS, [...answer(EJS, GROUNDED), "One more."]), InvalidSummary);
  });
});

describe("Requirement: A malicious or clean report keeps the plan's own words", () => {
  test("a malicious or clean report gets no model summary", () => {
    const malicious = report(flatmapStreamViaEventStream());
    assert.throws(() => summaryOf(malicious, ["Remove flatmap-stream first."]), InvalidSummary);
    assert.throws(() => summaryOf(report(), ["Nothing was found."]), InvalidSummary);
  });
});
