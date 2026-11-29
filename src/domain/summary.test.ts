import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding, registry, v } from "../../test/domain-support.ts";
import { bsonViaMongodb, ejsTemplateInjection, flatmapStreamViaEventStream, lodashCommandInjection, MONGODB_RELEASES } from "../../test/domain-fixtures.ts";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import { planOf } from "./plan.ts";
import { prioritize } from "./prioritize.ts";
import type { ScanReport } from "./scan-report.ts";
import { InvalidSummary, Summary, SUMMARY_LIMITS, type SummaryLimits } from "./summary.ts";

function report(...findings: Finding[]): ScanReport {
  return prioritize(findings, 10, [], npmVersionScheme, new Map());
}

// ejs 1.0.0 → 3.1.7, resolving GHSA-phwq-j96m-2c2q, whose CVE alias is CVE-2022-29078.
const EJS = report(ejsTemplateInjection());

// lodash 4.17.15 → 4.17.21, resolving GHSA-35jh-r3h4-6jhm, whose CVE alias is CVE-2021-23337.
const LODASH = report(lodashCommandInjection());
const GROUNDED = "Update ejs from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";

// The model's lines checked at the default limits, as the server checks them unless it is set otherwise.
const summaryOf = (from: ScanReport, lines: readonly string[], limits: SummaryLimits = SUMMARY_LIMITS) => Summary.of(from, lines, limits);

// A model's answer whose first line is `first`, and one plain line for each other line of the plan.
const answer = (from: ScanReport, first: string): string[] => [first, ...planOf(from).slice(1).map(() => "Then make the other changes.")];
const accepted = (given: string, from: ScanReport = EJS, limits?: SummaryLimits): string | undefined =>
  summaryOf(from, answer(from, given), limits).lines[0];

function rejected(given: string, from: ScanReport = EJS, limits?: SummaryLimits): void {
  assert.throws(() => summaryOf(from, answer(from, given), limits), InvalidSummary, given);
}

describe("Requirement: The model's plan is grounded", () => {
  test("Scenario: Grounded answer", () => {
    const summary = summaryOf(EJS, answer(EJS, GROUNDED));
    assert.deepEqual({ lines: summary.lines, byModel: summary.byModel }, { lines: answer(EJS, GROUNDED), byModel: true });
  });

  test("the plan's own words are not the model's", () => {
    assert.deepEqual({ lines: Summary.plan().lines, byModel: Summary.plan().byModel }, { lines: [], byModel: false });
  });

  test("Scenario: One line per line of the plan", () => {
    assert.equal(planOf(EJS).length, 2);
    assert.throws(() => summaryOf(EJS, [GROUNDED]), InvalidSummary);
    assert.throws(() => summaryOf(EJS, [...answer(EJS, GROUNDED), "One more."]), InvalidSummary);
  });

  test("Scenario: A package no change has", () => {
    rejected("Update npm-registry-fetch first.", LODASH);
    rejected("It helps @socket.io/component-emitter users.", LODASH);
    assert.equal(accepted("Update lodash first: it is a drop-in, end-to-end fix.", LODASH), "Update lodash first: it is a drop-in, end-to-end fix.");
  });

  test("a one-word package no change has is rejected", () => {
    for (const text of ["Update express first.", "Express needs the update too.", "Then update socket.io."]) rejected(text, LODASH);
  });

  test("a one-word package a change has is accepted", () => {
    for (const text of ["Update lodash first.", "Lodash needs the update."]) assert.equal(accepted(text, LODASH), text);
  });

  test("a word a plan does not use is rejected, as it may be a package's name", () => {
    rejected("Update lodash first, then chalk.", LODASH);
  });

  test("the installed version and a CVE alias of an action are its own too", () => {
    assert.ok(accepted("Moving off 1.0.0 closes CVE-2022-29078."));
  });

  test("a summary naming a scoped package is accepted", () => {
    const scoped = report(finding({ name: "@babel/traverse", version: "7.22.0", id: "GHSA-67hx-6x53-jw92", ranges: [AffectedRange.of({ fixed: v("7.23.2") })] }));
    const text = "Update @babel/traverse to 7.23.2 first: it closes GHSA-67hx-6x53-jw92.";
    assert.equal(accepted(text, scoped), text);
  });

  test("Scenario: Ungrounded answer", () => {
    rejected("Upgrading to 9.9.9 closes it.");
    rejected("Upgrading to 3.1.8 closes it.");
  });

  test("Scenario: An id no action has", () => {
    rejected("Like CVE-2099-0001, it lets an attacker run code.");
    rejected("It also closes GHSA-aaaa-bbbb-cccc.");
  });

  test("Scenario: Near-miss version or id: each version and id is checked whole, not as part of a longer one", () => {
    for (const text of [
      "Update lodash from 4.17.15 to 4.17.215 first.",
      "Update lodash from 14.17.15 to 4.17.21 first.",
      "Update lodash to 4.17.21 to fix CVE-2021-233370.",
      "Update lodash to 4.17.21 to fix cve-2099-1234.",
    ]) {
      rejected(text, LODASH);
    }
  });

  test("the report's own versions and ids are accepted, an id in any case, at the end of a sentence", () => {
    for (const text of [
      "Update lodash from 4.17.15 to 4.17.21 first: it closes CVE-2021-23337.",
      "Update lodash to 4.17.21 to fix cve-2021-23337 and ghsa-35jh-r3h4-6jhm.",
      "It is an end-to-end fix, e.g. for lodash users.",
    ]) {
      assert.equal(accepted(text, LODASH), text);
    }
  });
});

describe("Requirement: A summary is plain, short and claims nothing the rules did not", () => {
  test("Scenario: Link or command", () => {
    for (const text of ["Details at https://example.com/x.", "Run npm install ejs to fix it.", "Details at evil.example/fix today.", "See docs.evil.example/fix."]) rejected(text);
  });

  test("markup, a code span or a control character is rejected too", () => {
    for (const text of ["It is <b>bad</b>.", "Read [this](x) first.", "Call `render` with care.", "It runs code.\u0007"]) rejected(text);
  });

  test("a command is a package manager and its subcommand; the words alone are prose", () => {
    for (const text of ["First run npm install lodash.", "Then pnpm add x.", "Use yarn add ejs.", "Try pnpm dlx ejs."]) rejected(text);
    for (const text of ["Install the update before the release.", "The npm package ejs needs the update."]) assert.equal(accepted(text), text);
  });

  test("an empty text is rejected", () => {
    rejected(" ");
    rejected("");
  });

  test("Scenario: Too long", () => {
    rejected("One. Two. Three.");
    assert.ok(accepted("One. Two."));
  });

  test("a line holds at most 200 characters", () => {
    // Plain words, which the plan may use: "a " 99 times and "a." is 200 characters, and "it." makes it 201.
    assert.ok(accepted(`${"a ".repeat(99)}a.`));
    rejected(`${"a ".repeat(99)}it.`);
  });

  test("the limits are the caller's: a line may be longer, or hold more sentences, when it says so", () => {
    assert.ok(accepted("One. Two. Three.", EJS, { maxLineLength: 200, maxSentences: 3 }));
    rejected(GROUNDED, EJS, { maxLineLength: 50, maxSentences: 2 });
  });

  test("Scenario: Exploit claim", () => {
    const text = "Attackers exploit this to read files.";
    rejected(text);
    assert.equal(accepted(text, report(ejsTemplateInjection({ exploited: true }))), text);
  });

  test("a report with a malicious action gets no model summary", () => {
    const malicious = report(flatmapStreamViaEventStream());
    assert.throws(() => summaryOf(malicious, ["Remove flatmap-stream first."]), InvalidSummary);
  });
});

// bson comes in through mongodb, and mongodb 3.1.3 is the first release to bring a fixed one: 3.1.3 is a change's
// version, no action's.
function bsonThroughMongodb(): ScanReport {
  return prioritize([bsonViaMongodb()], 10, [], npmVersionScheme, registry(MONGODB_RELEASES));
}

describe("Requirement: The model's paragraph is grounded in the changes", () => {
  test("a change's own versions are grounded, as its actions' are", () => {
    const text = "Update mongodb from 3.1.1 to 3.1.3: it brings bson 1.1.4 and closes GHSA-v8w9-2789-6hhr.";
    assert.equal(accepted(text, bsonThroughMongodb()), text);
    rejected("Update mongodb to 3.1.4.", bsonThroughMongodb());
  });
});
