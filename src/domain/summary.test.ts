import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding, fixedIn, registry, v, way } from "../../test/domain-support.ts";
import { bsonViaMongodb, ejsTemplateInjection, flatmapStreamViaEventStream, lodashCommandInjection, MONGODB_RELEASES } from "../../test/domain-fixtures.ts";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import { planOf } from "./plan.ts";
import { prioritize } from "./prioritize.ts";
import { Severity } from "./severity.ts";
import type { ScanReport } from "./scan-report.ts";
import { InvalidSummary, Summary, SUMMARY_LIMITS, type SummaryLimits } from "./summary.ts";

function report(...findings: Finding[]): ScanReport {
  return prioritize(findings, 10, [], npmVersionScheme, new Map());
}

// ejs 1.0.0 → 3.1.7, resolving GHSA-phwq-j96m-2c2q, whose CVE alias is CVE-2022-29078.
const EJS = report(ejsTemplateInjection());

// lodash 4.17.15 → 4.17.21, resolving GHSA-35jh-r3h4-6jhm, whose CVE alias is CVE-2021-23337.
const LODASH = report(lodashCommandInjection());
const GROUNDED = "Update [1] from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";
const GROUNDED_SHOWN = "Update ejs from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";

// The model's lines checked at the default limits, as the server checks them unless it is set otherwise.
const summaryOf = (from: ScanReport, lines: readonly string[], limits: SummaryLimits = SUMMARY_LIMITS) => Summary.of(from, lines, limits);

// A model's answer whose first line is `first`, and one plain line for each other line of the plan. Its first line as
// the page shows it is what `accepted` answers.
const answer = (from: ScanReport, first: string): string[] => [first, ...planOf(from).slice(1).map(() => "Then make the other changes.")];
const accepted = (given: string, from: ScanReport = EJS, limits?: SummaryLimits): string | undefined =>
  summaryOf(from, answer(from, given), limits).lines[0];

function rejected(given: string, from: ScanReport = EJS, limits?: SummaryLimits): void {
  assert.throws(() => summaryOf(from, answer(from, given), limits), InvalidSummary, given);
}

describe("Requirement: The model's plan is grounded", () => {
  test("Scenario: Grounded answer", () => {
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

  test("Scenario: A marker becomes its package name", () => {
    assert.equal(accepted("Update [1] to 4.17.21 first; it closes CVE-2021-23337.", LODASH), "Update lodash to 4.17.21 first; it closes CVE-2021-23337.");
    const both = report(ejsTemplateInjection(), lodashCommandInjection());
    assert.equal(accepted("Update [2] now, then [1]; [2] drops in.", both), "Update lodash now, then ejs; lodash drops in.");
  });

  test("Scenario: A marker with no change", () => {
    for (const text of ["Update [2] first.", "Update [0] first.", "Update [01] first.", "Update [99999999999999999999] first."]) rejected(text, LODASH);
  });

  test("a bracket that is not a marker is rejected", () => {
    for (const text of ["Update [lodash] first.", "Update [] first.", "Update [1 first.", "Update 1] first.", "Update [ 1 ] first.", "Update [-1] first.", "Update [1.5] first."]) rejected(text, LODASH);
  });

  test("a marker for a scoped package becomes its full name", () => {
    const scoped = report(finding({ name: "@babel/traverse", version: "7.22.0", id: "GHSA-67hx-6x53-jw92", ranges: [AffectedRange.of({ fixed: v("7.23.2") })] }));
    assert.equal(accepted("Update [1] to 7.23.2 first: it closes GHSA-67hx-6x53-jw92.", scoped), "Update @babel/traverse to 7.23.2 first: it closes GHSA-67hx-6x53-jw92.");
  });

  test("a refresh changes no one package, so it has no marker: [1] is the first change that names one", () => {
    const minimist = finding({ name: "minimist", version: "1.2.5", severity: Severity.Critical, direct: false, ways: [way("mkdirp@0.5.5 ^0.5.0", "minimist@1.2.5 ^1.2.5")], wanted: ["^1.2.5"], ranges: fixedIn("1.2.6") });
    const refreshFirst = report(minimist, finding({ name: "marked", version: "0.3.5", ranges: fixedIn("4.0.10") }));
    assert.deepEqual(refreshFirst.changes.map(({ kind, name }) => [kind, name]), [["refresh", undefined], ["update", "marked"]]);
    assert.equal(accepted("Refresh the lockfile, then plan time for [1].", refreshFirst), "Refresh the lockfile, then plan time for marked.");
    rejected("Then update [2].", refreshFirst);
  });

  test("a package name a marker stands for is not checked as a version or an advisory id", () => {
    const idLike = report(finding({ name: "utf-8-validate", version: "5.0.9", ranges: fixedIn("5.0.10") }));
    assert.equal(accepted("Update [1] to 5.0.10 first.", idLike), "Update utf-8-validate to 5.0.10 first.");
  });

  test("the installed version and a CVE alias of an action are its own too", () => {
    assert.ok(accepted("Moving off 1.0.0 closes CVE-2022-29078."));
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
      "Update [1] from 4.17.15 to 4.17.215 first.",
      "Update [1] from 14.17.15 to 4.17.21 first.",
      "Update [1] to 4.17.21 to fix CVE-2021-233370.",
      "Update [1] to 4.17.21 to fix cve-2099-1234.",
    ]) {
      rejected(text, LODASH);
    }
  });

  test("the report's own versions and ids are accepted, an id in any case, at the end of a sentence", () => {
    for (const text of ["Update from 4.17.15 to 4.17.21 first: it closes CVE-2021-23337.", "Update to 4.17.21 to fix cve-2021-23337 and ghsa-35jh-r3h4-6jhm."]) {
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
    assert.equal(accepted("Install the update before the release."), "Install the update before the release.");
    assert.equal(accepted("The npm package [1] needs the update."), "The npm package ejs needs the update.");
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
    // "a " 99 times and "a." is 200 characters, and "it." makes it 201.
    assert.ok(accepted(`${"a ".repeat(99)}a.`));
    rejected(`${"a ".repeat(99)}it.`);
  });

  test("the line limit counts the package name, not the marker", () => {
    // "Update [1] first." is 17 characters; "Update lodash first.", as the page shows it, is 20.
    assert.equal(accepted("Update [1] first.", LODASH, { maxLineLength: 20, maxSentences: 2 }), "Update lodash first.");
    rejected("Update [1] first.", LODASH, { maxLineLength: 19, maxSentences: 2 });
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

  test("a malicious or clean report gets no model summary", () => {
    const malicious = report(flatmapStreamViaEventStream());
    assert.throws(() => summaryOf(malicious, ["Remove flatmap-stream first."]), InvalidSummary);
    assert.throws(() => summaryOf(report(), ["Nothing was found."]), InvalidSummary);
  });
});

// bson comes in through mongodb, and mongodb 3.1.3 is the first release to bring a fixed one: 3.1.3 is a change's
// version, no action's.
function bsonThroughMongodb(): ScanReport {
  return prioritize([bsonViaMongodb()], 10, [], npmVersionScheme, registry(MONGODB_RELEASES));
}

describe("Requirement: The model's paragraph is grounded in the changes", () => {
  test("a change's own versions are grounded, as its actions' are", () => {
    const text = "Update [1] from 3.1.1 to 3.1.3: it brings 1.1.4 and closes GHSA-v8w9-2789-6hhr.";
    assert.equal(accepted(text, bsonThroughMongodb()), "Update mongodb from 3.1.1 to 3.1.3: it brings 1.1.4 and closes GHSA-v8w9-2789-6hhr.");
    rejected("Update [1] to 3.1.4.", bsonThroughMongodb());
  });
});
