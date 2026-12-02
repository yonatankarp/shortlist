import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding, fixedIn, malicious } from "../../../../test/domain-support.ts";
import { nested, reportOf } from "../../../../test/presenter-support.ts";
import type { Finding } from "../../../domain/finding.ts";
import { Releases } from "../../../domain/release.ts";
import { reportOf as cappedReportOf } from "../../../domain/build-report.ts";
import { rankActions } from "../../../domain/prioritize.ts";
import { Severity } from "../../../domain/severity.ts";
import { SkippedKind } from "../../../domain/skipped.ts";
import { npmVersionScheme } from "../../outbound/npm/version-scheme.ts";
import { calmText, contextParts, headline, pastCapText, SKIPPED_HEADING, verdictNote } from "./report-phrase.ts";

describe("Requirement: The verdict level", () => {
  test("Scenario: Critical pushed aside", () => {
    const report = reportOf([
      finding({ name: "p", id: "P", severity: Severity.High }),
      finding({ name: "x", id: "C1", severity: Severity.Critical, dev: true }),
      finding({ name: "y", id: "C2", severity: Severity.Critical, dev: true }),
    ]);
    assert.equal(verdictNote(report), "2 critical advisories can wait because they are only used in development.");
  });

  test("one critical advisory is named in the singular", () => {
    assert.equal(verdictNote(reportOf([finding({ name: "x", id: "C1", severity: Severity.Critical, dev: true })])), "1 critical advisory can wait because it is only used in development.");
  });

  test("Scenario: Nothing outranks the verdict", () => {
    assert.equal(verdictNote(reportOf([finding({ name: "p", severity: Severity.Critical }), finding({ name: "x", id: "X", severity: Severity.Critical, dev: true })])), undefined);
  });
});

describe("Requirement: The headline", () => {
  test("Scenario: Headline", () => {
    const findings = [malicious({ name: "chalk", version: "5.6.1" }), finding({ name: "a" }), finding({ name: "b" })];
    assert.equal(headline(reportOf(findings)), "Remove 1 malicious package, then make 2 updates");
  });

  test("Scenario: One update", () => {
    assert.equal(headline(reportOf([finding({ name: "a" })])), "Make 1 update");
  });

  test("malicious packages alone, and updates alone, each in the plural", () => {
    assert.equal(headline(reportOf([malicious({ name: "chalk", version: "5.6.1" }), malicious({ name: "debug", version: "4.4.2" })])), "Remove 2 malicious packages");
    assert.equal(headline(reportOf([finding({ name: "a" }), finding({ name: "b" }), finding({ name: "c" })])), "Make 3 updates");
  });

  test("Scenario: Nothing urgent", () => {
    const waiting = ["a", "b", "c"].map((name) => finding({ name, severity: Severity.Moderate }));
    assert.equal(headline(reportOf(waiting)), "Nothing urgent: 3 updates can wait");
    assert.equal(headline(reportOf([finding({ severity: Severity.Moderate })])), "Nothing urgent: 1 update can wait");
  });

  test("Scenario: Nothing found", () => {
    assert.equal(headline(reportOf([], 120)), "No known issues in 120 packages checked");
  });
});

describe("Requirement: Can wait counts updates too", () => {
  test("Scenario: One refresh, two packages", () => {
    const refreshable = (name: string) => nested(name, "1.2.0", "1.2.1", [["grunt", name]], ["^1.2.0"], { severity: Severity.Moderate });
    assert.equal(headline(reportOf([refreshable("ini"), refreshable("kind-of")])), "Nothing urgent: 1 update can wait");
  });
});

describe("Requirement: The context line", () => {
  const context = (findings: readonly Finding[], packagesChecked?: number) => contextParts(reportOf(findings, packagesChecked))?.join(" · ");

  test("Scenario: Packages and drop-ins", () => {
    const findings = [malicious({ name: "chalk", version: "5.6.1" }), finding({ name: "a", ranges: fixedIn("1.0.1") }), finding({ name: "b", ranges: fixedIn("1.0.2") }), finding({ name: "c" })];
    assert.equal(context(findings), "4 vulnerable packages · 2 of the updates are drop-in");
  });

  test("one drop-in, the only update as a drop-in, and no drop-in at all", () => {
    assert.equal(context([finding({ name: "a", ranges: fixedIn("1.0.1") }), finding({ name: "b" })]), "2 vulnerable packages · 1 of the updates is drop-in");
    assert.equal(context([finding({ name: "a", ranges: fixedIn("1.0.1") })]), "1 vulnerable package · the update is drop-in");
    assert.equal(context([finding({ name: "a" }), finding({ name: "b" })]), "2 vulnerable packages");
  });

  test("nothing urgent describes what can wait, and a clean scan has no line", () => {
    assert.equal(context([finding({ name: "a", severity: Severity.Moderate, ranges: fixedIn("1.0.1") })]), "1 vulnerable package · the update is drop-in");
    assert.equal(context([], 120), undefined);
  });
});

describe("Requirement: Registry lookups are bounded", () => {
  const qs = nested("qs", "6.5.2", "6.5.3", [["express", "qs"]], ["6.5.2"], { severity: Severity.Moderate });
  const bson = nested("bson", "1.0.9", "1.1.4", [["mongodb", "mongodb-core", "bson"]], ["~1.0.4"]);
  const capped = (findings: readonly Finding[], max: number) => cappedReportOf(rankActions(findings, npmVersionScheme), 10, [], npmVersionScheme, Releases.none(), max);

  test("Scenario: The registry cap line", () => {
    const ms = nested("ms", "2.0.0", "2.0.1", [["connect", "ms"]], ["2.0.0"], { severity: Severity.Moderate });
    assert.equal(pastCapText(capped([qs, ms, bson], 3)), "2 changes name the package itself: Shortlist looks up upgrade paths for the first 3 packages, most urgent first.");
    assert.equal(pastCapText(capped([qs, bson], 3)), "1 change names the package itself: Shortlist looks up upgrade paths for the first 3 packages, most urgent first.");
    assert.equal(pastCapText(capped([qs, ms, bson], 1)), "2 changes name the package itself: Shortlist looks up upgrade paths for the first 1 package, most urgent first.");
  });

  test("no change past the cap, no line", () => {
    assert.equal(pastCapText(capped([qs, bson], 10)), undefined);
  });
});

describe("Requirement: Everything else is folded", () => {
  test("each kind of skipped item has its heading", () => {
    assert.deepEqual(Object.values(SkippedKind).map((kind) => SKIPPED_HEADING[kind]), [
      "Links to local folders",
      "Git dependencies",
      "Files and tarballs",
      "Versions we can't read",
      "Withdrawn advisories",
      "Advisories without a readable range",
      "Advisories read in part",
      "Advisories we couldn't find",
    ]);
  });
});

describe("Requirement: A calm result", () => {
  test("Scenario: Clean scan", () => {
    assert.equal(calmText(reportOf([], 120)), "Only known advisories are checked, so this does not prove the packages are safe.");
  });

  test("Scenario: Nothing urgent", () => {
    assert.equal(calmText(reportOf([finding({ severity: Severity.Moderate })])), "Nothing is malicious, exploited, or critical or high in runtime code, so every update can wait.");
  });

  test("a report with something to fix first has no calm text", () => {
    assert.equal(calmText(reportOf([finding({ severity: Severity.High })])), undefined);
    assert.equal(calmText(reportOf([finding({ severity: Severity.Critical })])), undefined);
  });
});

describe("the wording tables", () => {
  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(SKIPPED_HEADING));
  });
});
