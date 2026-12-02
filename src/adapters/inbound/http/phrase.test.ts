import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { EXAMPLE_ADDRESSES, finding, fixedIn, malicious } from "../../../../test/domain-support.ts";
import { nested, reportOf } from "../../../../test/presenter-support.ts";
import {
  type AnyFailure,
  DataSource,
  LockfileVersionFailure,
  NoLockfileFailure,
  RateLimitedFailure,
  RepositoryNotFoundFailure,
  SourceUnavailableFailure,
  UnexpectedFailure,
} from "../../../domain/failure.ts";
import type { Finding } from "../../../domain/finding.ts";
import { Releases } from "../../../domain/change.ts";
import { reportOf as cappedReportOf } from "../../../domain/build-report.ts";
import { rankActions } from "../../../domain/prioritize.ts";
import { RepoRef } from "../../../domain/repo-ref.ts";
import { STEPS } from "../../../domain/scan.ts";
import { Severity } from "../../../domain/severity.ts";
import { SkippedKind } from "../../../domain/skipped.ts";
import { npmVersionScheme } from "../../outbound/npm/version-scheme.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import {
  barParts,
  calmText,
  contextParts,
  failureReasons,
  headline,
  pastCapText,
  SKIPPED_HEADING,
  STEP_LABEL,
  verdictNote,
} from "./phrase.ts";

const EXPRESS = RepoRef.of("expressjs", "express");
const reasonFor = (failure: AnyFailure) => failure.match(failureReasons(EXPRESS, gitHubAddressScheme));

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("each step has its label, in order", () => {
    assert.deepEqual(STEPS.map((step) => STEP_LABEL[step]), [
      "Reading package-lock.json",
      "Looking up advisories",
      "Checking known exploited",
      "Finding the right updates",
      "Ranking",
      "Writing the summary",
    ]);
  });

  test("Scenario: No npm lockfile", () => {
    assert.equal(reasonFor(NoLockfileFailure.of()), "No package-lock.json at the repository root. Only npm's package-lock.json is read: run npm install, commit package-lock.json and scan again.");
  });

  test("Scenario: Rate limited", () => {
    assert.equal(reasonFor(RateLimitedFailure.of()), "GitHub is rate-limiting requests. Setting GITHUB_TOKEN raises the limit; try again in an hour.");
  });

  test("a source that cannot be used is named, and the customer asked to try again", () => {
    const named = Object.values(DataSource).map((source) => reasonFor(SourceUnavailableFailure.of(source)));
    assert.deepEqual(named, [
      "GitHub is unavailable right now. Try again in a few minutes.",
      "OSV.dev is unavailable right now. Try again in a few minutes.",
      "The CISA KEV catalog is unavailable right now. Try again in a few minutes.",
    ]);
  });

  test("a repository not found is named, with what to check", () => {
    assert.equal(reasonFor(RepositoryNotFoundFailure.of()), "github.com/expressjs/express was not found. Check the URL; only public repositories can be scanned.");
  });

  test("a repository not found is named by the address scheme passed in", () => {
    const reason = RepositoryNotFoundFailure.of().match(failureReasons(EXPRESS, EXAMPLE_ADDRESSES));
    assert.equal(reason, "example.com/expressjs/express was not found. Check the URL; only public repositories can be scanned.");
  });

  test("a lockfile npm 7 did not write says how to regenerate it", () => {
    assert.equal(reasonFor(LockfileVersionFailure.of()), "package-lock.json must be lockfile version 2 or 3. Regenerate it with npm 7 or later (npm install --package-lock-only) and commit it.");
  });

  test("an unexpected failure gets the generic reason, with nothing of the error", () => {
    assert.equal(reasonFor(UnexpectedFailure.of()), "Something went wrong on our side. Scan again.");
  });

  test("the reasons cannot be changed", () => {
    assert.ok(Object.isFrozen(failureReasons(EXPRESS, gitHubAddressScheme)));
  });
});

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

describe("Requirement: The proportion bar", () => {
  test("the bar counts remove changes, as the headline counts malicious packages: two in one refresh are one remove", () => {
    const bad = (name: string) =>
      nested(name, "1.2.9", "1.2.11", [["nodemon", name]], ["^1.2.7"], { id: `MAL-${name}`, malicious: true, severity: Severity.Unrated });
    const report = reportOf([bad("fsevents"), bad("chokidar")]);
    assert.equal(headline(report), "Remove 2 malicious packages");
    assert.deepEqual(
      barParts(report).map(({ part, count, label }) => `${part}: ${count} ${label}`),
      ["remove: 1 remove", "urgent: 0 urgent updates", "can-wait: 0 can wait", "skipped: 0 skipped"],
    );
  });

  test("one urgent update is named in the singular, and the parts cannot be changed", () => {
    const parts = barParts(reportOf([finding({ name: "a" })]));
    assert.equal(parts[1]?.label, "urgent update");
    assert.ok([parts, ...parts].every(Object.isFrozen));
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
    assert.ok([STEP_LABEL, SKIPPED_HEADING].every(Object.isFrozen));
  });
});
