import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding, fixedIn, malicious, v } from "../../../../test/domain-support.ts";
import { EXAMPLE_ADDRESSES } from "../../../../test/example-addresses.ts";
import { bsonUnderMongodb, MONGODB, MONGODB_RELEASES, nested } from "../../../../test/presenter-support.ts";
import { DataSource, RepositoryNotFoundFailure, SourceUnavailableFailure } from "../../../domain/failure.ts";
import { AffectedRange, type Finding } from "../../../domain/finding.ts";
import { Releases } from "../../../domain/change.ts";
import { reportOf } from "../../../domain/build-report.ts";
import { prioritize, rankActions } from "../../../domain/prioritize.ts";
import { RepoRef } from "../../../domain/repo-ref.ts";
import { type AnyScan, Scan } from "../../../domain/scan.ts";
import { ScanId } from "../../../domain/scan-id.ts";
import { Severity } from "../../../domain/severity.ts";
import { skip, SkippedKind } from "../../../domain/skipped.ts";
import { Summary, SUMMARY_LIMITS } from "../../../domain/summary.ts";
import { npmVersionScheme } from "../../outbound/npm/version-scheme.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { type ChangeView, type PackageView, presentReport, presentScan, type ScanView } from "./present.ts";

const ID = "019a6c2e-7c1f-7e3a-9b1d-4f2a8c3e5d10";
const queued = () => Scan.create(ScanId.of(ID), RepoRef.of("expressjs", "express"));
// A scan as the API shows it, its repository on github.com.
const shown = (scan: AnyScan): ScanView => presentScan(scan, gitHubAddressScheme);
const STEPS = [
  { step: "reading-lockfile", label: "Reading package-lock.json" },
  { step: "looking-up-advisories", label: "Looking up advisories" },
  { step: "checking-exploited", label: "Checking known exploited" },
  { step: "finding-updates", label: "Finding the right updates" },
  { step: "ranking", label: "Ranking" },
  { step: "writing-summary", label: "Writing the summary" },
];

const LODASH = finding({ name: "lodash", version: "4.17.15", id: "GHSA-35jh-r3h4-6jhm", summary: "Command injection", ranges: [AffectedRange.of({ fixed: v("4.17.21") })] });
const REPORT = prioritize([LODASH], 10, [], npmVersionScheme, Releases.none());
const DOWN = SourceUnavailableFailure.of(DataSource.LockfileHost);
const noFix = [AffectedRange.of({})];

const presented = (findings: readonly Finding[], releases = Releases.none()) => presentReport(prioritize(findings, 10, [], npmVersionScheme, releases));

// A presented change, and one package in its Details.
type ChangeAndPackage = { readonly change: ChangeView; readonly pkg: PackageView };

// The presented change that fixes `name`, whichever list it is in, and that package in its Details.
function changeFixing(name: string, findings: readonly Finding[]): ChangeAndPackage {
  const report = presented(findings);
  const changes = [report.start, ...report.doNow, ...report.thisWeek, ...report.waiting];
  const change = changes.find((each) => each?.packages.some((pkg) => pkg.name === name));
  const pkg = change?.packages.find((each) => each.name === name);
  assert.ok(change && pkg, `no change fixes ${name}`);
  return { change, pkg };
}

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("a queued scan lists the six steps and has no current one", () => {
    assert.deepEqual(shown(queued()), { id: ID, repo: { owner: "expressjs", name: "express", url: "github.com/expressjs/express" }, status: "queued", ended: false, steps: STEPS, stepIndex: undefined, reason: undefined, report: undefined });
  });

  test("Scenario: Running", () => {
    const scan = shown(queued().start().advance());
    assert.equal(scan.status, "running");
    assert.equal(scan.stepIndex, 1);
    assert.equal(scan.steps[scan.stepIndex]?.label, "Looking up advisories");
  });

  test("a completed scan is shown at the step it completed at, with its report", () => {
    const scan = shown(queued().start().advance().complete(REPORT, Summary.plan()));
    assert.deepEqual([scan.stepIndex, scan.reason, scan.report?.headline], [1, undefined, "Make 1 update"]);
  });

  test("a failed scan gives the reason for its failure, and no report", () => {
    const scan = shown(queued().start().fail(DOWN));
    assert.deepEqual([scan.reason, scan.report], ["GitHub is unavailable right now. Try again in a few minutes.", undefined]);
  });

  test("every status gives every key, in the same order", () => {
    const statuses = [queued(), queued().start(), queued().start().complete(REPORT, Summary.plan()), queued().fail(DOWN)];
    for (const scan of statuses) {
      assert.deepEqual(Object.keys(shown(scan)), ["id", "repo", "status", "ended", "steps", "stepIndex", "reason", "report"], scan.kind);
    }
  });
});

describe("the scan's repository", () => {
  test("its address, and the reason it was not found, come from the address scheme passed in", () => {
    const scan = presentScan(queued().fail(RepositoryNotFoundFailure.of()), EXAMPLE_ADDRESSES);
    assert.equal(scan.repo.url, "example.com/expressjs/express");
    assert.equal(scan.reason, "example.com/expressjs/express was not found. Check the URL; only public repositories can be scanned.");
  });
});

describe("Requirement: A failed scan keeps its step", () => {
  test("Scenario: Failed at a step", () => {
    const scan = shown(queued().start().advance().fail(DOWN));
    assert.equal(scan.status, "failed");
    assert.equal(scan.stepIndex, 1);
  });

  test("a scan that failed while queued has no step index", () => {
    assert.equal(shown(queued().fail(DOWN)).stepIndex, undefined);
  });
});

describe("Requirement: A model may reword the plan", () => {
  test("Scenario: AI-written badge", () => {
    const lines = ["Today: update [1] to 4.17.21, which closes GHSA-35jh-r3h4-6jhm."];
    const scan = queued().start().complete(REPORT, Summary.of(REPORT, lines, SUMMARY_LIMITS));
    assert.deepEqual(shown(scan).report?.plan, { lines: ["Today: update lodash to 4.17.21, which closes GHSA-35jh-r3h4-6jhm."], byModel: true });
  });

  test("Scenario: No model configured", () => {
    const scan = queued().start().complete(REPORT, Summary.plan());
    assert.deepEqual(shown(scan).report?.plan, { lines: ["Today: update lodash to 4.17.21."], byModel: false });
  });
});

describe("the report's words", () => {
  test("are the phrases for its verdict, in a fixed order of keys", () => {
    const report = presented([finding({ name: "a", ranges: fixedIn("1.0.1") }), finding({ name: "x", id: "C1", severity: Severity.Critical, dev: true })]);
    const { verdict, headline, context, note, calm, bar, skippedCount, pastCap } = report;
    assert.deepEqual(
      { verdict, headline, context, note, calm, bar, skippedCount, pastCap },
      {
        verdict: "high",
        headline: "Make 1 update",
        context: ["1 vulnerable package", "the update is drop-in"],
        note: "1 critical advisory can wait because it is only used in development.",
        calm: undefined,
        bar: [
          { part: "remove", count: 0, label: "remove" },
          { part: "urgent", count: 1, label: "urgent update" },
          { part: "can-wait", count: 1, label: "can wait" },
          { part: "skipped", count: 0, label: "skipped" },
        ],
        skippedCount: 0,
        pastCap: undefined,
      },
    );
    assert.deepEqual(Object.keys(report), ["verdict", "headline", "context", "note", "calm", "plan", "bar", "skippedCount", "pastCap", "start", "doNow", "doNowNote", "thisWeek", "thisWeekNote", "waiting", "skipped"]);
  });
});

describe("Requirement: Registry lookups are bounded", () => {
  test("a report with changes past the cap carries the cap line", () => {
    const underParent = (name: string, parent: string) => nested(name, "1.0.0", "1.0.1", [[parent, name]], ["1.0.0"]);
    const ranked = rankActions([underParent("qs", "express"), underParent("ms", "connect")], npmVersionScheme);
    const report = presentReport(reportOf(ranked, 10, [], npmVersionScheme, Releases.none(), 1));
    assert.equal(report.pastCap, "1 change names the package itself: Shortlist looks up upgrade paths for the first 1 package, most urgent first.");
  });
});

describe("Requirement: A change's Details", () => {
  test("a change is plain strings: versions, words and its advisories", () => {
    assert.deepEqual(presentReport(REPORT).start, {
      key: "update lodash",
      title: "Update lodash to 4.17.21",
      risk: "High",
      tone: "high",
      fixes: "1 issue",
      difficulty: "drop-in",
      tag: "Drop-in",
      tagShort: "Drop-in",
      how: "Run `npm install lodash@4.17.21`.",
      more: undefined,
      note: undefined,
      warning: undefined,
      packages: [
        {
          name: "lodash",
          from: "4.17.15",
          to: "4.17.21",
          path: "direct dependency",
          advisories: [{ id: "GHSA-35jh-r3h4-6jhm", summary: "Command injection", plain: undefined, nofix: undefined }],
        },
      ],
    });
  });

  test("advisories without a fix are listed as no fix yet", () => {
    const partly = presented([LODASH, finding({ name: "lodash", version: "4.17.15", id: "GHSA-open", ranges: noFix })]);
    const advisories = partly.start?.packages[0]?.advisories ?? [];
    assert.deepEqual(advisories.filter(({ nofix }) => nofix === "no fix yet").map(({ id }) => id), ["GHSA-open"]);
  });

  test("an advisory carries its plain sentence beside its summary", () => {
    const report = presented([finding({ name: "qs", id: "GHSA-qs", summary: "Prototype pollution in qs", cweIds: ["CWE-1321"] })]);
    assert.deepEqual(report.start?.packages[0]?.advisories[0], { id: "GHSA-qs", summary: "Prototype pollution in qs", plain: "Attackers can change how your app's objects behave", nofix: undefined });
  });

  test("Scenario: Parent upgrade details", () => {
    assert.deepEqual(presented([bsonUnderMongodb(), MONGODB], Releases.of(MONGODB_RELEASES)).start?.packages, [
      {
        name: "bson",
        from: "1.0.9",
        to: "1.1.4",
        path: "via mongodb → mongodb-core → bson",
        advisories: [{ id: "GHSA-bson", summary: "Deserialization of Untrusted Data in bson", plain: "Crafted data can run attackers' code when your app loads it", nofix: undefined }],
      },
      {
        name: "mongodb",
        from: "2.2.36",
        to: "3.1.13",
        path: "direct dependency",
        advisories: [{ id: "GHSA-mongodb", summary: "Denial of Service in mongodb", plain: "A crafted input can crash your server", nofix: undefined }],
      },
    ]);
  });
});

describe("Requirement: Findings become actions", () => {
  test("Scenario: One update fixes several issues", () => {
    const lodash = [finding({ name: "lodash", version: "4.17.15", id: "A", ranges: fixedIn("4.17.19") }), finding({ name: "lodash", version: "4.17.15", id: "B", ranges: fixedIn("4.17.21") })];
    const { change, pkg } = changeFixing("lodash", lodash);
    assert.deepEqual(
      { title: change.title, pkg: `${pkg.name} ${pkg.from} → ${pkg.to}`, advisories: pkg.advisories.map(({ id }) => id) },
      { title: "Update lodash to 4.17.21", pkg: "lodash 4.17.15 → 4.17.21", advisories: ["A", "B"] },
    );
  });

  test("Scenario: No fix", () => {
    const { pkg } = changeFixing("marked", [finding({ name: "marked", version: "0.3.5", id: "GHSA-open", ranges: noFix })]);
    assert.deepEqual([pkg.to, pkg.advisories.map(({ id, nofix }) => `${id}: ${nofix}`)], [undefined, ["GHSA-open: no fix yet"]]);
  });

  test("a malicious change carries the warning, and another change none", () => {
    const { change } = changeFixing("chalk", [malicious({ name: "chalk", version: "5.6.1" })]);
    assert.equal(change.warning, "Its install scripts may already have run on developer machines and in CI. Treat those as compromised and rotate their secrets.");
    assert.equal(changeFixing("qs", [finding({ name: "qs", exploited: true })]).change.warning, undefined);
  });

  test("a refresh that removes a malicious package carries the warning, and a parent upgrade none", () => {
    const fsevents = nested("fsevents", "1.2.9", "1.2.11", [["nodemon", "chokidar", "fsevents"]], ["^1.2.7"], { id: "MAL-2023-1", malicious: true, severity: Severity.Unrated });
    const minimist = nested("minimist", "1.2.0", "1.2.6", [["grunt", "minimist"]], ["^1.2.0"]);
    const refresh = presented([fsevents, minimist]).start;
    assert.deepEqual([refresh?.title, refresh?.warning], ["Remove fsevents 1.2.9", "Its install scripts may already have run on developer machines and in CI. Treat those as compromised and rotate their secrets."]);
    const upgrade = presented([bsonUnderMongodb(), MONGODB], Releases.of(MONGODB_RELEASES)).start;
    assert.deepEqual([upgrade?.title, upgrade?.warning], ["Update mongodb to 3.1.13", undefined]);
  });
});

describe("Requirement: Start here and Do now", () => {
  test("the report gives its verdict and its changes in rank order", () => {
    const report = presented([finding({ name: "b" }), finding({ name: "a" }), finding({ name: "c", severity: Severity.Moderate })]);
    assert.equal(report.verdict, "high");
    assert.deepEqual([report.start, ...report.doNow, ...report.thisWeek].map((change) => change?.packages[0]?.name), ["a", "b"]);
    assert.deepEqual(report.waiting.map((change) => change.packages[0]?.name), ["c"]);
  });

  test("Do now and This week are split, with how many are drop-ins and how many may need code changes", () => {
    const report = presented([finding({ name: "a", severity: Severity.Critical }), finding({ name: "b", ranges: fixedIn("1.0.1") }), finding({ name: "c", ranges: fixedIn("1.0.2") }), finding({ name: "d", ranges: fixedIn("2.0.0") })]);
    assert.equal(report.start?.title, "Update a to 99.0.0");
    assert.deepEqual(report.doNow.map(({ title }) => title), ["Update b to 1.0.1", "Update c to 1.0.2"]);
    assert.equal(report.doNowNote, "2 drop-in");
    assert.deepEqual(report.thisWeek.map(({ title }) => title), ["Update d to 2.0.0"]);
    assert.equal(report.thisWeekNote, "all may need code changes");
  });

  test("with nothing to do now, the first change of this week starts", () => {
    const report = presented([finding({ name: "d", ranges: fixedIn("2.0.0") }), finding({ name: "e", ranges: fixedIn("3.0.0") })]);
    assert.equal(report.start?.title, "Update d to 2.0.0");
    assert.deepEqual(report.doNow, []);
    assert.equal(report.doNowNote, undefined);
    assert.deepEqual(report.thisWeek.map(({ title }) => title), ["Update e to 3.0.0"]);
  });

  test("a clean report has no change to start with", () => {
    const report = presented([]);
    assert.deepEqual([report.start, report.doNow, report.thisWeek, report.waiting], [undefined, [], [], []]);
  });
});

describe("Requirement: Everything else is folded", () => {
  test("Scenario: Skipped items explained", () => {
    const skipped = [skip(SkippedKind.Git, "from-git"), skip(SkippedKind.InvalidVersion, "odd", "github:user/repo"), skip(SkippedKind.Git, "other-git"), skip(SkippedKind.Withdrawn, "GHSA-gone"), skip(SkippedKind.NotFound, "GHSA-missing")];
    const report = presentReport(prioritize([], 10, skipped, npmVersionScheme, Releases.none()));
    assert.equal(report.skippedCount, 5);
    assert.deepEqual(report.skipped, [
      {
        kind: "Git dependencies",
        items: [
          { subject: "from-git", reason: "comes from a git repository, so there's no registry version to check" },
          { subject: "other-git", reason: "comes from a git repository, so there's no registry version to check" },
        ],
      },
      { kind: "Versions we can't read", items: [{ subject: "odd", reason: "version `github:user/repo` isn't a version number we can check" }] },
      { kind: "Withdrawn advisories", items: [{ subject: "GHSA-gone", reason: "advisory was withdrawn by its publisher" }] },
      { kind: "Advisories we couldn't find", items: [{ subject: "GHSA-missing", reason: "advisory details could not be found" }] },
    ]);
  });
});
