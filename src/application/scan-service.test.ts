import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { FakeAdvisorySource, FakeCatalog, FakeLockfileSource, FakeRegistry, FakeSummarizer, FIRST_ID } from "../../test/application-fakes.ts";
import { completed, ended, failed, setup } from "../../test/application-support.ts";
import { dependency, lockfile, v } from "../../test/domain-support.ts";
import { DependencyAdvisories } from "../domain/advisory-record.ts";
import { DataSource, FailureKind, SourceUnavailableFailure } from "../domain/failure.ts";
import { AdvisoryMatch, AffectedRange } from "../domain/finding.ts";
import { LockfileContents } from "../domain/lockfile.ts";
import { RepoRef } from "../domain/repo-ref.ts";
import { type AnyScan, ScanKind, type ScanStep, STEPS } from "../domain/scan.ts";
import { Verdict } from "../domain/scan-report.ts";
import { Severity } from "../domain/severity.ts";
import { skip, SkippedKind } from "../domain/skipped.ts";
import { ScanFailure } from "./scan-failure.ts";
import { ScanNotFound, StartOutcome } from "./scan-service.ts";
import { Releases } from "../domain/release.ts";

const EXPRESS = RepoRef.of("expressjs", "express");
const KOA = RepoRef.of("koajs", "koa");

const LODASH = dependency("lodash", "4.17.15");
const LODASH_ADVISORY = AdvisoryMatch.of({
  id: "GHSA-35jh-r3h4-6jhm",
  cveAliases: ["CVE-2021-23337"],
  cweIds: [],
  summary: "Command injection in lodash",
  severity: Severity.High,
  malicious: false,
  ranges: [AffectedRange.of({ fixed: v("4.17.21") })],
});

function advisory(id: string, cveAliases: string[] = []): AdvisoryMatch {
  return AdvisoryMatch.of({ id, cveAliases, cweIds: [], summary: id, severity: Severity.Moderate, malicious: false, ranges: [AffectedRange.of({ fixed: v("99.0.0") })] });
}

// Every state saved for the first scan, from before it starts.
function watched(service: ReturnType<typeof setup>["service"]): AnyScan[] {
  const states: AnyScan[] = [];
  service.watch(FIRST_ID, (scan) => states.push(scan));
  return states;
}

// The steps a scan was saved at while running, each once, in order.
function stepsOf(saved: readonly AnyScan[]): ScanStep[] {
  const steps: ScanStep[] = [];
  for (const scan of saved) {
    if (scan.kind === ScanKind.Running && steps.at(-1) !== scan.step) steps.push(scan.step);
  }
  return steps;
}

describe("Requirement: A repository's unfinished scan is reused", () => {
  test("Scenario: Started again while unfinished", () => {
    const { service } = setup({ lockfiles: new FakeLockfileSource(() => Promise.withResolvers<never>().promise) });
    const first = service.start(EXPRESS);
    const other = service.start(KOA);
    const again = service.start(EXPRESS);
    assert.equal(again.scan, service.get(first.scan.id.value), "the second start returns the first scan as it stands");
    assert.notEqual(other.scan.id.value, first.scan.id.value, "another repository gets its own scan");
    assert.deepEqual([first, other, again].map(({ outcome }) => outcome), [StartOutcome.Created, StartOutcome.Created, StartOutcome.Reused]);
  });
});

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("watch gets every saved state, from queued to completed", async () => {
    const { service } = setup();
    const states = watched(service);
    await ended(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual(
      states.map((scan) => `${scan.kind} ${scan.kind === ScanKind.Running ? STEPS.indexOf(scan.step) : "-"}`),
      ["queued -", "running 0", "running 1", "running 2", "running 3", "running 4", "running 5", "completed -"],
    );
  });
});

describe("Requirement: A failed scan keeps its step", () => {
  test("Scenario: Failed at a step", async () => {
    const down = SourceUnavailableFailure.of(DataSource.AdvisoryDatabase);
    const { service, logger } = setup({ advisories: new FakeAdvisorySource(() => Promise.reject(new ScanFailure(down))) });
    const scan = await failed(service, service.start(EXPRESS).scan.id.value);
    assert.equal(scan.step, STEPS[1]);
    assert.equal(scan.failure, down);
    assert.deepEqual(logger.errors, [], "a failure the customer can act on is not logged as an error");
  });

  test("an unexpected error is logged, and the scan fails with nothing of it", async () => {
    const error = new TypeError("Cannot read properties of undefined");
    const { service, logger } = setup({ lockfiles: new FakeLockfileSource(() => Promise.reject(error)) });
    const scan = await failed(service, service.start(EXPRESS).scan.id.value);
    assert.equal(scan.failure.kind, FailureKind.Unexpected);
    assert.deepEqual(logger.errors.map(({ error }) => error), [error]);
  });
});

// bson, critical, comes in through mongodb → mongodb-core, and only mongodb 3.1.13 brings a fixed one.
const BSON = dependency("bson", "1.0.9", {
  direct: false,
  ways: [
    [
      { name: "mongodb", version: v("3.1.1"), range: "^3.1.0" },
      { name: "mongodb-core", version: v("3.1.0"), range: "3.1.0" },
      { name: "bson", version: v("1.0.9"), range: "~1.0.4" },
    ],
  ],
  wanted: ["~1.0.4"],
});
const BSON_ADVISORY = AdvisoryMatch.of({ ...advisory("GHSA-bson"), severity: Severity.Critical, ranges: [AffectedRange.of({ fixed: v("1.1.4") })] });
const release = (version: string, dependencies: Record<string, string> = {}) => ({ version: v(version), dependencies });
const MONGODB_RELEASES = Releases.of(
  new Map([
    ["mongodb", [release("3.1.1", { "mongodb-core": "3.1.0" }), release("3.1.13", { "mongodb-core": "3.1.11" })]],
    ["mongodb-core", [release("3.1.0", { bson: "~1.0.4" }), release("3.1.11", { bson: "^1.1.0" })]],
    ["bson", [release("1.0.9"), release("1.1.4")]],
  ]),
);

describe("Requirement: Fix first actions become changes", () => {
  test("the registry is asked for the names on the ways a refresh does not fix, and the report holds the changes", async () => {
    const registry = new FakeRegistry(MONGODB_RELEASES);
    const { service } = setup({ lockfiles: new FakeLockfileSource(lockfile(BSON)), advisories: new FakeAdvisorySource({ "bson@1.0.9": [BSON_ADVISORY] }), registry });
    const { report } = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual(registry.asked.map((names) => [...names].sort()), [["bson", "mongodb", "mongodb-core"]]);
    assert.deepEqual(report.changes.map(({ kind, name, to }) => `${kind} ${name} ${to?.value}`), ["update mongodb 3.1.13"]);
  });

  test("the registry is not asked when nothing needs it", async () => {
    const registry = new FakeRegistry();
    const { service } = setup({ lockfiles: new FakeLockfileSource(lockfile(LODASH)), advisories: new FakeAdvisorySource({ "lodash@4.17.15": [LODASH_ADVISORY] }), registry });
    await ended(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual(registry.asked, []);
  });
});

describe("Requirement: Registry lookups are bounded", () => {
  test("Scenario: Past the cap", async () => {
    // One urgent nested package, and three that can wait, each through a direct dependency of its own: eight names.
    const nested = (name: string, parent: string) =>
      dependency(name, "1.0.0", { direct: false, ways: [[{ name: parent, version: v("1.0.0"), range: "^1.0.0" }, { name, version: v("1.0.0"), range: "1.0.0" }]], wanted: ["1.0.0"] });
    const waiting = Array.from({ length: 3 }, (_, index) => nested(`wait-${index}`, `parent-${index}`));
    const matches = Object.fromEntries([["urgent@1.0.0", [AdvisoryMatch.of({ ...advisory("GHSA-urgent"), severity: Severity.High })]], ...waiting.map(({ name }) => [`${name}@1.0.0`, [advisory(`GHSA-${name}`)]])]);
    const registry = new FakeRegistry();
    const { service } = setup({ lockfiles: new FakeLockfileSource(lockfile(...waiting, nested("urgent", "app"))), advisories: new FakeAdvisorySource(matches), registry, maxRegistryNames: 3 });
    const scan = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual(registry.asked, [["app", "urgent", "parent-0"]]);
    assert.equal(scan.report.canWaitChanges.length, 3);
    assert.equal(scan.report.changesPastCap, 2, "wait-1 and wait-2; the names app and parent-0 were asked for");
    assert.equal(scan.report.maxRegistryNames, 3);
  });
});

describe("Requirement: The registry never fails a scan", () => {
  test("Scenario: Registry unavailable", async () => {
    const registry = new FakeRegistry(() => Promise.reject(new Error("registry down")));
    const { service, logger } = setup({ lockfiles: new FakeLockfileSource(lockfile(BSON)), advisories: new FakeAdvisorySource({ "bson@1.0.9": [BSON_ADVISORY] }), registry });
    const scan = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.equal(scan.kind, ScanKind.Completed);
    assert.deepEqual(scan.report.changes.map(({ kind, name }) => `${kind} ${name}`), ["package bson"]);
    assert.equal(logger.warnings.length, 1);
    assert.deepEqual(logger.errors, []);
  });
});

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("the report lists what the lockfile skipped, then each skipped advisory once", async () => {
    const lockfileSkipped = [skip(SkippedKind.Git, "left-pad")];
    const advisoriesSkipped = [{ id: "GHSA-gone", kind: SkippedKind.Withdrawn }];
    const { service } = setup({
      lockfiles: new FakeLockfileSource(LockfileContents.of({ dependencies: [dependency("a", "1.0.0"), dependency("b", "1.0.0")], skipped: lockfileSkipped })),
      advisories: new FakeAdvisorySource((dependencies) => Promise.resolve(dependencies.map((dep) => DependencyAdvisories.of({ dependency: dep, advisories: [], skipped: advisoriesSkipped })))),
    });
    const { report } = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual(report.skipped, [...lockfileSkipped, skip(SkippedKind.Withdrawn, "GHSA-gone")]);
    assert.equal(report.packagesChecked, 2);
  });
});

describe("Requirement: Not affecting is a checked answer, not a skip", () => {
  test("Scenario: Advisory that does not affect this version", async () => {
    const elsewhere = AdvisoryMatch.of({ ...advisory("GHSA-only-5x"), ranges: [AffectedRange.of({ introduced: v("5.0.0") })] });
    const partly = advisory("GHSA-partly");
    const skipped = [
      { id: "GHSA-gone", kind: SkippedKind.Withdrawn },
      { id: "GHSA-partly", kind: SkippedKind.RangeNotRead },
    ];
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(LODASH)),
      advisories: new FakeAdvisorySource((dependencies) => Promise.resolve(dependencies.map((dep) => DependencyAdvisories.of({ dependency: dep, advisories: [elsewhere, partly], skipped })))),
    });
    const scan = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual(scan.report.actions[0]?.advisoriesResolved.map(({ id }) => id), ["GHSA-partly"]);
    assert.deepEqual(scan.report.skipped, [skip(SkippedKind.Withdrawn, "GHSA-gone"), skip(SkippedKind.RangeNotRead, "GHSA-partly")]);
  });
});

describe("Requirement: Exploited status comes from KEV", () => {
  const JQUERY = dependency("jquery", "3.4.1");

  test("Scenario: Exploited", async () => {
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(JQUERY)),
      advisories: new FakeAdvisorySource({ "jquery@3.4.1": [advisory("GHSA-jpcq-cgw6-v4j6", ["CVE-2020-11023"])] }),
      catalog: new FakeCatalog(["CVE-2020-11023"]),
    });
    const { report } = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.equal(report.actions[0]?.exploited, true);
    assert.equal(report.verdict, Verdict.Critical);
  });
});

const withLodash = () => ({ lockfiles: new FakeLockfileSource(lockfile(LODASH)), advisories: new FakeAdvisorySource({ "lodash@4.17.15": [LODASH_ADVISORY] }) });
const GROUNDED = ["Today: update [1] from 4.17.15 to 4.17.21, which closes GHSA-35jh-r3h4-6jhm."];
const PLAN = { lines: [], byModel: false }; // the plan's own words, which the presenter builds

describe("Requirement: A model may reword the plan", () => {
  test("the model's grounded lines are the plan", async () => {
    const summarizer = new FakeSummarizer(() => Promise.resolve(GROUNDED));
    const { service } = setup({ ...withLodash(), summarizer });
    const { summary, report } = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual({ lines: summary.lines, byModel: summary.byModel }, { lines: ["Today: update lodash from 4.17.15 to 4.17.21, which closes GHSA-35jh-r3h4-6jhm."], byModel: true });
    assert.equal(summarizer.calls[0], report, "the model is given the report, whose plan it rewords");
  });

  test("a failed answer falls back to the plan's own words and names the cause", async () => {
    const { service, logger } = setup({ ...withLodash(), summarizer: new FakeSummarizer(() => Promise.reject(new Error("The model server answered HTTP 500."))) });
    const { summary } = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.equal(summary.byModel, false);
    assert.match(logger.warnings[0] ?? "", /HTTP 500/);
  });

  test("Scenario: No model configured", async () => {
    const { service } = setup(withLodash());
    const states = watched(service);
    const scan = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.equal(scan.summary.byModel, false);
    assert.ok(stepsOf(states).includes(STEPS[5]!), "the step still runs");
  });
});

describe("Requirement: A malicious or clean report keeps the plan's own words", () => {
  test("Scenario: Malicious or clean report", async () => {
    const mal = AdvisoryMatch.of({ ...advisory("MAL-2025-1"), severity: Severity.Unrated, malicious: true, ranges: [AffectedRange.of({})] });
    const malicious = { lockfiles: new FakeLockfileSource(lockfile(LODASH)), advisories: new FakeAdvisorySource({ "lodash@4.17.15": [mal] }) };
    for (const given of [malicious, {}]) {
      const summarizer = new FakeSummarizer(() => Promise.resolve(GROUNDED));
      const { service } = setup({ ...given, summarizer });
      const { summary } = await completed(service, service.start(EXPRESS).scan.id.value);
      assert.deepEqual({ lines: summary.lines, byModel: summary.byModel }, PLAN);
      assert.equal(summarizer.calls.length, 0, "the model is not asked");
    }
  });
});

describe("Requirement: A model's plan is plain and short", () => {
  test("the server's summary limits hold: a grounded line longer than they allow falls back to the plan's own words", async () => {
    const summarizer = new FakeSummarizer(() => Promise.resolve(GROUNDED));
    const { service } = setup({ ...withLodash(), summarizer, summaryLimits: { maxLineLength: 40, maxSentences: 2 } });
    const { summary } = await completed(service, service.start(EXPRESS).scan.id.value);
    assert.deepEqual({ lines: summary.lines, byModel: summary.byModel }, PLAN);
  });
});

describe("Requirement: The model's plan is grounded", () => {
  test("Scenario: Ungrounded answer", async () => {
    const summarizer = new FakeSummarizer(() => Promise.resolve(["Today: update [1] to 9.9.9."]));
    const { service, logger } = setup({ ...withLodash(), summarizer });
    const id = service.start(EXPRESS).scan.id.value;
    const { summary } = await completed(service, id);
    assert.equal(summarizer.calls.length, 1, "the model was asked, and its answer refused");
    assert.deepEqual({ lines: summary.lines, byModel: summary.byModel }, PLAN);
    assert.equal(logger.warnings.length, 1);
    assert.ok(logger.warnings[0]?.includes(id));
    assert.ok(!logger.warnings[0]?.includes("9.9.9"), "the model's answer is never logged");
  });
});

describe("ScanService", () => {
  test("start returns the queued scan at once, before the lockfile is read", () => {
    const lockfiles = new FakeLockfileSource(() => Promise.withResolvers<never>().promise);
    const { service } = setup({ lockfiles });
    assert.equal(service.start(EXPRESS).scan.kind, ScanKind.Queued, "start does not wait for the lockfile, which never arrives here");
  });

  test("a scan that completed stays completed when saving it throws", async () => {
    const { service, logger } = setup();
    const broken = new Error("a watcher broke");
    service.watch(FIRST_ID, (scan) => {
      if (scan.kind === ScanKind.Completed) throw broken;
    });
    const scan = await ended(service, service.start(EXPRESS).scan.id.value);
    assert.equal(scan.kind, ScanKind.Completed, "it is not failed over its completion");
    assert.equal(logger.errors[0]?.error, broken, "the error is logged");
  });

  test("get refuses an id no scan has, a malformed one included", () => {
    const { service } = setup();
    for (const id of ["019a6c2f-1a2b-7c3d-8e4f-5a6b7c8d9e0f", "garbage"]) assert.throws(() => service.get(id), ScanNotFound, id);
  });
});
