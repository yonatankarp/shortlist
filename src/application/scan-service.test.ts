import { describe, test } from "node:test";
import assert from "node:assert/strict";
import {
  completed,
  dependency,
  ended,
  failed,
  FakeAdvisorySource,
  FakeCatalog,
  FakeLockfileSource,
  FakeRegistry,
  FakeSummarizer,
  FIRST_ID,
  lockfile,
  setup,
} from "../../test/application-support.ts";
import { distinctAdvisories, v } from "../../test/domain-support.ts";
import { AffectedRange } from "../domain/finding.ts";
import { RepoRef } from "../domain/repo-ref.ts";
import { type AnyScan, ScanKind, type ScanStep, STEPS } from "../domain/scan.ts";
import { Verdict } from "../domain/scan-report.ts";
import { Severity } from "../domain/severity.ts";
import { skip, SkippedKind } from "../domain/skipped.ts";
import type { AdvisoryMatch, DependencyAdvisories } from "./ports.ts";
import { DataSource, ScanFailure, ScanFailureKind } from "./scan-failure.ts";
import { ScanNotFound } from "./scan-service.ts";

const EXPRESS = RepoRef.of("expressjs", "express");

const LODASH = dependency("lodash", "4.17.15");
const LODASH_ADVISORY: AdvisoryMatch = {
  id: "GHSA-35jh-r3h4-6jhm",
  cveAliases: ["CVE-2021-23337"],
  cweIds: [],
  summary: "Command injection in lodash",
  severity: Severity.High,
  malicious: false,
  ranges: [AffectedRange.of({ fixed: v("4.17.21") })],
};

function advisory(id: string, cveAliases: string[] = []): AdvisoryMatch {
  return { id, cveAliases, cweIds: [], summary: id, severity: Severity.Moderate, malicious: false, ranges: [AffectedRange.of({ fixed: v("99.0.0") })] };
}

function failingWith(failure: ScanFailure | Error) {
  return new FakeLockfileSource(() => Promise.reject(failure));
}

async function failureReason(given: Parameters<typeof setup>[0]): Promise<string | undefined> {
  const { service } = setup(given);
  return (await failed(service, service.start(EXPRESS).id.value)).reason;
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

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("Scenario: Steps in order", async () => {
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(LODASH)),
      advisories: new FakeAdvisorySource({ "lodash@4.17.15": [LODASH_ADVISORY] }),
    });
    const states = watched(service);
    const scan = await ended(service, service.start(EXPRESS).id.value);
    assert.deepEqual(stepsOf(states), STEPS);
    assert.equal(scan.kind, ScanKind.Completed);
  });

  test("watch gets every saved state, from queued to completed", async () => {
    const { service } = setup();
    const states = watched(service);
    await ended(service, service.start(EXPRESS).id.value);
    assert.deepEqual(
      states.map((scan) => `${scan.kind} ${scan.kind === ScanKind.Running ? STEPS.indexOf(scan.step) : "-"}`),
      ["queued -", "running 0", "running 1", "running 2", "running 3", "running 4", "running 5", "completed -"],
    );
  });
});

// bson, critical, comes in through mongodb → mongodb-core, and only mongodb 3.1.13 brings a fixed one.
const BSON = dependency("bson", "1.0.9", {
  direct: false,
  path: ["mongodb", "mongodb-core", "bson"],
  ways: [
    [
      { name: "mongodb", version: v("3.1.1"), range: "^3.1.0" },
      { name: "mongodb-core", version: v("3.1.0"), range: "3.1.0" },
      { name: "bson", version: v("1.0.9"), range: "~1.0.4" },
    ],
  ],
  wanted: ["~1.0.4"],
});
const BSON_ADVISORY: AdvisoryMatch = { ...advisory("GHSA-bson"), severity: Severity.Critical, ranges: [AffectedRange.of({ fixed: v("1.1.4") })] };
const release = (version: string, dependencies: Record<string, string> = {}) => ({ version: v(version), dependencies });
const MONGODB_RELEASES = new Map([
  ["mongodb", [release("3.1.1", { "mongodb-core": "3.1.0" }), release("3.1.13", { "mongodb-core": "3.1.11" })]],
  ["mongodb-core", [release("3.1.0", { bson: "~1.0.4" }), release("3.1.11", { bson: "^1.1.0" })]],
  ["bson", [release("1.0.9"), release("1.1.4")]],
]);

describe("Requirement: Fix first actions become changes", () => {
  test("the registry is asked for the names on the ways a refresh does not fix, and the report holds the changes", async () => {
    const registry = new FakeRegistry(MONGODB_RELEASES);
    const { service } = setup({ lockfiles: new FakeLockfileSource(lockfile(BSON)), advisories: new FakeAdvisorySource({ "bson@1.0.9": [BSON_ADVISORY] }), registry });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.deepEqual(registry.asked.map((names) => [...names].sort()), [["bson", "mongodb", "mongodb-core"]]);
    assert.deepEqual(report?.changes.map(({ kind, name, to }) => `${kind} ${name} ${to?.value}`), ["update mongodb 3.1.13"]);
  });

  test("the registry is not asked when nothing needs it", async () => {
    const registry = new FakeRegistry();
    const { service } = setup({ lockfiles: new FakeLockfileSource(lockfile(LODASH)), advisories: new FakeAdvisorySource({ "lodash@4.17.15": [LODASH_ADVISORY] }), registry });
    await ended(service, service.start(EXPRESS).id.value);
    assert.deepEqual(registry.asked, []);
  });
});

describe("Requirement: Registry lookups are bounded", () => {
  test("a scan asks for at most 150 names, the urgent changes' first, and a package past the cap is its own update", async () => {
    // One urgent nested package, and 200 that can wait, each through a direct dependency of its own.
    const nested = (name: string, parent: string) =>
      dependency(name, "1.0.0", { direct: false, path: [parent, name], ways: [[{ name: parent, version: v("1.0.0"), range: "^1.0.0" }, { name, version: v("1.0.0"), range: "1.0.0" }]], wanted: ["1.0.0"] });
    const waiting = Array.from({ length: 200 }, (_, index) => nested(`wait-${index}`, `parent-${index}`));
    const matches = Object.fromEntries([["urgent@1.0.0", [{ ...advisory("GHSA-urgent"), severity: Severity.High }]], ...waiting.map(({ name }) => [`${name}@1.0.0`, [advisory(`GHSA-${name}`)]])]);
    const registry = new FakeRegistry();
    const { service } = setup({ lockfiles: new FakeLockfileSource(lockfile(nested("urgent", "app"), ...waiting)), advisories: new FakeAdvisorySource(matches), registry });
    const scan = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(scan.kind, ScanKind.Completed);
    assert.equal(registry.asked.length, 1);
    assert.equal(registry.asked[0]?.length, 150);
    assert.deepEqual(registry.asked[0]?.slice(0, 2), ["app", "urgent"]);
    assert.equal(scan.report?.canWaitChanges.length, 200);
  });
});

describe("Requirement: The registry never fails a scan", () => {
  test("Scenario: Registry unavailable", async () => {
    const registry = new FakeRegistry(() => Promise.reject(new Error("registry down")));
    const { service, logger } = setup({ lockfiles: new FakeLockfileSource(lockfile(BSON)), advisories: new FakeAdvisorySource({ "bson@1.0.9": [BSON_ADVISORY] }), registry });
    const scan = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(scan.kind, ScanKind.Completed);
    assert.deepEqual(scan.report?.changes.map(({ kind, name }) => `${kind} ${name}`), ["package bson"]);
    assert.equal(logger.warnings.length, 1);
    assert.deepEqual(logger.errors, []);
  });
});

describe("Requirement: A scan completes with the ranked report", () => {
  test("Scenario: Report of a scan", async () => {
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(dependency("express", "4.21.2"), LODASH, dependency("mocha", "10.2.0", { dev: true }))),
      advisories: new FakeAdvisorySource({ "lodash@4.17.15": [LODASH_ADVISORY] }),
    });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(report?.packagesChecked, 3);
    assert.equal(report && distinctAdvisories(report), 1);
  });

  test("Scenario: Development only once per package", async () => {
    const { service } = setup({
      lockfiles: new FakeLockfileSource(
        lockfile(
          dependency("ms", "2.1.3", { direct: false, dev: true }),
          dependency("ms", "2.1.3", { direct: false }),
          dependency("mocha", "10.2.0", { dev: true }),
          dependency("mocha", "10.2.0", { direct: false, dev: true }),
        ),
      ),
    });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(report?.packagesChecked, 2);
  });

  test("packages checked counts distinct name and version pairs, and the lockfile's skipped entries are carried over", async () => {
    const skipped = [skip(SkippedKind.Git, "left-pad"), skip(SkippedKind.InvalidVersion, "is-odd", "github:user/repo")];
    const { service } = setup({
      lockfiles: new FakeLockfileSource({ ...lockfile(LODASH, dependency("lodash", "4.17.15", { direct: false }), dependency("qs", "6.5.2")), skipped }),
    });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(report?.packagesChecked, 2);
    assert.deepEqual(report?.skipped, skipped);
  });
});

describe("Requirement: Advisories come from OSV.dev", () => {
  test("Scenario: Matched advisory becomes a finding", async () => {
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(LODASH)),
      advisories: new FakeAdvisorySource({ "lodash@4.17.15": [LODASH_ADVISORY] }),
    });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    const [action] = report?.actions ?? [];
    assert.equal(action?.name, "lodash");
    assert.equal(action?.from.value, "4.17.15");
    assert.equal(action?.to?.value, "4.17.21");
    assert.equal(action?.severity, Severity.High);
    assert.deepEqual(
      action?.advisoriesResolved.map(({ id, cveAliases, severity }) => ({ id, cveAliases, severity })),
      [{ id: "GHSA-35jh-r3h4-6jhm", cveAliases: ["CVE-2021-23337"], severity: Severity.High }],
    );
  });

  test("Scenario: Exact affected versions", async () => {
    const chalk = dependency("chalk", "5.6.1");
    const exact = { introduced: v("5.6.1"), lastAffected: v("5.6.1") };
    const mal = { ...advisory("MAL-2025-46969"), severity: Severity.Unrated, malicious: true, ranges: [AffectedRange.of(exact)] };
    const { service } = setup({ lockfiles: new FakeLockfileSource(lockfile(chalk)), advisories: new FakeAdvisorySource({ "chalk@5.6.1": [mal] }) });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(report && distinctAdvisories(report), 1);
    assert.equal(report?.actions[0]?.malicious, true);
    assert.equal(report?.verdict, Verdict.Critical, "not clean");
  });

  test("Scenario: Advisory that does not affect this version", async () => {
    const elsewhere = { ...advisory("GHSA-only-5x"), ranges: [AffectedRange.of({ introduced: v("5.0.0") })] };
    const partly = advisory("GHSA-partly");
    const skipped = [
      { id: "GHSA-gone", kind: SkippedKind.Withdrawn },
      { id: "GHSA-partly", kind: SkippedKind.RangeNotRead },
    ];
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(LODASH)),
      advisories: new FakeAdvisorySource((dependencies) => Promise.resolve(dependencies.map((dep) => ({ dependency: dep, advisories: [elsewhere, partly], skipped })))),
    });
    const scan = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(scan.kind, ScanKind.Completed);
    assert.deepEqual(scan.report?.actions[0]?.advisoriesResolved.map(({ id }) => id), ["GHSA-partly"]);
    assert.deepEqual(scan.report?.skipped, [skip(SkippedKind.Withdrawn, "GHSA-gone"), skip(SkippedKind.RangeNotRead, "GHSA-partly")]);
  });

  test("each skipped advisory is listed once, under the first cause that applies", async () => {
    const answers: Record<string, DependencyAdvisories["skipped"]> = {
      a: [{ id: "GHSA-gone", kind: SkippedKind.Withdrawn }, { id: "GHSA-lost", kind: SkippedKind.RangeNotRead }],
      b: [{ id: "GHSA-gone", kind: SkippedKind.Withdrawn }, { id: "GHSA-lost", kind: SkippedKind.NoReadableRange }],
    };
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(dependency("a", "1.0.0"), dependency("b", "1.0.0"))),
      advisories: new FakeAdvisorySource((dependencies) =>
        Promise.resolve(dependencies.map((dep): DependencyAdvisories => ({ dependency: dep, advisories: [], skipped: answers[dep.name] ?? [] }))),
      ),
    });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.deepEqual(report?.skipped, [skip(SkippedKind.Withdrawn, "GHSA-gone"), skip(SkippedKind.NoReadableRange, "GHSA-lost")]);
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
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(report?.actions[0]?.exploited, true);
    assert.equal(report?.verdict, Verdict.Critical);
  });

  test("Scenario: CVE not listed", async () => {
    const { service } = setup({
      lockfiles: new FakeLockfileSource(lockfile(JQUERY)),
      advisories: new FakeAdvisorySource({ "jquery@3.4.1": [advisory("GHSA-no-alias"), advisory("GHSA-unlisted", ["CVE-2021-0001"])] }),
      catalog: new FakeCatalog(["CVE-2020-11023"]),
    });
    const { report } = await completed(service, service.start(EXPRESS).id.value);
    assert.deepEqual(
      report?.actions[0]?.advisoriesResolved.map(({ exploited }) => exploited),
      [false, false],
    );
    assert.equal(report?.actions[0]?.exploited, false);
  });
});

describe("Requirement: The plan", () => {
  const withLodash = () => ({ lockfiles: new FakeLockfileSource(lockfile(LODASH)), advisories: new FakeAdvisorySource({ "lodash@4.17.15": [LODASH_ADVISORY] }) });
  const GROUNDED = ["Today: update [1] from 4.17.15 to 4.17.21, which closes GHSA-35jh-r3h4-6jhm."];
  const PLAN = { lines: [], byModel: false }; // the plan's own words, which the presenter builds

  test("Scenario: AI-written badge: the model's grounded lines are the plan", async () => {
    const summarizer = new FakeSummarizer(() => Promise.resolve(GROUNDED));
    const { service } = setup({ ...withLodash(), summarizer });
    const { summary, report } = await completed(service, service.start(EXPRESS).id.value);
    assert.deepEqual({ lines: summary?.lines, byModel: summary?.byModel }, { lines: ["Today: update lodash from 4.17.15 to 4.17.21, which closes GHSA-35jh-r3h4-6jhm."], byModel: true });
    assert.equal(summarizer.calls[0], report, "the model is given the report, whose plan it rewords");
  });

  test("Scenario: Ungrounded answer", async () => {
    const summarizer = new FakeSummarizer(() => Promise.resolve(["Today: update [1] to 9.9.9."]));
    const { service, logger } = setup({ ...withLodash(), summarizer });
    const id = service.start(EXPRESS).id.value;
    const { summary, kind } = await completed(service, id);
    assert.equal(kind, ScanKind.Completed);
    assert.equal(summarizer.calls.length, 1, "the model was asked, and its answer refused");
    assert.deepEqual({ lines: summary?.lines, byModel: summary?.byModel }, PLAN);
    assert.equal(logger.warnings.length, 1);
    assert.ok(logger.warnings[0]?.includes(id));
    assert.ok(!logger.warnings[0]?.includes("9.9.9"), "the model's answer is never logged");
  });

  test("the server's summary limits hold: a grounded line longer than they allow falls back to the plan's own words", async () => {
    const summarizer = new FakeSummarizer(() => Promise.resolve(GROUNDED));
    const { service } = setup({ ...withLodash(), summarizer, summaryLimits: { maxLineLength: 40, maxSentences: 2 } });
    const { summary } = await completed(service, service.start(EXPRESS).id.value);
    assert.deepEqual({ lines: summary?.lines, byModel: summary?.byModel }, PLAN);
  });

  test("a failed answer falls back to the plan's own words and names the cause", async () => {
    const { service, logger } = setup({ ...withLodash(), summarizer: new FakeSummarizer(() => Promise.reject(new Error("The model server answered HTTP 500."))) });
    const { summary } = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(summary?.byModel, false);
    assert.match(logger.warnings[0] ?? "", /HTTP 500/);
  });

  test("Scenario: No model configured", async () => {
    const { service } = setup(withLodash());
    const states = watched(service);
    const scan = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(scan.summary?.byModel, false);
    assert.ok(stepsOf(states).includes(STEPS[5]!), "the step still runs");
  });

  test("a report with a malicious action, or with no actions, gets the plan's own words without asking the model", async () => {
    const mal = { ...advisory("MAL-2025-1"), severity: Severity.Unrated, malicious: true, ranges: [AffectedRange.of({})] };
    const malicious = { lockfiles: new FakeLockfileSource(lockfile(LODASH)), advisories: new FakeAdvisorySource({ "lodash@4.17.15": [mal] }) };
    for (const given of [malicious, {}]) {
      const summarizer = new FakeSummarizer(() => Promise.resolve(GROUNDED));
      const { service } = setup({ ...given, summarizer });
      const { summary } = await completed(service, service.start(EXPRESS).id.value);
      assert.deepEqual({ lines: summary?.lines, byModel: summary?.byModel }, PLAN);
      assert.equal(summarizer.calls.length, 0, "the model is not asked");
    }
  });

  test("an answer naming a near-miss version is asked for and refused", async () => {
    const summarizer = new FakeSummarizer(() => Promise.resolve(["Today: update lodash from 4.17.15 to 4.17.215."]));
    const { service } = setup({ ...withLodash(), summarizer });
    const { summary } = await completed(service, service.start(EXPRESS).id.value);
    assert.equal(summarizer.calls.length, 1, "the model was asked");
    assert.deepEqual({ lines: summary?.lines, byModel: summary?.byModel }, PLAN);
  });
});

describe("Requirement: A scan runs in the background", () => {
  test("Scenario: Start returns at once", () => {
    const lockfiles = new FakeLockfileSource(() => Promise.withResolvers<never>().promise);
    const { service } = setup({ lockfiles });
    assert.equal(service.start(EXPRESS).kind, ScanKind.Queued, "start does not wait for the lockfile, which never arrives here");
  });

  test("Scenario: The scan then runs", async () => {
    const { service } = setup();
    const { id } = service.start(EXPRESS);
    assert.equal((await ended(service, id.value)).kind, ScanKind.Completed);
  });

  test("a scan that completed stays completed when saving it throws", async () => {
    const { service, logger } = setup();
    const broken = new Error("a watcher broke");
    service.watch(FIRST_ID, (scan) => {
      if (scan.kind === ScanKind.Completed) throw broken;
    });
    const scan = await ended(service, service.start(EXPRESS).id.value);
    assert.equal(scan.kind, ScanKind.Completed, "it is not failed over its completion");
    assert.equal(logger.errors[0]?.error, broken, "the error is logged");
  });
});

describe("Requirement: A repository that cannot be scanned says what to do", () => {
  test("Scenario: Repository not found", async () => {
    assert.equal(
      await failureReason({ lockfiles: failingWith(new ScanFailure({ kind: ScanFailureKind.RepositoryNotFound })) }),
      "github.com/expressjs/express was not found. Check the URL; only public repositories can be scanned.",
    );
  });

  test("Scenario: No npm lockfile", async () => {
    assert.equal(
      await failureReason({ lockfiles: failingWith(new ScanFailure({ kind: ScanFailureKind.NoLockfile })) }),
      "No package-lock.json at the repository root. Only npm's package-lock.json is read: run npm install, commit package-lock.json and scan again.",
    );
  });

  test("Scenario: Lockfile npm 7 did not write", async () => {
    assert.equal(
      await failureReason({ lockfiles: failingWith(new ScanFailure({ kind: ScanFailureKind.LockfileVersion })) }),
      "package-lock.json must be lockfile version 2 or 3. Regenerate it with npm 7 or later (npm install --package-lock-only) and commit it.",
    );
  });
});

describe("Requirement: A data source that cannot be used says what to do", () => {
  test("Scenario: Rate limited", async () => {
    assert.equal(
      await failureReason({ lockfiles: failingWith(new ScanFailure({ kind: ScanFailureKind.RateLimited })) }),
      "GitHub is rate-limiting requests. Setting GITHUB_TOKEN raises the limit; try again in an hour.",
    );
  });

  test("Scenario: Data source unavailable", async () => {
    const unavailable = (source: DataSource) => () => Promise.reject(new ScanFailure({ kind: ScanFailureKind.SourceUnavailable, source }));
    assert.equal(await failureReason({ advisories: new FakeAdvisorySource(unavailable(DataSource.Osv)) }), "OSV.dev is unavailable right now. Try again in a few minutes.");
    assert.equal(await failureReason({ catalog: new FakeCatalog(unavailable(DataSource.Kev)) }), "The CISA KEV catalog is unavailable right now. Try again in a few minutes.");
    assert.equal(await failureReason({ lockfiles: new FakeLockfileSource(unavailable(DataSource.GitHub)) }), "GitHub is unavailable right now. Try again in a few minutes.");
  });
});

describe("Requirement: A failure never repeats credentials or upstream responses", () => {
  test("Scenario: Unexpected error", async () => {
    const error = new TypeError("Cannot read properties of undefined");
    const { service, logger } = setup({ lockfiles: failingWith(error) });
    const scan = await failed(service, service.start(EXPRESS).id.value);
    assert.equal(scan.kind, ScanKind.Failed);
    assert.equal(scan.reason, "Something went wrong on our side. Scan again.");
    assert.equal(logger.errors.length, 1, "the error is logged on the server");
    assert.equal(logger.errors[0]?.error, error);
  });

  test("a known failure is not logged as an error", async () => {
    const { service, logger } = setup({ lockfiles: failingWith(new ScanFailure({ kind: ScanFailureKind.NoLockfile })) });
    await ended(service, service.start(EXPRESS).id.value);
    assert.deepEqual(logger.errors, []);
  });
});

describe("ScanService", () => {
  test("get refuses an id no scan has, a malformed one included", () => {
    const { service } = setup();
    for (const id of ["019a6c2f-1a2b-7c3d-8e4f-5a6b7c8d9e0f", "garbage"]) assert.throws(() => service.get(id), ScanNotFound, id);
  });
});
