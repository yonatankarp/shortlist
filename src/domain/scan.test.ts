import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding } from "../../test/domain-support.ts";
import { prioritize } from "./prioritize.ts";
import { RepoRef } from "./repo-ref.ts";
import { NotStarted, type OpenScan, type QueuedScan, RunningScan, Scan, ScanKind, ScanStep, STEPS } from "./scan.ts";
import { ScanId } from "./scan-id.ts";
import { Verdict } from "./scan-report.ts";
import { Severity } from "./severity.ts";
import { Summary } from "./summary.ts";

const EXPRESS = RepoRef.of("expressjs", "express");
const FIRST_ID = ScanId.of("019a6c2e-7c1f-7e3a-9b1d-4f2a8c3e5d10");

// A report whose verdict is high. A Scan keeps its report as given, so the rest of it does not matter here.
const REPORT = prioritize([finding({ severity: Severity.High })], 1, [], npmVersionScheme, new Map());
const SUMMARY = Summary.plan();

function queuedScan(): QueuedScan {
  return Scan.create(FIRST_ID, EXPRESS);
}

// A started scan advanced until it reaches `step`.
function runningAt(step: ScanStep): RunningScan {
  let scan = queuedScan().start();
  while (scan.step !== step) scan = scan.advance();
  return scan;
}

// The transition must throw and leave the scan exactly as it was.
function assertRejected(scan: RunningScan, transition: (scan: RunningScan) => unknown): void {
  const before = { kind: scan.kind, step: scan.step };
  assert.throws(() => transition(scan), Error);
  assert.deepEqual({ kind: scan.kind, step: scan.step }, before);
}

// Each scan offers only the transitions legal from its status, so an illegal one does not compile. Never called:
// it only has to type-check, and each line must fail to.
function illegalTransitions(queued: QueuedScan, running: RunningScan): void {
  const completed = running.complete(REPORT, SUMMARY);
  const failed = running.fail("GitHub is unreachable");
  const open: OpenScan[] = [queued, running];
  // @ts-expect-error an ended scan is not open
  open.push(completed);
  // @ts-expect-error a running scan cannot start again
  running.start();
  // @ts-expect-error a queued scan has not started, so cannot advance
  queued.advance();
  // @ts-expect-error a queued scan cannot complete
  queued.complete(REPORT, SUMMARY);
  for (const ended of [completed, failed]) {
    // @ts-expect-error an ended scan cannot start
    ended.start();
    // @ts-expect-error an ended scan cannot advance
    ended.advance();
    // @ts-expect-error an ended scan cannot complete
    ended.complete(REPORT, SUMMARY);
    // @ts-expect-error an ended scan cannot fail
    ended.fail("again");
  }
}

// Outside scan.ts a scan is made only by Scan.create and the transitions, so any other way does not compile. Never
// called: it only has to type-check, and each line must fail to.
function illegalConstruction(running: RunningScan): void {
  // @ts-expect-error a status has no factory of its own
  RunningScan.of(running, 99);
  // @ts-expect-error a status cannot be built with new
  new RunningScan(Symbol("Scan"), running, ScanStep.Ranking);
  // @ts-expect-error an object that only looks like a scan is not one
  const lookalike: QueuedScan = { kind: ScanKind.Queued, id: FIRST_ID, repo: EXPRESS, ended: false, start: () => running, fail: () => running.fail("no") };
  class Outside extends Scan<typeof ScanKind.Queued> {
    constructor() {
      // @ts-expect-error Scan cannot be extended outside scan.ts
      super(Symbol("Scan"), ScanKind.Queued, running);
    }
    get ended(): false {
      return false;
    }
  }
}

// The transitions a scan offers at run time.
const TRANSITIONS = ["start", "advance", "complete", "fail"] as const;
const offered = (scan: object): string[] => TRANSITIONS.filter((name) => name in scan);

describe("Requirement: A new scan starts queued", () => {
  test("Scenario: Scan is created", () => {
    const scan = queuedScan();
    assert.equal(scan.kind, ScanKind.Queued);
    assert.ok(!("step" in scan), "a queued scan is at no step");
    assert.equal(scan.repo, EXPRESS);
    assert.ok(scan.id.equals(FIRST_ID));
    assert.ok(Object.isFrozen(scan));
  });

  test("Scenario: Scan keeps what it was created with", () => {
    const completed = runningAt(ScanStep.Ranking).complete(REPORT, SUMMARY);
    assert.equal(completed.repo, EXPRESS);
    assert.ok(completed.id.equals(FIRST_ID));
  });
});

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("the six steps, in order", () => {
    assert.deepEqual(STEPS, ["reading-lockfile", "looking-up-advisories", "checking-exploited", "finding-updates", "ranking", "writing-summary"]);
  });

  test("Scenario: Scan starts", () => {
    const queued = queuedScan();
    const running = queued.start();
    assert.equal(running.kind, ScanKind.Running);
    assert.equal(running.step, ScanStep.ReadingLockfile);
    assert.ok(Object.isFrozen(running));
    assert.equal(queued.kind, ScanKind.Queued, "the original scan is not changed");
  });

  test("Scenario: Running", () => {
    const advanced = runningAt(ScanStep.ReadingLockfile).advance();
    assert.equal(advanced.step, ScanStep.LookingUpAdvisories);
  });

  test("Scenario: No step after the last", () => {
    assertRejected(runningAt(ScanStep.WritingSummary), (scan) => scan.advance());
  });

  test("Scenario: Steps cannot be taken out of order", () => {
    assert.deepEqual(offered(runningAt(ScanStep.LookingUpAdvisories)), ["advance", "complete", "fail"], "a running scan cannot start");
    assert.deepEqual(offered(queuedScan()), ["start", "fail"], "a queued scan cannot advance");
  });
});

describe("Requirement: A scan ends exactly once", () => {
  test("Scenario: Completed scan", () => {
    assert.equal(runningAt(ScanStep.Ranking).complete(REPORT, SUMMARY).kind, ScanKind.Completed);
  });

  test("a completed scan keeps the step it completed at", () => {
    assert.equal(runningAt(ScanStep.Ranking).complete(REPORT, SUMMARY).step, ScanStep.Ranking);
  });

  test("Scenario: Queued scan cannot complete", () => {
    assert.ok(!offered(queuedScan()).includes("complete"));
  });

  test("Scenario: Ended scan cannot change", () => {
    const running = runningAt(ScanStep.LookingUpAdvisories);
    for (const scan of [running.complete(REPORT, SUMMARY), running.fail("GitHub is unreachable")]) {
      assert.equal(scan.ended, true, scan.kind);
      assert.deepEqual(offered(scan), [], scan.kind);
      assert.ok(Object.isFrozen(scan), scan.kind);
    }
  });
});

describe("Requirement: A failed scan explains why", () => {
  test("Scenario: Failure with a reason", () => {
    const failed = runningAt(ScanStep.ReadingLockfile).fail("No package-lock.json at the repository root");
    assert.equal(failed.kind, ScanKind.Failed);
    assert.equal(failed.reason, "No package-lock.json at the repository root");
  });

  test("Scenario: Failure without a reason", () => {
    for (const reason of ["", "   "]) {
      assertRejected(runningAt(ScanStep.ReadingLockfile), (scan) => scan.fail(reason));
    }
  });

  test("a queued scan can fail too", () => {
    assert.equal(queuedScan().fail("GitHub is unreachable").kind, ScanKind.Failed);
  });
});

describe("Requirement: A failed scan keeps its step", () => {
  test("Scenario: Failed at a step", () => {
    assert.equal(runningAt(ScanStep.LookingUpAdvisories).fail("OSV.dev is unavailable right now.").step, ScanStep.LookingUpAdvisories);
  });

  test("a scan that fails while queued stopped before its first step", () => {
    assert.equal(queuedScan().fail("GitHub is unreachable").step, NotStarted);
  });
});

describe("Requirement: A completed scan carries its report", () => {
  test("Scenario: Completed with a report", () => {
    const completed = runningAt(ScanStep.WritingSummary).complete(REPORT, SUMMARY);
    assert.equal(completed.report.verdict, Verdict.High);
    assert.equal(completed.summary, SUMMARY);
  });

  test("Scenario: No report before completion", () => {
    const running = runningAt(ScanStep.LookingUpAdvisories);
    for (const scan of [queuedScan(), running, running.fail("GitHub is unreachable")]) {
      assert.ok(!("report" in scan), scan.kind);
      assert.ok(!("summary" in scan), scan.kind);
    }
  });
});
