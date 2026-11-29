import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, stepOf } from "../../test/domain-support.ts";
import { prioritize } from "./prioritize.ts";
import { RepoRef } from "./repo-ref.ts";
import { Scan, ScanStatus, ScanStep, STEPS } from "./scan.ts";
import { ScanId } from "./scan-id.ts";
import { Verdict } from "./scan-report.ts";
import { Severity } from "./severity.ts";
import { Summary } from "./summary.ts";

const EXPRESS = RepoRef.of("expressjs", "express");
const FIRST_ID = ScanId.of("019a6c2e-7c1f-7e3a-9b1d-4f2a8c3e5d10");

// A report whose verdict is high. A Scan keeps its report as given, so the rest of it does not matter here.
const REPORT = prioritize([finding({ severity: Severity.High })], 1, [], npmVersionScheme, new Map());
const SUMMARY = Summary.plan();

function queuedScan(): Scan {
  return Scan.create(FIRST_ID, EXPRESS);
}

// A started scan advanced until it reaches `step`.
function runningAt(step: ScanStep): Scan {
  let scan = queuedScan().start();
  while (stepOf(scan) !== step) scan = scan.advance();
  return scan;
}

// The transition must throw and leave the scan exactly as it was.
function assertRejected(scan: Scan, transition: (scan: Scan) => unknown): void {
  const before = { status: scan.status, step: stepOf(scan) };
  assert.throws(() => transition(scan), Error);
  assert.deepEqual({ status: scan.status, step: stepOf(scan) }, before);
}

describe("Requirement: A new scan starts queued", () => {
  test("Scenario: Scan is created", () => {
    const scan = queuedScan();
    assert.equal(scan.status, ScanStatus.Queued);
    assert.equal(stepOf(scan), undefined);
    assert.equal(scan.repo, EXPRESS);
    assert.ok(scan.id.equals(FIRST_ID));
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
    assert.equal(running.status, ScanStatus.Running);
    assert.equal(stepOf(running), ScanStep.ReadingLockfile);
    assert.equal(running.stepIndex, 0);
    assert.equal(queued.status, ScanStatus.Queued, "the original scan is not changed");
  });

  test("Scenario: Running", () => {
    const advanced = runningAt(ScanStep.ReadingLockfile).advance();
    assert.equal(stepOf(advanced), ScanStep.LookingUpAdvisories);
    assert.equal(advanced.stepIndex, 1);
  });

  test("Scenario: No step after the last", () => {
    assertRejected(runningAt(ScanStep.WritingSummary), (scan) => scan.advance());
  });

  test("Scenario: Steps cannot be taken out of order", () => {
    assertRejected(runningAt(ScanStep.LookingUpAdvisories), (scan) => scan.start());
    assertRejected(queuedScan(), (scan) => scan.advance());
  });
});

describe("Requirement: A scan ends exactly once", () => {
  test("Scenario: Completed scan", () => {
    assert.equal(runningAt(ScanStep.Ranking).complete(REPORT, SUMMARY).status, ScanStatus.Completed);
  });

  test("Scenario: Queued scan cannot complete", () => {
    assertRejected(queuedScan(), (scan) => scan.complete(REPORT, SUMMARY));
  });

  test("Scenario: Ended scan cannot change", () => {
    const running = runningAt(ScanStep.LookingUpAdvisories);
    for (const scan of [running.complete(REPORT, SUMMARY), running.fail("GitHub is unreachable")]) {
      assertRejected(scan, (s) => s.start());
      assertRejected(scan, (s) => s.advance());
      assertRejected(scan, (s) => s.complete(REPORT, SUMMARY));
      assertRejected(scan, (s) => s.fail("again"));
    }
  });
});

describe("Requirement: A failed scan explains why", () => {
  test("Scenario: Failure with a reason", () => {
    const failed = runningAt(ScanStep.ReadingLockfile).fail("No package-lock.json at the repository root");
    assert.equal(failed.status, ScanStatus.Failed);
    assert.equal(failed.reason, "No package-lock.json at the repository root");
  });

  test("Scenario: Failure without a reason", () => {
    for (const reason of ["", "   "]) {
      assertRejected(runningAt(ScanStep.ReadingLockfile), (scan) => scan.fail(reason));
    }
  });

  test("a queued scan can fail too", () => {
    assert.equal(queuedScan().fail("GitHub is unreachable").status, ScanStatus.Failed);
  });
});

describe("Requirement: A completed scan carries its report", () => {
  test("Scenario: Completed with a report", () => {
    const completed = runningAt(ScanStep.WritingSummary).complete(REPORT, SUMMARY);
    assert.equal(completed.report?.verdict, Verdict.High);
    assert.equal(completed.summary, SUMMARY);
  });

  test("Scenario: No report before completion", () => {
    const running = runningAt(ScanStep.LookingUpAdvisories);
    for (const scan of [queuedScan(), running, running.fail("GitHub is unreachable")]) {
      assert.equal(scan.report, undefined, scan.status);
      assert.equal(scan.summary, undefined, scan.status);
    }
  });
});
