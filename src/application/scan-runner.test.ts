import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import {
  dependency,
  FakeAdvisorySource,
  FakeCatalog,
  FakeLockfileSource,
  FakeRegistry,
  FakeScanRepository,
  FIRST_ID,
  lockfile,
  RecordingLogger,
} from "../../test/application-support.ts";
import { v } from "../../test/domain-support.ts";
import { DataSource, SourceUnavailableFailure } from "../domain/failure.ts";
import { AdvisoryMatch, AffectedRange } from "../domain/finding.ts";
import type { LockfileContents } from "../domain/lockfile.ts";
import { RepoRef } from "../domain/repo-ref.ts";
import { type AnyScan, Scan, ScanKind, ScanStep } from "../domain/scan.ts";
import { ScanId } from "../domain/scan-id.ts";
import { Severity } from "../domain/severity.ts";
import { SUMMARY_LIMITS } from "../domain/summary.ts";
import { ScanFailure } from "./scan-failure.ts";
import { ScanRunner } from "./scan-runner.ts";

// A nested package one parent brings in, so a change needs both names from the registry.
const nested = (name: string, parent: string) =>
  dependency(name, "1.0.0", { direct: false, ways: [[{ name: parent, version: v("1.0.0"), range: "^1.0.0" }, { name, version: v("1.0.0"), range: "1.0.0" }]], wanted: ["1.0.0"] });

const urgent = (id: string) =>
  AdvisoryMatch.of({ id, cveAliases: [], cweIds: [], summary: id, severity: Severity.High, malicious: false, ranges: [AffectedRange.of({ fixed: v("2.0.0") })] });

type RunOptions = { readonly lockfiles: FakeLockfileSource; readonly registry?: FakeRegistry; readonly maxRegistryNames?: number };

// Runs one queued scan to its end, and gives every state it was saved in.
async function run({ lockfiles, registry = new FakeRegistry(), maxRegistryNames = 10 }: RunOptions): Promise<readonly AnyScan[]> {
  const scans = new FakeScanRepository();
  const saved: AnyScan[] = [];
  scans.watch(FIRST_ID, (scan) => saved.push(scan));
  const advisories = new FakeAdvisorySource({ "a@1.0.0": [urgent("GHSA-a")], "b@1.0.0": [urgent("GHSA-b")] });
  const options = { scans, lockfiles, advisories, catalog: new FakeCatalog(), registry, scheme: npmVersionScheme, logger: new RecordingLogger() };
  const runner = new ScanRunner({ ...options, maxRegistryNames, summaryLimits: SUMMARY_LIMITS });
  await runner.run(Scan.create(ScanId.of(FIRST_ID), RepoRef.of("expressjs", "express")));
  return saved;
}

describe("ScanRunner", () => {
  test("saves a scan at each step in order, then completed", async () => {
    const saved = await run({ lockfiles: new FakeLockfileSource(lockfile(dependency("a", "1.0.0"))) });
    assert.deepEqual(
      saved.map((scan) => (scan.kind === ScanKind.Running ? scan.step : scan.kind)),
      [...Object.values(ScanStep), ScanKind.Completed],
    );
  });

  test("plans the report under the configured registry cap, and asks the registry for no more names", async () => {
    const registry = new FakeRegistry();
    const saved = await run({ lockfiles: new FakeLockfileSource(lockfile(nested("a", "pa"), nested("b", "pb"))), registry, maxRegistryNames: 3 });
    const last = saved.at(-1);
    assert.ok(last?.kind === ScanKind.Completed);
    assert.equal(last.report.maxRegistryNames, 3);
    assert.deepEqual(registry.asked.map((names) => names.length), [3]);
  });

  test("a failure fails the scan at the step it stopped at", async () => {
    const down = new ScanFailure(SourceUnavailableFailure.of(DataSource.LockfileHost));
    const saved = await run({ lockfiles: new FakeLockfileSource(() => Promise.reject<LockfileContents>(down)) });
    const last = saved.at(-1);
    assert.ok(last?.kind === ScanKind.Failed);
    assert.equal(last.step, ScanStep.ReadingLockfile);
    assert.equal(last.failure, down.failure);
  });
});
