// The one contract every ScanRepository passes. Each implementation's test file calls it.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { ScanRepository } from "../src/application/ports.ts";
import { DataSource, SourceUnavailableFailure } from "../src/domain/failure.ts";
import { RepoRef } from "../src/domain/repo-ref.ts";
import { Scan, ScanKind } from "../src/domain/scan.ts";
import { ScanId } from "../src/domain/scan-id.ts";

const EXPRESS = RepoRef.of("expressjs", "express");
// The scan id the contract saves under, for an implementation's own tests too.
export const SCAN_ID = "019a6c2e-7c1f-7e3a-9b1d-4f2a8c3e5d10";
const ID = ScanId.of(SCAN_ID);
const OTHER_ID = ScanId.of("019a6c2f-1a2b-7c3d-8e4f-5a6b7c8d9e0f");

export function scanRepositoryContract(make: () => ScanRepository): void {
  test("a saved scan is returned by its id", () => {
    const scans = make();
    const scan = Scan.create(ID, EXPRESS);
    scans.save(scan);
    assert.equal(scans.get(ID.value), scan);
  });

  test("saving a scan again replaces the version kept", () => {
    const scans = make();
    const queued = Scan.create(ID, EXPRESS);
    scans.save(queued);
    const running = queued.start();
    scans.save(running);
    assert.equal(scans.get(ID.value), running);
  });

  test("an unknown or malformed id returns nothing", () => {
    const scans = make();
    scans.save(Scan.create(ID, EXPRESS));
    assert.equal(scans.get(OTHER_ID.value), undefined);
    assert.equal(scans.get("garbage"), undefined);
  });

  test("a repository's unfinished scan is found, but not once it has ended, nor by another repository", () => {
    const scans = make();
    const queued = Scan.create(ID, EXPRESS);
    scans.save(queued);
    assert.equal(scans.unfinished(RepoRef.of("ExpressJS", "Express")), queued, "GitHub names ignore case");
    assert.equal(scans.unfinished(RepoRef.of("koajs", "koa")), undefined);
    scans.save(queued.start().fail(SourceUnavailableFailure.of(DataSource.LockfileHost)));
    assert.equal(scans.unfinished(EXPRESS), undefined);
  });

  test("a watcher gets every scan saved under its id from then on, and none after it stops", () => {
    const scans = make();
    const queued = Scan.create(ID, EXPRESS);
    scans.save(queued);
    const seen: string[] = [];
    const stop = scans.watch(ID.value, (scan) => seen.push(scan.kind));
    const running = queued.start();
    scans.save(running);
    scans.save(Scan.create(OTHER_ID, EXPRESS));
    stop();
    scans.save(running.fail(SourceUnavailableFailure.of(DataSource.LockfileHost)));
    assert.deepEqual(seen, [ScanKind.Running]);
  });
}
