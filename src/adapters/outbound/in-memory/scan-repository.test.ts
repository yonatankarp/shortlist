import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { RecordingLogger } from "../../../../test/application-support.ts";
import { SCAN_ID, scanRepositoryContract } from "../../../../test/scan-repository-contract.ts";
import { DataSource, SourceUnavailableFailure } from "../../../domain/failure.ts";
import { RepoRef } from "../../../domain/repo-ref.ts";
import { Scan, ScanKind } from "../../../domain/scan.ts";
import { ScanId } from "../../../domain/scan-id.ts";
import { InMemoryScanRepository } from "./scan-repository.ts";

const queued = () => Scan.create(ScanId.of(SCAN_ID), RepoRef.of("expressjs", "express"));

describe("InMemoryScanRepository", () => {
  scanRepositoryContract(() => new InMemoryScanRepository({ logger: new RecordingLogger() }));

  test("cannot be changed, though what it holds can", () => {
    assert.ok(Object.isFrozen(new InMemoryScanRepository({ logger: new RecordingLogger() })));
  });

  test("stopping the last watcher of an id drops its listeners", () => {
    const scans = new InMemoryScanRepository({ logger: new RecordingLogger() });
    const seen: string[] = [];
    const stopFirst = scans.watch(SCAN_ID, () => seen.push("first"));
    const stopSecond = scans.watch(SCAN_ID, () => seen.push("second"));
    stopFirst();
    scans.save(queued());
    assert.deepEqual(seen, ["second"], "the other watcher still gets each state");
    stopSecond();
    stopSecond();
    scans.save(queued());
    assert.deepEqual(seen, ["second"], "no stopped watcher hears of a save");
    scans.watch(SCAN_ID, () => seen.push("third"));
    stopSecond();
    scans.save(queued());
    assert.deepEqual(seen, ["second", "third"], "a stop called again leaves a later watcher of the id in place");
  });
});

describe("Requirement: A failing watcher never fails the scan", () => {
  test("Scenario: Stream listener throws", () => {
    const logger = new RecordingLogger();
    const scans = new InMemoryScanRepository({ logger });
    const seen: string[] = [];
    scans.watch(SCAN_ID, () => {
      throw new Error("the stream is gone");
    });
    scans.watch(SCAN_ID, (scan) => seen.push(scan.kind));
    const running = queued().start();
    scans.save(running);
    scans.save(running.fail(SourceUnavailableFailure.of(DataSource.LockfileHost)));
    assert.equal(scans.get(SCAN_ID)?.kind, ScanKind.Failed, "every save still succeeds");
    assert.deepEqual(seen, [ScanKind.Running, ScanKind.Failed], "the other watcher still gets every state");
    assert.equal(logger.errors.length, 2);
    assert.match(logger.errors[0]?.message ?? "", new RegExp(SCAN_ID));
  });
});
