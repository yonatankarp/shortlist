// The application's use cases wired over the fakes, and how a test waits on a scan they run.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import type { AdvisorySource, ExploitedCatalog, LockfileSource, PackageRegistry, Summarizer } from "../src/application/ports.ts";
import { ScanRunner } from "../src/application/scan-runner.ts";
import { ScanService } from "../src/application/scan-service.ts";
import { MAX_REGISTRY_NAMES } from "../src/domain/registry-names.ts";
import { type AnyScan, type CompletedScan, type FailedScan, ScanKind } from "../src/domain/scan.ts";
import { SUMMARY_LIMITS } from "../src/domain/summary.ts";
import type { SummaryLimits } from "../src/domain/summary-check.ts";
import {
  FakeAdvisorySource,
  FakeCatalog,
  FakeLockfileSource,
  FakeRegistry,
  FakeScanRepository,
  RecordingLogger,
  SequentialIds,
} from "./application-fakes.ts";
import { lockfile } from "./domain-support.ts";

export type Setup = {
  readonly scans?: FakeScanRepository;
  readonly lockfiles?: LockfileSource;
  readonly advisories?: AdvisorySource;
  readonly catalog?: ExploitedCatalog;
  readonly registry?: PackageRegistry;
  readonly summarizer?: Summarizer;
  readonly maxRegistryNames?: number;
  readonly summaryLimits?: SummaryLimits;
};

// What setup wires: the use cases over the fake repository, and the logger they write to.
export type Harness = { readonly service: ScanService; readonly scans: FakeScanRepository; readonly logger: RecordingLogger };

export function setup({
  scans = new FakeScanRepository(),
  lockfiles = new FakeLockfileSource(lockfile()),
  advisories = new FakeAdvisorySource(),
  catalog = new FakeCatalog(),
  registry = new FakeRegistry(),
  summarizer,
  maxRegistryNames = MAX_REGISTRY_NAMES,
  summaryLimits = SUMMARY_LIMITS,
}: Setup = {}): Harness {
  const logger = new RecordingLogger();
  const runner = new ScanRunner({ scans, lockfiles, advisories, catalog, registry, summarizer, scheme: npmVersionScheme, logger, maxRegistryNames, summaryLimits });
  const service = new ScanService({ scans, runner, ids: new SequentialIds() });
  return { service, scans, logger };
}

export async function until(condition: () => boolean): Promise<void> {
  for (let tick = 0; tick < 50 && !condition(); tick++) await new Promise((resolve) => setImmediate(resolve));
  if (!condition()) throw new Error("the condition never held");
}

export async function ended(service: ScanService, id: string): Promise<AnyScan> {
  await until(() => service.get(id).ended);
  return service.get(id);
}

// The ended scan, which must have completed: a scan that failed instead is a mistake in the test.
export async function completed(service: ScanService, id: string): Promise<CompletedScan> {
  const scan = await ended(service, id);
  if (scan.kind !== ScanKind.Completed) throw new Error(`expected the scan to complete, but it ${scan.kind}`);
  return scan;
}

// The ended scan, which must have failed.
export async function failed(service: ScanService, id: string): Promise<FailedScan> {
  const scan = await ended(service, id);
  if (scan.kind !== ScanKind.Failed) throw new Error(`expected the scan to fail, but it ${scan.kind}`);
  return scan;
}
