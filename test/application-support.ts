// Hand-written fakes for the application tests: no mocking library, no network.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import type {
  AdvisorySource,
  ExploitedCatalog,
  IdGenerator,
  LockfileSource,
  Logger,
  PackageRegistry,
  ScanRepository,
  Summarizer,
} from "../src/application/ports.ts";
import { ScanRunner } from "../src/application/scan-runner.ts";
import { ScanService } from "../src/application/scan-service.ts";
import { DependencyAdvisories } from "../src/domain/advisory-record.ts";
import type { AdvisoryMatch, Hop } from "../src/domain/finding.ts";
import { Releases } from "../src/domain/change.ts";
import { KnownExploited } from "../src/domain/known-exploited.ts";
import { Dependency, LockfileContents } from "../src/domain/lockfile.ts";
import { MAX_REGISTRY_NAMES } from "../src/domain/registry-names.ts";
import type { RepoRef } from "../src/domain/repo-ref.ts";
import { type AnyScan, type CompletedScan, type FailedScan, type OpenScan, ScanKind } from "../src/domain/scan.ts";
import { ScanId } from "../src/domain/scan-id.ts";
import type { ScanReport } from "../src/domain/scan-report.ts";
import { SUMMARY_LIMITS } from "../src/domain/summary.ts";
import type { SummaryLimits } from "../src/domain/summary-check.ts";
import { v } from "./domain-support.ts";

export function dependency(name: string, version: string, { direct = true, dev = false, ways = [] as Hop[][], wanted = [] as string[] } = {}): Dependency {
  return Dependency.of({ name, version: v(version), direct, dev, ways, wanted });
}

export function lockfile(...dependencies: Dependency[]): LockfileContents {
  return LockfileContents.of({ dependencies, skipped: [] });
}

type Answer<T> = T | (() => Promise<T>);

function answer<T>(given: Answer<T>): Promise<T> {
  return typeof given === "function" ? (given as () => Promise<T>)() : Promise.resolve(given);
}

export class FakeLockfileSource implements LockfileSource {
  readonly #answer: Answer<LockfileContents>;

  constructor(given: Answer<LockfileContents>) {
    this.#answer = given;
  }

  read(): Promise<LockfileContents> {
    return answer(this.#answer);
  }
}

// By default each dependency gets the advisories listed under its name@version.
export class FakeAdvisorySource implements AdvisorySource {
  readonly #answer: (dependencies: readonly Dependency[]) => Promise<readonly DependencyAdvisories[]>;

  constructor(given: Record<string, AdvisoryMatch[]> | ((dependencies: readonly Dependency[]) => Promise<readonly DependencyAdvisories[]>) = {}) {
    this.#answer =
      typeof given === "function"
        ? given
        : (dependencies) =>
            Promise.resolve(dependencies.map((dep) => DependencyAdvisories.of({ dependency: dep, advisories: given[`${dep.name}@${dep.version.value}`] ?? [], skipped: [] })));
  }

  match(dependencies: readonly Dependency[]): Promise<readonly DependencyAdvisories[]> {
    return this.#answer(dependencies);
  }
}

export class FakeCatalog implements ExploitedCatalog {
  readonly #answer: Answer<KnownExploited>;

  constructor(given: string[] | (() => Promise<KnownExploited>) = []) {
    this.#answer = Array.isArray(given) ? KnownExploited.of(given) : given;
  }

  load(): Promise<KnownExploited> {
    return answer(this.#answer);
  }
}

// Records the names it is asked for and answers as given.
export class FakeRegistry implements PackageRegistry {
  readonly asked: (readonly string[])[] = [];
  readonly #answer: Answer<Releases>;

  constructor(given: Answer<Releases> = Releases.none()) {
    this.#answer = given;
  }

  releases(names: readonly string[]): Promise<Releases> {
    this.asked.push(names);
    return answer(this.#answer);
  }
}

// Records the reports it is asked about and answers each as given.
export class FakeSummarizer implements Summarizer {
  readonly calls: ScanReport[] = [];
  readonly #answer: (report: ScanReport) => Promise<readonly string[]>;

  constructor(answer: (report: ScanReport) => Promise<readonly string[]>) {
    this.#answer = answer;
  }

  summarize(report: ScanReport): Promise<readonly string[]> {
    this.calls.push(report);
    return this.#answer(report);
  }
}

// The ids SequentialIds hands out, in order.
const idOf = (count: number): string => `019a6c2e-7c1f-7e3a-9b1d-${count.toString(16).padStart(12, "0")}`;
export const FIRST_ID = idOf(1);
// An id no test's scan has.
export const NO_SCAN_HAS_THIS_ID = "019a6c2e-7c1f-7e3a-9b1d-0000000000ff";

export class SequentialIds implements IdGenerator {
  #count = 0;

  next(): ScanId {
    return ScanId.of(idOf(++this.#count));
  }
}

export class RecordingLogger implements Logger {
  readonly warnings: string[] = [];
  readonly errors: { message: string; error: unknown }[] = [];

  warn(message: string): void {
    this.warnings.push(message);
  }

  error(message: string, error: unknown): void {
    this.errors.push({ message, error });
  }
}

// The ScanRepository port in a few lines, so the use cases and the HTTP routes are tested without the in-memory adapter.
export class FakeScanRepository implements ScanRepository {
  readonly #scans = new Map<string, AnyScan>();
  readonly #listeners = new Map<string, ((scan: AnyScan) => void)[]>();

  save(scan: AnyScan): void {
    this.#scans.set(scan.id.value, scan);
    for (const listener of this.#listeners.get(scan.id.value) ?? []) listener(scan);
  }

  get(id: string): AnyScan | undefined {
    return this.#scans.get(id);
  }

  unfinished(repo: RepoRef): OpenScan | undefined {
    return [...this.#scans.values()].find((scan): scan is OpenScan => !scan.ended && scan.repo.equals(repo));
  }

  watch(id: string, listener: (scan: AnyScan) => void): () => void {
    this.#listeners.set(id, [...(this.#listeners.get(id) ?? []), listener]);
    return () => this.#listeners.set(id, (this.#listeners.get(id) ?? []).filter((each) => each !== listener));
  }

  // How many watchers are listening, over all ids.
  get watching(): number {
    return [...this.#listeners.values()].reduce((total, listeners) => total + listeners.length, 0);
  }
}

export type Setup = {
  scans?: FakeScanRepository;
  lockfiles?: LockfileSource;
  advisories?: AdvisorySource;
  catalog?: ExploitedCatalog;
  registry?: PackageRegistry;
  summarizer?: Summarizer;
  maxRegistryNames?: number;
  summaryLimits?: SummaryLimits;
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
