// Hand-written fakes of the application's ports: no mocking library, no network.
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
import { DependencyAdvisories } from "../src/domain/advisory-record.ts";
import type { AdvisoryMatch } from "../src/domain/finding.ts";
import { Releases } from "../src/domain/release.ts";
import { KnownExploited } from "../src/domain/known-exploited.ts";
import type { Dependency, LockfileContents } from "../src/domain/lockfile.ts";
import type { RepoRef } from "../src/domain/repo-ref.ts";
import type { AnyScan, OpenScan } from "../src/domain/scan.ts";
import { ScanId } from "../src/domain/scan-id.ts";
import type { ScanReport } from "../src/domain/scan-report.ts";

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

// An error the logger was given, with its message.
export type LoggedError = { readonly message: string; readonly error: unknown };

export class RecordingLogger implements Logger {
  readonly warnings: string[] = [];
  readonly errors: LoggedError[] = [];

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
