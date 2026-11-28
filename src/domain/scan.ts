import type { RepoRef } from "./repo-ref.ts";
import type { ScanId } from "./scan-id.ts";
import type { ScanReport } from "./scan-report.ts";
import type { Summary } from "./summary.ts";

export const ScanStatus = {
  Queued: "queued",
  Running: "running",
  Completed: "completed",
  Failed: "failed",
} as const;
export type ScanStatus = (typeof ScanStatus)[keyof typeof ScanStatus];

// Declaration order is the order a scan runs its steps in.
export const ScanStep = {
  ReadingLockfile: "Reading package-lock.json",
  LookingUpAdvisories: "Looking up advisories",
  CheckingExploited: "Checking known exploited",
  FindingUpdates: "Finding the right updates",
  Ranking: "Ranking",
  WritingSummary: "Writing the summary",
} as const;
export type ScanStep = (typeof ScanStep)[keyof typeof ScanStep];
export const STEPS: readonly ScanStep[] = Object.freeze(Object.values(ScanStep));

type ScanState = {
  readonly id: ScanId;
  readonly repo: RepoRef;
  readonly status: ScanStatus;
  readonly stepIndex: number | undefined;
  readonly reason: string | undefined; // set exactly when failed
  readonly report: ScanReport | undefined; // set exactly when completed
  readonly summary: Summary | undefined; // set exactly when completed
};

// Aggregate root. Immutable: every transition returns a new Scan and leaves this one as it was.
export class Scan {
  readonly id: ScanId;
  readonly repo: RepoRef;
  readonly status: ScanStatus;
  readonly stepIndex: number | undefined;
  readonly reason: string | undefined;
  readonly report: ScanReport | undefined;
  readonly summary: Summary | undefined;

  private constructor(state: ScanState) {
    this.id = state.id;
    this.repo = state.repo;
    this.status = state.status;
    this.stepIndex = state.stepIndex;
    this.reason = state.reason;
    this.report = state.report;
    this.summary = state.summary;
    Object.freeze(this);
  }

  static create(id: ScanId, repo: RepoRef): Scan {
    return new Scan({ id, repo, status: ScanStatus.Queued, stepIndex: undefined, reason: undefined, report: undefined, summary: undefined });
  }

  get step(): ScanStep | undefined {
    return this.stepIndex === undefined ? undefined : STEPS[this.stepIndex];
  }

  get ended(): boolean {
    return this.status === ScanStatus.Completed || this.status === ScanStatus.Failed;
  }

  start(): Scan {
    this.#require(this.status === ScanStatus.Queued, "Only a queued scan can start.");
    return this.#with({ status: ScanStatus.Running, stepIndex: 0 });
  }

  advance(): Scan {
    this.#require(this.status === ScanStatus.Running, "Only a running scan can advance.");
    const next = (this.stepIndex ?? -1) + 1; // a running scan always has a step
    this.#require(next < STEPS.length, "The scan is already at its last step.");
    return this.#with({ stepIndex: next });
  }

  // A running scan may complete from any step: a repository with nothing to check can finish early.
  // ScanReport.of froze the report, so it is kept as given and shared between Scan versions.
  complete(report: ScanReport, summary: Summary): Scan {
    this.#require(this.status === ScanStatus.Running, "Only a running scan can complete.");
    return this.#with({ status: ScanStatus.Completed, report, summary });
  }

  fail(reason: string): Scan {
    this.#require(!this.ended, "This scan has already ended.");
    this.#require(reason.trim() !== "", "A failed scan must say why it failed.");
    return this.#with({ status: ScanStatus.Failed, reason });
  }

  // Checked before anything is built, so a rejected transition creates nothing.
  #require(allowed: boolean, message: string): void {
    if (!allowed) throw new Error(message);
  }

  #with(changes: Partial<ScanState>): Scan {
    return new Scan({ ...this, ...changes });
  }
}
