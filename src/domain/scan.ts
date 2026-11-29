import type { RepoRef } from "./repo-ref.ts";
import type { ScanId } from "./scan-id.ts";
import type { ScanReport } from "./scan-report.ts";
import type { Summary } from "./summary.ts";

// The status a scan is in, which the API sends as `status`.
export const ScanKind = {
  Queued: "queued",
  Running: "running",
  Completed: "completed",
  Failed: "failed",
} as const;
export type ScanKind = (typeof ScanKind)[keyof typeof ScanKind];

// Declaration order is the order a scan runs its steps in. Stable codes; the presenter words them.
export const ScanStep = {
  ReadingLockfile: "reading-lockfile",
  LookingUpAdvisories: "looking-up-advisories",
  CheckingExploited: "checking-exploited",
  FindingUpdates: "finding-updates",
  Ranking: "ranking",
  WritingSummary: "writing-summary",
} as const;
export type ScanStep = (typeof ScanStep)[keyof typeof ScanStep];
export const STEPS: readonly ScanStep[] = Object.freeze(Object.values(ScanStep));

// What every scan is: which one, and of which repository.
type Identity = { readonly id: ScanId; readonly repo: RepoRef };

// Aggregate root. Like a sealed class, as Change is: one final class per kind, AnyScan is every one of them, and each
// kind holds only its own data and offers only the transitions legal from it. Immutable: a transition returns a new
// scan and leaves this one as it was. Each final class's `of` freezes it, since it adds fields after this
// constructor; only Scan.create and the transitions call them.
export abstract class Scan<K extends ScanKind = ScanKind> {
  readonly kind: K;
  readonly id: ScanId;
  readonly repo: RepoRef;

  protected constructor(kind: K, { id, repo }: Identity) {
    this.kind = kind;
    this.id = id;
    this.repo = repo;
  }

  static create(id: ScanId, repo: RepoRef): QueuedScan {
    return QueuedScan.of({ id, repo });
  }

  abstract get ended(): boolean;
}

// Waiting for the runner to pick it up.
export class QueuedScan extends Scan<typeof ScanKind.Queued> {
  private constructor(identity: Identity) {
    super(ScanKind.Queued, identity);
  }

  static of(identity: Identity): QueuedScan {
    return Object.freeze(new QueuedScan(identity));
  }

  get ended(): false {
    return false;
  }

  start(): RunningScan {
    return RunningScan.of(this, 0);
  }

  fail(reason: string): FailedScan {
    return FailedScan.of(this, reason, undefined);
  }
}

// At one of the steps, by its index into STEPS.
export class RunningScan extends Scan<typeof ScanKind.Running> {
  readonly stepIndex: number;

  private constructor(identity: Identity, stepIndex: number) {
    super(ScanKind.Running, identity);
    this.stepIndex = stepIndex;
  }

  static of(identity: Identity, stepIndex: number): RunningScan {
    return Object.freeze(new RunningScan(identity, stepIndex));
  }

  get ended(): false {
    return false;
  }

  get step(): ScanStep {
    return STEPS[this.stepIndex] as ScanStep; // advance never passes the last step
  }

  // A runtime check: the step index is a number, which the type cannot bound.
  advance(): RunningScan {
    const next = this.stepIndex + 1;
    if (next >= STEPS.length) throw new Error("The scan is already at its last step.");
    return RunningScan.of(this, next);
  }

  // A running scan may complete from any step: a repository with nothing to check can finish early.
  complete(report: ScanReport, summary: Summary): CompletedScan {
    return CompletedScan.of(this, report, summary);
  }

  fail(reason: string): FailedScan {
    return FailedScan.of(this, reason, this.stepIndex);
  }
}

// Ended with its report and the summary of its plan.
export class CompletedScan extends Scan<typeof ScanKind.Completed> {
  // ScanReport.of froze the report, so it is kept as given.
  readonly report: ScanReport;
  readonly summary: Summary;

  private constructor(identity: Identity, report: ScanReport, summary: Summary) {
    super(ScanKind.Completed, identity);
    this.report = report;
    this.summary = summary;
  }

  static of(identity: Identity, report: ScanReport, summary: Summary): CompletedScan {
    return Object.freeze(new CompletedScan(identity, report, summary));
  }

  get ended(): true {
    return true;
  }
}

// Ended with a reason the customer can act on, and the index of the step it stopped at, if it had started.
export class FailedScan extends Scan<typeof ScanKind.Failed> {
  readonly reason: string;
  readonly stoppedAt: number | undefined;

  private constructor(identity: Identity, reason: string, stoppedAt: number | undefined) {
    super(ScanKind.Failed, identity);
    this.reason = reason;
    this.stoppedAt = stoppedAt;
  }

  // A runtime check, before anything is built: the reason is text, which the type cannot require to say something.
  static of(identity: Identity, reason: string, stoppedAt: number | undefined): FailedScan {
    if (reason.trim() === "") throw new Error("A failed scan must say why it failed.");
    return Object.freeze(new FailedScan(identity, reason, stoppedAt));
  }

  get ended(): true {
    return true;
  }
}

// Every status of a scan. A switch over it whose default takes `never` stops compiling when a status is added.
export type AnyScan = QueuedScan | RunningScan | CompletedScan | FailedScan;

// A scan that has not ended, so can still fail.
export type OpenScan = QueuedScan | RunningScan;
