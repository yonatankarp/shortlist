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

// Where a failed scan stopped: at one of STEPS, or in the queue, before the first.
export const NotStarted = "not-started";
export type FailedStep = ScanStep | typeof NotStarted;

// What every scan is: which one, and of which repository.
type Identity = { readonly id: ScanId; readonly repo: RepoRef };

// Every constructor requires it and only this module holds it, so only Scan.create and the transitions can build or
// extend a scan: TypeScript's stand-in for a sealed class's same-module rule.
const SEALED: unique symbol = Symbol("Scan");
type Sealed = typeof SEALED;

// Aggregate root. Like a sealed class, as Change is: one final class per kind, AnyScan is every one of them, and each
// kind holds only its own data and offers only the transitions legal from it. Immutable: a transition returns a new
// scan and leaves this one as it was. Each final class freezes itself, since it adds fields after this constructor.
export abstract class Scan<K extends ScanKind = ScanKind> {
  readonly kind: K;
  readonly id: ScanId;
  readonly repo: RepoRef;
  // A # field makes the type nominal: an object that only looks like a scan does not type-check as one.
  readonly #sealed: Sealed;

  protected constructor(sealed: Sealed, kind: K, { id, repo }: Identity) {
    this.#sealed = sealed;
    this.kind = kind;
    this.id = id;
    this.repo = repo;
  }

  static create(id: ScanId, repo: RepoRef): QueuedScan {
    return new QueuedScan(SEALED, { id, repo });
  }

  abstract get ended(): boolean;
}

// Waiting for the runner to pick it up.
export class QueuedScan extends Scan<typeof ScanKind.Queued> {
  constructor(sealed: Sealed, identity: Identity) {
    super(sealed, ScanKind.Queued, identity);
    Object.freeze(this);
  }

  get ended(): false {
    return false;
  }

  start(): RunningScan {
    return new RunningScan(SEALED, this, ScanStep.ReadingLockfile);
  }

  fail(reason: string): FailedScan {
    return new FailedScan(SEALED, this, reason, NotStarted);
  }
}

// At one of the steps.
export class RunningScan extends Scan<typeof ScanKind.Running> {
  readonly step: ScanStep;

  constructor(sealed: Sealed, identity: Identity, step: ScanStep) {
    super(sealed, ScanKind.Running, identity);
    this.step = step;
    Object.freeze(this);
  }

  get ended(): false {
    return false;
  }

  // A runtime check: the type cannot say that a step has a next one.
  advance(): RunningScan {
    const next = STEPS[STEPS.indexOf(this.step) + 1];
    if (next === undefined) throw new Error("The scan is already at its last step.");
    return new RunningScan(SEALED, this, next);
  }

  // A running scan may complete from any step: a repository with nothing to check can finish early.
  complete(report: ScanReport, summary: Summary): CompletedScan {
    return new CompletedScan(SEALED, this, this.step, report, summary);
  }

  fail(reason: string): FailedScan {
    return new FailedScan(SEALED, this, reason, this.step);
  }
}

// Ended with its report and the summary of its plan, at the step it completed at.
export class CompletedScan extends Scan<typeof ScanKind.Completed> {
  readonly step: ScanStep;
  // ScanReport.of froze the report, so it is kept as given.
  readonly report: ScanReport;
  readonly summary: Summary;

  constructor(sealed: Sealed, identity: Identity, step: ScanStep, report: ScanReport, summary: Summary) {
    super(sealed, ScanKind.Completed, identity);
    this.step = step;
    this.report = report;
    this.summary = summary;
    Object.freeze(this);
  }

  get ended(): true {
    return true;
  }
}

// Ended with a reason the customer can act on, at the step it stopped at, or before the first.
export class FailedScan extends Scan<typeof ScanKind.Failed> {
  readonly step: FailedStep;
  readonly reason: string;

  // A runtime check, before anything is built: the reason is text, which the type cannot require to say something.
  constructor(sealed: Sealed, identity: Identity, reason: string, step: FailedStep) {
    if (reason.trim() === "") throw new Error("A failed scan must say why it failed.");
    super(sealed, ScanKind.Failed, identity);
    this.step = step;
    this.reason = reason;
    Object.freeze(this);
  }

  get ended(): true {
    return true;
  }
}

// Every status of a scan. A switch over it whose default takes `never` stops compiling when a status is added.
export type AnyScan = QueuedScan | RunningScan | CompletedScan | FailedScan;

// A scan that has not ended, so can still fail. The getters say which.
export type OpenScan = Extract<AnyScan, { readonly ended: false }>;
