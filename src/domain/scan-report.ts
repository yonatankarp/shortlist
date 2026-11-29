import type { AnyChange } from "./change.ts";
import { advisoriesOf, type RemediationAction, urgentSeverityOf } from "./remediation-action.ts";
import { Severity } from "./severity.ts";
import type { Skipped } from "./skipped.ts";

// Clean means no advisory was found, which is not the same as safe.
export const Verdict = {
  Critical: "critical",
  High: "high",
  NothingUrgent: "nothing-urgent",
  Clean: "clean",
} as const;
export type Verdict = (typeof Verdict)[keyof typeof Verdict];

type ScanReportOf = {
  readonly fixFirst: readonly RemediationAction[];
  readonly canWait: readonly RemediationAction[];
  readonly changes: readonly AnyChange[]; // what fixes Fix first: Do now, then This week
  readonly canWaitChanges: readonly AnyChange[]; // what fixes Can wait
  readonly packagesChecked: number; // distinct name and version pairs read from the lockfile
  readonly skipped: readonly Skipped[];
};

// Clean without findings, nothing urgent with nothing to fix first, else as urgent as its most urgent action.
function verdictOf(actions: readonly RemediationAction[], fixFirst: readonly RemediationAction[]): Verdict {
  if (actions.length === 0) return Verdict.Clean;
  if (fixFirst.length === 0) return Verdict.NothingUrgent;
  if (fixFirst.some((action) => urgentSeverityOf(action) === Severity.Critical)) {
    return Verdict.Critical;
  }
  return Verdict.High;
}

// So the verdict is never read as hiding a critical advisory it set aside. urgentSeverityOf puts every runtime
// critical in Fix first, so these are critical advisories in development-only packages.
function criticalWaitingIn(canWait: readonly RemediationAction[], verdict: Verdict): number {
  if (verdict === Verdict.Critical) return 0;
  const critical = canWait.flatMap(advisoriesOf).filter(({ severity }) => severity === Severity.Critical);
  return new Set(critical.map(({ id }) => id)).size;
}

// What a completed scan tells the customer. Each list is in rank order. ScanReport.of is the one place
// report data is frozen: the report, copies of its lists and the actions in them, shallowly, because a
// report is shared between Scan versions and handed whole to adapters.
export class ScanReport {
  readonly verdict: Verdict;
  readonly criticalWaiting: number; // distinct critical advisories in Can wait; 0 when the verdict is critical
  readonly fixFirst: readonly RemediationAction[];
  readonly canWait: readonly RemediationAction[];
  readonly changes: readonly AnyChange[];
  readonly canWaitChanges: readonly AnyChange[];
  readonly packagesChecked: number;
  readonly skipped: readonly Skipped[];
  readonly actions: readonly RemediationAction[]; // Fix first, then Can wait

  private constructor(report: ScanReportOf) {
    this.fixFirst = report.fixFirst;
    this.canWait = report.canWait;
    this.changes = report.changes;
    this.canWaitChanges = report.canWaitChanges;
    this.packagesChecked = report.packagesChecked;
    this.skipped = report.skipped;
    this.actions = Object.freeze([...report.fixFirst, ...report.canWait]);
    this.verdict = verdictOf(this.actions, this.fixFirst);
    this.criticalWaiting = criticalWaitingIn(this.canWait, this.verdict);
  }

  static of(report: ScanReportOf): ScanReport {
    const frozenCopy = (actions: readonly RemediationAction[]) =>
      Object.freeze(actions.map((action) => Object.freeze(action)));
    const fixFirst = frozenCopy(report.fixFirst);
    const canWait = frozenCopy(report.canWait);
    const skipped = Object.freeze([...report.skipped]);
    const changes = Object.freeze([...report.changes]);
    const canWaitChanges = Object.freeze([...report.canWaitChanges]);
    return Object.freeze(new ScanReport({ ...report, fixFirst, canWait, changes, canWaitChanges, skipped }));
  }
}
