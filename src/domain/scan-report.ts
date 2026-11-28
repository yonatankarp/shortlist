import type { Move } from "./move.ts";
import type { RemediationAction } from "./remediation-action.ts";
import type { Skipped } from "./skipped.ts";

// Clean means no advisory was found, which is not the same as safe.
export const Verdict = {
  Critical: "critical",
  High: "high",
  NothingUrgent: "nothing urgent",
  Clean: "clean",
} as const;
export type Verdict = (typeof Verdict)[keyof typeof Verdict];

type ScanReportOf = {
  readonly verdict: Verdict;
  readonly criticalWaiting: number; // distinct critical advisories in Can wait; 0 when the verdict is critical
  readonly fixFirst: readonly RemediationAction[];
  readonly canWait: readonly RemediationAction[];
  readonly moves: readonly Move[]; // what fixes Fix first: Do now, then This week
  readonly canWaitMoves: readonly Move[]; // what fixes Can wait
  readonly packagesChecked: number; // distinct name and version pairs read from the lockfile
  readonly advisoryCount: number; // distinct advisories: one affecting two installed versions counts once
  readonly skipped: readonly Skipped[];
};

// What a completed scan tells the customer. Each list is in rank order. ScanReport.of is the one place
// report data is frozen: the report, copies of its lists and the actions in them, shallowly, because a
// report is shared between Scan versions and handed whole to adapters.
export class ScanReport {
  readonly verdict: Verdict;
  readonly criticalWaiting: number;
  readonly fixFirst: readonly RemediationAction[];
  readonly canWait: readonly RemediationAction[];
  readonly moves: readonly Move[];
  readonly canWaitMoves: readonly Move[];
  readonly packagesChecked: number;
  readonly advisoryCount: number;
  readonly skipped: readonly Skipped[];
  readonly actions: readonly RemediationAction[]; // Fix first, then Can wait

  private constructor(report: ScanReportOf) {
    this.verdict = report.verdict;
    this.criticalWaiting = report.criticalWaiting;
    this.fixFirst = report.fixFirst;
    this.canWait = report.canWait;
    this.moves = report.moves;
    this.canWaitMoves = report.canWaitMoves;
    this.packagesChecked = report.packagesChecked;
    this.advisoryCount = report.advisoryCount;
    this.skipped = report.skipped;
    this.actions = Object.freeze([...report.fixFirst, ...report.canWait]);
  }

  static of(report: ScanReportOf): ScanReport {
    const frozenCopy = (actions: readonly RemediationAction[]) => Object.freeze(actions.map((action) => Object.freeze(action)));
    const fixFirst = frozenCopy(report.fixFirst);
    const canWait = frozenCopy(report.canWait);
    const skipped = Object.freeze([...report.skipped]);
    return Object.freeze(new ScanReport({ ...report, fixFirst, canWait, moves: Object.freeze([...report.moves]), canWaitMoves: Object.freeze([...report.canWaitMoves]), skipped }));
  }
}
