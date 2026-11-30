import type { AnyChange } from "./change.ts";
import { distinctAdvisoriesOf, type RemediationAction, urgentSeverityOf } from "./remediation-action.ts";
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
  readonly maxRegistryNames: number; // the cap the registry was asked under
};

// What a verdict is worked out from: every action, and those to fix first.
type VerdictLists = { readonly actions: readonly RemediationAction[]; readonly fixFirst: readonly RemediationAction[] };

// A verdict and when it applies.
type VerdictRule = { readonly verdict: Verdict; readonly applies: (lists: VerdictLists) => boolean };

const isCritical = (action: RemediationAction) => urgentSeverityOf(action) === Severity.Critical;

// A report gets the verdict of the first rule that applies, so a new verdict is one more entry: clean without
// findings, nothing urgent with nothing to fix first, else as urgent as its most urgent action. The last rule
// always applies, since what is left in Fix first is high.
const VERDICTS: readonly VerdictRule[] = [
  { verdict: Verdict.Clean, applies: ({ actions }) => actions.length === 0 },
  { verdict: Verdict.NothingUrgent, applies: ({ fixFirst }) => fixFirst.length === 0 },
  { verdict: Verdict.Critical, applies: ({ fixFirst }) => fixFirst.some(isCritical) },
  { verdict: Verdict.High, applies: () => true },
];

function verdictOf(lists: VerdictLists): Verdict {
  return VERDICTS.find(({ applies }) => applies(lists))!.verdict; // the last rule always applies
}

// So the verdict is never read as hiding a critical advisory it set aside. urgentSeverityOf puts every runtime
// critical in Fix first, so these are critical advisories in development-only packages.
function criticalWaitingIn(canWait: readonly RemediationAction[], verdict: Verdict): number {
  if (verdict === Verdict.Critical) return 0;
  return distinctAdvisoriesOf(canWait).filter(({ severity }) => severity === Severity.Critical).length;
}

// What a completed scan tells the customer. Each list is in rank order. It stores only what it is made from, and
// works out its verdict, the critical advisories waiting and every action when they are read. ScanReport.of
// freezes the report and copies of its lists, because a report is shared between Scan versions and handed whole to
// adapters; each action is frozen already.
export class ScanReport {
  readonly fixFirst: readonly RemediationAction[];
  readonly canWait: readonly RemediationAction[];
  readonly changes: readonly AnyChange[];
  readonly canWaitChanges: readonly AnyChange[];
  readonly packagesChecked: number;
  readonly skipped: readonly Skipped[];
  readonly maxRegistryNames: number;

  private constructor(report: ScanReportOf) {
    this.fixFirst = report.fixFirst;
    this.canWait = report.canWait;
    this.changes = report.changes;
    this.canWaitChanges = report.canWaitChanges;
    this.packagesChecked = report.packagesChecked;
    this.skipped = report.skipped;
    this.maxRegistryNames = report.maxRegistryNames;
  }

  get verdict(): Verdict {
    return verdictOf({ actions: this.actions, fixFirst: this.fixFirst });
  }

  // Distinct critical advisories in Can wait; 0 when the verdict is critical.
  get criticalWaiting(): number {
    return criticalWaitingIn(this.canWait, this.verdict);
  }

  // How many changes, in both lists, name the package itself only because the cap left out a name their way needed.
  get changesPastCap(): number {
    return [...this.changes, ...this.canWaitChanges].filter(({ pastCap }) => pastCap).length;
  }

  // Fix first, then Can wait, frozen like the lists it joins.
  get actions(): readonly RemediationAction[] {
    return Object.freeze([...this.fixFirst, ...this.canWait]);
  }

  static of(report: ScanReportOf): ScanReport {
    const frozenCopy = (actions: readonly RemediationAction[]) => Object.freeze([...actions]);
    const fixFirst = frozenCopy(report.fixFirst);
    const canWait = frozenCopy(report.canWait);
    const skipped = Object.freeze([...report.skipped]);
    const changes = Object.freeze([...report.changes]);
    const canWaitChanges = Object.freeze([...report.canWaitChanges]);
    return Object.freeze(new ScanReport({ ...report, fixFirst, canWait, changes, canWaitChanges, skipped }));
  }
}
