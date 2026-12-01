import { type AnyChange, type ChangeKind, Difficulty, type Group } from "../../../domain/change.ts";
import { type MarkedChange, markedChanges } from "../../../domain/marked-changes.ts";
import { type AnyPlanLine, type BlockedLine, type NeedsWorkLine, PlanLineKind, planOf, type TodayLine } from "../../../domain/plan.ts";
import type { RemediationAction } from "../../../domain/remediation-action.ts";
import type { ScanReport } from "../../../domain/scan-report.ts";
import type { Severity } from "../../../domain/severity.ts";
import { unreachable } from "../../../domain/unreachable.ts";
import { printable } from "../printable.ts";

const MAX_SUMMARY_LENGTH = 300; // an advisory's summary is untrusted text: enough to describe it, too little to steer
const MAX_ACTIONS = 10; // per list, so a large report stays a small request

// An advisory as the model reads it: its own words cleaned and capped.
type AdvisoryFacts = { readonly id: string; readonly severity: Severity; readonly summary: string };

// What the rules decided about an action.
type ActionFacts = {
  readonly from: string;
  readonly to: string | undefined;
  readonly direct: boolean;
  readonly developmentOnly: boolean;
  readonly severity: Severity;
  readonly exploited: boolean;
  readonly advisories: readonly AdvisoryFacts[];
};

// A change: its marker, how hard it is, and the actions it fixes.
type ChangeFacts = {
  readonly change: ChangeKind;
  readonly marker: string | undefined; // none for a refresh, which changes no one package
  readonly from: string | undefined;
  readonly to: string | undefined;
  readonly difficulty: string;
  readonly group: Group;
  readonly fixes: readonly ActionFacts[];
};

type LinesWithChanges = TodayLine | NeedsWorkLine;
type LinesOfCounts = Exclude<AnyPlanLine, LinesWithChanges | BlockedLine>;

// What the model is sent: the plan's facts, one per line, in order.
export type PlanFacts = { readonly plan: readonly LineFacts[] };

// A line of the plan as facts: its changes in full, its counts as they are.
type LineFacts = LinesOfCounts | ChangesLineFacts | BlockedLineFacts;

// Today or Needs work: the changes it names.
type ChangesLineFacts = { readonly kind: LinesWithChanges["kind"]; readonly changes: readonly ChangeFacts[] };

// Blocked: the changes with no fix yet, and the overrides.
type BlockedLineFacts = {
  readonly kind: BlockedLine["kind"];
  readonly noFix: readonly ChangeFacts[];
  readonly overrides: readonly ChangeFacts[];
};

// Only what the rules decided about an action, and each advisory's own words cleaned and capped. Never the
// repository or its code, and no package name: the model names a package by its change's marker.
function facts(action: RemediationAction): ActionFacts {
  return {
    from: action.from.value,
    to: action.to?.value,
    direct: action.direct,
    developmentOnly: action.dev,
    severity: action.severity,
    exploited: action.exploited,
    advisories: action.advisories.map(({ id, severity, summary }) => ({
      id,
      severity,
      summary: printable(summary).slice(0, MAX_SUMMARY_LENGTH),
    })),
  };
}

// The model reads each difficulty in words.
const DIFFICULTY_WORDS: Readonly<Record<Difficulty, string>> = Object.freeze({
  [Difficulty.Remove]: "remove",
  [Difficulty.DropIn]: "drop-in",
  [Difficulty.CodeChanges]: "may need code changes",
  [Difficulty.NoFix]: "no fix yet",
});

function changeFacts(change: AnyChange, marked: readonly MarkedChange[]): ChangeFacts {
  const { kind, from, to, difficulty, group, items } = change;
  return {
    change: kind,
    marker: marked.find((each) => each.change === change)?.marker,
    from: from?.value,
    to: to?.value,
    difficulty: DIFFICULTY_WORDS[difficulty],
    group,
    fixes: items.map(({ action }) => facts(action)),
  };
}

const changesOf = (changes: readonly AnyChange[], marked: readonly MarkedChange[]): readonly ChangeFacts[] =>
  changes.map((change) => changeFacts(change, marked));

// A plan line in the facts the model reads. How a line is sent is this adapter's own format, so it switches over every
// kind, as Kotlin's `when` over a sealed class does.
function lineFacts(line: AnyPlanLine, marked: readonly MarkedChange[]): LineFacts {
  switch (line.kind) {
    case PlanLineKind.Clean:
    case PlanLineKind.Waiting:
    case PlanLineKind.QuickWins:
    case PlanLineKind.Risk:
      return line;
    case PlanLineKind.Today:
    case PlanLineKind.NeedsWork:
      return { kind: line.kind, changes: changesOf(line.changes.slice(0, MAX_ACTIONS), marked) };
    case PlanLineKind.Blocked:
      return { kind: line.kind, noFix: changesOf(line.noFix, marked), overrides: changesOf(line.overrides, marked) };
    default:
      return unreachable(line);
  }
}

// What the model is sent for a report: its plan's facts, one per line, in order, each change marked as the line check
// reads its markers.
export function planFactsOf(report: ScanReport): PlanFacts {
  const marked = markedChanges(report);
  return { plan: planOf(report).map((line) => lineFacts(line, marked)) };
}
