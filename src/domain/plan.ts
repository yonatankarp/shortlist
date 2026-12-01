import type { Advisory } from "./finding.ts";
import { type AnyChange, type Change, Group, Standing } from "./change.ts";
import { distinctAdvisoriesOf, isAlarming } from "./remediation-action.ts";
import { type ScanReport, Verdict } from "./scan-report.ts";
import { Theme, themeOf } from "./weakness.ts";

export const PlanLineKind = {
  Clean: "clean",
  Waiting: "waiting",
  Today: "today",
  QuickWins: "quick wins",
  NeedsWork: "needs work",
  Blocked: "blocked",
  Risk: "risk",
} as const;
export type PlanLineKind = (typeof PlanLineKind)[keyof typeof PlanLineKind];

// The facts of one line of a short plan. The presenter words them; a model may reword them. Like a sealed class: one
// final class per kind, AnyPlanLine is every one of them. Each final class's `of` freezes it, since each adds its
// facts after this constructor. A line's fields are its facts, in the order a model is sent them.
export abstract class PlanLine<K extends PlanLineKind = PlanLineKind> {
  readonly kind: K;

  protected constructor(kind: K) {
    this.kind = kind;
  }
}

// No finding: how many packages were checked.
export class CleanLine extends PlanLine<typeof PlanLineKind.Clean> {
  readonly packages: number;

  private constructor(packages: number) {
    super(PlanLineKind.Clean);
    this.packages = packages;
  }

  static of(packages: number): CleanLine {
    return Object.freeze(new CleanLine(packages));
  }
}

// Nothing urgent: how many updates can wait, and how many of them drop in.
export class WaitingLine extends PlanLine<typeof PlanLineKind.Waiting> {
  readonly updates: number;
  readonly dropIns: number;

  private constructor({ updates, dropIns }: Pick<WaitingLine, "updates" | "dropIns">) {
    super(PlanLineKind.Waiting);
    this.updates = updates;
    this.dropIns = dropIns;
  }

  static of(facts: Pick<WaitingLine, "updates" | "dropIns">): WaitingLine {
    return Object.freeze(new WaitingLine(facts));
  }
}

// The Do now changes that remove a malicious package or fix an exploited one, or else the first urgent change, which
// `first` then names; `first` is none when Today names alarming changes.
export class TodayLine extends PlanLine<typeof PlanLineKind.Today> {
  readonly changes: readonly AnyChange[];
  readonly first: AnyChange | undefined;

  private constructor({ changes, first }: Pick<TodayLine, "changes" | "first">) {
    super(PlanLineKind.Today);
    this.changes = Object.freeze([...changes]);
    this.first = first;
  }

  static of(facts: Pick<TodayLine, "changes" | "first">): TodayLine {
    return Object.freeze(new TodayLine(facts));
  }
}

// The packages one refresh fixes, and the updates that drop in.
export class QuickWinsLine extends PlanLine<typeof PlanLineKind.QuickWins> {
  readonly refreshed: number;
  readonly dropIns: number;

  private constructor({ refreshed, dropIns }: Pick<QuickWinsLine, "refreshed" | "dropIns">) {
    super(PlanLineKind.QuickWins);
    this.refreshed = refreshed;
    this.dropIns = dropIns;
  }

  static of(facts: Pick<QuickWinsLine, "refreshed" | "dropIns">): QuickWinsLine {
    return Object.freeze(new QuickWinsLine(facts));
  }
}

// The changes across a major version, in rank order.
export class NeedsWorkLine extends PlanLine<typeof PlanLineKind.NeedsWork> {
  readonly changes: readonly AnyChange[];

  private constructor(changes: readonly AnyChange[]) {
    super(PlanLineKind.NeedsWork);
    this.changes = Object.freeze([...changes]);
  }

  static of(changes: readonly AnyChange[]): NeedsWorkLine {
    return Object.freeze(new NeedsWorkLine(changes));
  }
}

// The changes with no fix yet, and the overrides.
export class BlockedLine extends PlanLine<typeof PlanLineKind.Blocked> {
  readonly noFix: readonly AnyChange[];
  readonly overrides: readonly AnyChange[];

  private constructor({ noFix, overrides }: Pick<BlockedLine, "noFix" | "overrides">) {
    super(PlanLineKind.Blocked);
    this.noFix = Object.freeze([...noFix]);
    this.overrides = Object.freeze([...overrides]);
  }

  static of(facts: Pick<BlockedLine, "noFix" | "overrides">): BlockedLine {
    return Object.freeze(new BlockedLine(facts));
  }
}

// The commonest theme of the urgent advisories, how many have it out of how many, and how many let attackers run code.
export class RiskLine extends PlanLine<typeof PlanLineKind.Risk> {
  readonly theme: Theme;
  readonly count: number;
  readonly total: number;
  readonly runCode: number;

  private constructor({ theme, count, total, runCode }: Pick<RiskLine, "theme" | "count" | "total" | "runCode">) {
    super(PlanLineKind.Risk);
    this.theme = theme;
    this.count = count;
    this.total = total;
    this.runCode = runCode;
  }

  static of(facts: Pick<RiskLine, "theme" | "count" | "total" | "runCode">): RiskLine {
    return Object.freeze(new RiskLine(facts));
  }
}

// Every kind of plan line. A switch over it whose default takes `never` stops compiling when a kind is added.
export type AnyPlanLine = CleanLine | WaitingLine | TodayLine | QuickWinsLine | NeedsWorkLine | BlockedLine | RiskLine;

const dropInsOf = (changes: readonly Change[]) => changes.filter(({ dropsIn }) => dropsIn).length;
const standingIn = (changes: readonly AnyChange[], standing: Standing) =>
  changes.filter((change) => change.standing === standing);

// A theme, and how many advisories have it.
type ThemeCount = { readonly theme: Theme; readonly count: number };

// The risk line for the urgent advisories: their commonest theme, the first of the most common; none without a theme.
function risk(advisories: readonly Advisory[]): AnyPlanLine[] {
  const themes = advisories.flatMap(({ cweIds }) => themeOf(cweIds) ?? []);
  const counts: readonly ThemeCount[] = [...Map.groupBy(themes, (theme) => theme)].map(([theme, list]) => ({ theme, count: list.length }));
  const commonest = counts.reduce<ThemeCount | undefined>((best, each) => (best && best.count >= each.count ? best : each), undefined);
  if (!commonest) return [];
  const runCode = counts.find(({ theme }) => theme === Theme.RunCode)?.count ?? 0;
  return [RiskLine.of({ theme: commonest.theme, count: commonest.count, total: advisories.length, runCode })];
}

// One verdict's plan.
type PlanFor = (report: ScanReport) => AnyPlanLine[];

// VERDICTS decides the verdict and this answers it, one plan per verdict: its type will not compile without each one.
const PLANS: Readonly<Record<Verdict, PlanFor>> = Object.freeze({
  [Verdict.Clean]: ({ packagesChecked }) => [CleanLine.of(packagesChecked)],
  [Verdict.NothingUrgent]: ({ canWaitChanges }) => [
    WaitingLine.of({ updates: canWaitChanges.length, dropIns: dropInsOf(canWaitChanges) }),
  ],
  [Verdict.Critical]: urgentPlan,
  [Verdict.High]: urgentPlan,
});

// The plan's facts, from the report and its changes alone, so it is right with no model.
export const planOf = (report: ScanReport): readonly AnyPlanLine[] => Object.freeze(PLANS[report.verdict](report));

// The plan when something is to be fixed first: each line that applies, in order.
function urgentPlan({ fixFirst, changes }: ScanReport): AnyPlanLine[] {
  const { today, rest } = todayOf(changes);
  return [
    today,
    ...quickWins(rest),
    ...needsWork(changes),
    ...blocked(changes),
    ...risk(distinctAdvisoriesOf(fixFirst)),
  ];
}

// A Do now change that removes a malicious package or fixes an exploited one.
const alarmsNow = ({ group, items }: AnyChange): boolean =>
  group === Group.DoNow && items.some(({ action }) => isAlarming(action));

// Today's line, and the rest of the changes, which the quick wins count.
type Today = { readonly today: TodayLine; readonly rest: readonly AnyChange[] };

// Today's line: the alarming changes, or else the first change. The rest leave out a change Today names as the first
// thing to do.
function todayOf(changes: readonly AnyChange[]): Today {
  const alarming = changes.filter(alarmsNow);
  if (alarming.length > 0) return { today: TodayLine.of({ changes: alarming, first: undefined }), rest: changes };
  const [first, ...rest] = changes;
  return { today: TodayLine.of({ changes: changes.slice(0, 1), first }), rest };
}

// The packages the refresh fixes on every way in, other than malicious ones, and the changes that drop in.
function quickWins(rest: readonly AnyChange[]): AnyPlanLine[] {
  const refreshed = rest.reduce((sum, change) => sum + change.refreshed, 0);
  const dropIns = dropInsOf(rest);
  return refreshed > 0 || dropIns > 0 ? [QuickWinsLine.of({ refreshed, dropIns })] : [];
}

// The changes across a major version, other than overrides, which are blocked.
function needsWork(changes: readonly AnyChange[]): AnyPlanLine[] {
  const majors = standingIn(changes, Standing.NeedsWork);
  return majors.length > 0 ? [NeedsWorkLine.of(majors)] : [];
}

// The changes with no fix yet, and the overrides.
function blocked(changes: readonly AnyChange[]): AnyPlanLine[] {
  const noFix = standingIn(changes, Standing.NoFix);
  const overrides = standingIn(changes, Standing.Override);
  return noFix.length > 0 || overrides.length > 0 ? [BlockedLine.of({ noFix, overrides })] : [];
}
