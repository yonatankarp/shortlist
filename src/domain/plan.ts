import type { Advisory } from "./finding.ts";
import { type AnyChange, type Change, Group, Standing } from "./change.ts";
import { distinctAdvisoriesOf, isAlarming } from "./remediation-action.ts";
import { type ScanReport, Verdict } from "./scan-report.ts";
import { Theme, themeOf } from "./weakness.ts";

// The facts of a short plan, one per line that applies, in order. The presenter words them; a model may reword them.
export type PlanLine =
  | { readonly kind: "clean"; readonly packages: number }
  | { readonly kind: "waiting"; readonly updates: number; readonly dropIns: number }
  // the Do now changes that remove a malicious package or fix an exploited one, or else the first urgent change
  | { readonly kind: "today"; readonly changes: readonly AnyChange[] }
  | { readonly kind: "quick wins"; readonly refreshed: number; readonly dropIns: number }
  | { readonly kind: "needs work"; readonly changes: readonly AnyChange[] } // across a major version, in rank order
  | { readonly kind: "blocked"; readonly noFix: readonly AnyChange[]; readonly overrides: readonly AnyChange[] }
  // the commonest theme of the urgent advisories, and how many let attackers run code
  | {
      readonly kind: "risk";
      readonly theme: Theme;
      readonly count: number;
      readonly total: number;
      readonly runCode: number;
    };

const dropInsOf = (changes: readonly Change[]) => changes.filter(({ dropsIn }) => dropsIn).length;
const standingIn = (changes: readonly AnyChange[], standing: Standing) =>
  changes.filter((change) => change.standing === standing);

function risk(advisories: readonly Advisory[]): PlanLine[] {
  const themes = advisories.flatMap(({ cweIds }) => themeOf(cweIds) ?? []);
  const counts = Map.groupBy(themes, (theme) => theme);
  const [theme, top] = [...counts].reduce<[Theme | undefined, Theme[]]>(
    (best, [each, list]) => (list.length > best[1].length ? [each, list] : best),
    [undefined, []],
  );
  if (!theme) return [];
  const runCode = counts.get(Theme.RunCode)?.length ?? 0;
  return [{ kind: "risk", theme, count: top.length, total: advisories.length, runCode }];
}

// One verdict's plan.
type PlanFor = (report: ScanReport) => PlanLine[];

// VERDICTS decides the verdict and this answers it, one plan per verdict: its type will not compile without each one.
const PLANS: Readonly<Record<Verdict, PlanFor>> = {
  [Verdict.Clean]: ({ packagesChecked }) => [{ kind: "clean", packages: packagesChecked }],
  [Verdict.NothingUrgent]: ({ canWaitChanges }) => [
    { kind: "waiting", updates: canWaitChanges.length, dropIns: dropInsOf(canWaitChanges) },
  ],
  [Verdict.Critical]: urgentPlan,
  [Verdict.High]: urgentPlan,
};

// The plan's facts, from the report and its changes alone, so it is right with no model.
export const planOf = (report: ScanReport): PlanLine[] => PLANS[report.verdict](report);

// The plan when something is to be fixed first: each line that applies, in order.
function urgentPlan({ fixFirst, changes }: ScanReport): PlanLine[] {
  const { today, rest } = todayOf(changes);
  return [
    { kind: "today", changes: today },
    ...quickWins(rest),
    ...needsWork(changes),
    ...blocked(changes),
    ...risk(distinctAdvisoriesOf(fixFirst)),
  ];
}

// A Do now change that removes a malicious package or fixes an exploited one.
const alarmsNow = ({ group, items }: AnyChange): boolean =>
  group === Group.DoNow && items.some(({ action }) => isAlarming(action));

// The changes Today names, and the rest, which the quick wins count.
type Today = { readonly today: readonly AnyChange[]; readonly rest: readonly AnyChange[] };

// Today's changes: the alarming ones, or else the first change. The rest leave out a change Today names as the first
// thing to do.
function todayOf(changes: readonly AnyChange[]): Today {
  const alarming = changes.filter(alarmsNow);
  return alarming.length > 0
    ? { today: alarming, rest: changes }
    : { today: changes.slice(0, 1), rest: changes.slice(1) };
}

// The packages the refresh fixes on every way in, other than malicious ones, and the changes that drop in.
function quickWins(rest: readonly AnyChange[]): PlanLine[] {
  const refreshed = rest.reduce((sum, change) => sum + change.refreshed, 0);
  const dropIns = dropInsOf(rest);
  return refreshed > 0 || dropIns > 0 ? [{ kind: "quick wins", refreshed, dropIns }] : [];
}

// The changes across a major version, other than overrides, which are blocked.
function needsWork(changes: readonly AnyChange[]): PlanLine[] {
  const majors = standingIn(changes, Standing.NeedsWork);
  return majors.length > 0 ? [{ kind: "needs work", changes: majors }] : [];
}

// The changes with no fix yet, and the overrides.
function blocked(changes: readonly AnyChange[]): PlanLine[] {
  const noFix = standingIn(changes, Standing.NoFix);
  const overrides = standingIn(changes, Standing.Override);
  return noFix.length > 0 || overrides.length > 0 ? [{ kind: "blocked", noFix, overrides }] : [];
}
