import type { Advisory } from "./finding.ts";
import { type AnyChange, Difficulty, fullyFixes, Group, type Change, OverrideChange, RefreshChange } from "./change.ts";
import { advisoriesOf } from "./remediation-action.ts";
import { type ScanReport, Verdict } from "./scan-report.ts";
import { unreachable } from "./unreachable.ts";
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

const dropInsOf = (changes: readonly Change[]) =>
  changes.filter(({ difficulty }) => difficulty === Difficulty.DropIn).length;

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

// The plan's facts, from the report and its changes alone, so it is right with no model.
export function planOf(report: ScanReport): PlanLine[] {
  const { canWaitChanges } = report;
  switch (report.verdict) {
    case Verdict.Clean:
      return [{ kind: "clean", packages: report.packagesChecked }];
    case Verdict.NothingUrgent:
      return [{ kind: "waiting", updates: canWaitChanges.length, dropIns: dropInsOf(canWaitChanges) }];
    case Verdict.Critical:
    case Verdict.High:
      return urgentPlan(report);
    default:
      return unreachable(report.verdict);
  }
}

// The plan when something is to be fixed first: each line that applies, in order.
function urgentPlan({ fixFirst, changes }: ScanReport): PlanLine[] {
  const { today, rest } = todayOf(changes);
  const advisories = [...new Map(fixFirst.flatMap(advisoriesOf).map((advisory) => [advisory.id, advisory])).values()];
  return [
    { kind: "today", changes: today },
    ...quickWins(rest),
    ...needsWork(changes),
    ...blocked(changes),
    ...risk(advisories),
  ];
}

// A Do now change that removes a malicious package or fixes an exploited one.
const isAlarming = ({ group, items }: AnyChange): boolean =>
  group === Group.DoNow && items.some(({ action }) => action.malicious || action.exploited);

// The changes Today names, and the rest, which the quick wins count.
type Today = { readonly today: readonly AnyChange[]; readonly rest: readonly AnyChange[] };

// Today's changes: the alarming ones, or else the first change. The rest leave out a change Today names as the first
// thing to do.
function todayOf(changes: readonly AnyChange[]): Today {
  const alarming = changes.filter(isAlarming);
  return alarming.length > 0
    ? { today: alarming, rest: changes }
    : { today: changes.slice(0, 1), rest: changes.slice(1) };
}

// The packages the refresh fixes on every way in, other than malicious ones, and the changes that drop in.
function quickWins(rest: readonly AnyChange[]): PlanLine[] {
  const refresh = rest.find((change) => change instanceof RefreshChange);
  const refreshed = refresh?.items.filter((item) => fullyFixes(item) && !item.action.malicious).length ?? 0;
  const dropIns = dropInsOf(rest);
  return refreshed > 0 || dropIns > 0 ? [{ kind: "quick wins", refreshed, dropIns }] : [];
}

// The changes across a major version, other than overrides, which are blocked.
function needsWork(changes: readonly AnyChange[]): PlanLine[] {
  const majors = changes.filter(
    (change) => change.difficulty === Difficulty.CodeChanges && !(change instanceof OverrideChange),
  );
  return majors.length > 0 ? [{ kind: "needs work", changes: majors }] : [];
}

// The changes with no fix yet, and the overrides.
function blocked(changes: readonly AnyChange[]): PlanLine[] {
  const noFix = changes.filter(({ difficulty }) => difficulty === Difficulty.NoFix);
  const overrides = changes.filter((change) => change instanceof OverrideChange);
  return noFix.length > 0 || overrides.length > 0 ? [{ kind: "blocked", noFix, overrides }] : [];
}
