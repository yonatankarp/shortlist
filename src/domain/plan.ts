import type { Advisory } from "./finding.ts";
import { Difficulty, fullyFixes, Group, type Move, MoveKind } from "./move.ts";
import type { ScanReport } from "./scan-report.ts";
import { Theme, themeOf } from "./weakness.ts";

// The facts of a short plan, one per line that applies, in order. The presenter words them; a model may reword them.
export type PlanLine =
  | { readonly kind: "clean"; readonly packages: number }
  | { readonly kind: "waiting"; readonly updates: number; readonly dropIns: number }
  // the Do now moves that remove a malicious package or fix an exploited one, or else the first urgent move
  | { readonly kind: "today"; readonly moves: readonly Move[] }
  | { readonly kind: "quick wins"; readonly refreshed: number; readonly dropIns: number }
  | { readonly kind: "needs work"; readonly moves: readonly Move[] } // across a major version, in rank order
  | { readonly kind: "blocked"; readonly noFix: readonly Move[]; readonly overrides: readonly Move[] }
  // the commonest theme of the urgent advisories, and how many let attackers run code
  | { readonly kind: "risk"; readonly theme: Theme; readonly count: number; readonly total: number; readonly runCode: number };

const dropInsOf = (moves: readonly Move[]) => moves.filter(({ difficulty }) => difficulty === Difficulty.DropIn).length;

function risk(advisories: readonly Advisory[]): PlanLine[] {
  const themes = advisories.flatMap(({ cweIds }) => themeOf(cweIds) ?? []);
  const counts = Map.groupBy(themes, (theme) => theme);
  const [theme, top] = [...counts].reduce<[Theme | undefined, Theme[]]>((best, [each, list]) => (list.length > best[1].length ? [each, list] : best), [undefined, []]);
  if (!theme) return [];
  return [{ kind: "risk", theme, count: top.length, total: advisories.length, runCode: counts.get(Theme.RunCode)?.length ?? 0 }];
}

// The plan's facts, from the report and its moves alone, so it is right with no model.
export function planOf({ actions, fixFirst, moves, canWaitMoves, packagesChecked }: ScanReport): PlanLine[] {
  if (actions.length === 0) return [{ kind: "clean", packages: packagesChecked }];
  if (fixFirst.length === 0) return [{ kind: "waiting", updates: canWaitMoves.length, dropIns: dropInsOf(canWaitMoves) }];
  const alarming = moves.filter(({ group, items }) => group === Group.DoNow && items.some(({ action }) => action.malicious || action.exploited));
  const today = alarming.length > 0 ? alarming : moves.slice(0, 1);
  // Quick wins leave out a move Today already names as the first thing to do.
  const rest = alarming.length > 0 ? moves : moves.slice(1);
  const refresh = rest.find(({ kind }) => kind === MoveKind.Refresh);
  const refreshed = refresh?.items.filter((item) => fullyFixes(item) && !item.action.malicious).length ?? 0;
  const dropIns = dropInsOf(rest);
  const majors = moves.filter(({ kind, difficulty }) => difficulty === Difficulty.CodeChanges && kind !== MoveKind.Override);
  const noFix = moves.filter(({ difficulty }) => difficulty === Difficulty.NoFix);
  const overrides = moves.filter(({ kind }) => kind === MoveKind.Override);
  const advisories = [...new Map(fixFirst.flatMap(({ advisoriesResolved, unfixed }) => [...advisoriesResolved, ...unfixed]).map((advisory) => [advisory.id, advisory])).values()];
  return [
    { kind: "today", moves: today },
    ...(refreshed > 0 || dropIns > 0 ? [{ kind: "quick wins", refreshed, dropIns } as const] : []),
    ...(majors.length > 0 ? [{ kind: "needs work", moves: majors } as const] : []),
    ...(noFix.length > 0 || overrides.length > 0 ? [{ kind: "blocked", noFix, overrides } as const] : []),
    ...risk(advisories),
  ];
}
