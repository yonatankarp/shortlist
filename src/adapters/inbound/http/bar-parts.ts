import { Difficulty } from "../../../domain/change.ts";
import type { ScanReport } from "../../../domain/scan-report.ts";

// The stable code of each part of the proportion bar, which the page styles.
export const BarPartCode = { Remove: "remove", Urgent: "urgent", CanWait: "can-wait", Skipped: "skipped" } as const;
export type BarPartCode = (typeof BarPartCode)[keyof typeof BarPartCode];

// One part of the proportion bar: its code, its count and its legend words.
export type BarPart = { readonly part: BarPartCode; readonly count: number; readonly label: string };

const barPart = (part: BarPartCode, count: number, label: string): BarPart => Object.freeze({ part, count, label });

// The proportion bar: remove changes, the other urgent changes, can-wait changes and skipped items. The page leaves
// out a part with nothing in it.
export function barParts({ changes, canWaitChanges, skipped }: ScanReport): readonly BarPart[] {
  const removals = changes.filter(({ difficulty }) => difficulty === Difficulty.Remove).length;
  const updates = changes.length - removals;
  return Object.freeze([
    barPart(BarPartCode.Remove, removals, "remove"),
    barPart(BarPartCode.Urgent, updates, updates === 1 ? "urgent update" : "urgent updates"),
    barPart(BarPartCode.CanWait, canWaitChanges.length, "can wait"),
    barPart(BarPartCode.Skipped, skipped.length, "skipped"),
  ]);
}
