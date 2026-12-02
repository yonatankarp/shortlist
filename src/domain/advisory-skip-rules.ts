import type { AdvisoryMatch } from "./finding.ts";
import { type AdvisoryCause, type Skipped, type SkippedAdvisory, SkippedKind, skip } from "./skipped.ts";

export const SkipOutcomeKind = { Drop: "drop", KeepAndWarn: "keep and warn" } as const;
export type SkipOutcomeKind = (typeof SkipOutcomeKind)[keyof typeof SkipOutcomeKind];

// What a skip rule does with the advisory it applies to: drop it, or keep it with the ranges that were read. Either way
// it is listed as skipped. Like a sealed class: one final class per kind, AnySkipOutcome is every one of them.
export abstract class SkipOutcome<K extends SkipOutcomeKind = SkipOutcomeKind> {
  readonly kind: K;

  // The final classes add no fields, so the outcome is whole, and frozen, when this returns.
  protected constructor(kind: K) {
    this.kind = kind;
    Object.freeze(this);
  }

  // What a record that gives these advisories still gives its package.
  abstract advisoriesOf(advisories: readonly AdvisoryMatch[]): readonly AdvisoryMatch[];
}

export class DropOutcome extends SkipOutcome<typeof SkipOutcomeKind.Drop> {
  private constructor() {
    super(SkipOutcomeKind.Drop);
  }

  static of(): DropOutcome {
    return new DropOutcome();
  }

  advisoriesOf(): readonly AdvisoryMatch[] {
    return [];
  }
}

export class KeepAndWarnOutcome extends SkipOutcome<typeof SkipOutcomeKind.KeepAndWarn> {
  private constructor() {
    super(SkipOutcomeKind.KeepAndWarn);
  }

  static of(): KeepAndWarnOutcome {
    return new KeepAndWarnOutcome();
  }

  advisoriesOf(advisories: readonly AdvisoryMatch[]): readonly AdvisoryMatch[] {
    return advisories;
  }
}

export type AnySkipOutcome = DropOutcome | KeepAndWarnOutcome;

const DROP = DropOutcome.of();
const KEEP_AND_WARN = KeepAndWarnOutcome.of();

// A rule applies to a record that holds its cause.
export type AdvisorySkipRule = { readonly cause: AdvisoryCause; readonly outcome: AnySkipOutcome };

// An advisory is skipped under the first of these whose cause it holds, and listed once, under the first cause.
export const ADVISORY_SKIP_RULES: readonly AdvisorySkipRule[] = Object.freeze([
  { cause: SkippedKind.NotFound, outcome: DROP },
  { cause: SkippedKind.Withdrawn, outcome: DROP },
  { cause: SkippedKind.NoReadableRange, outcome: DROP },
  { cause: SkippedKind.RangeNotRead, outcome: KEEP_AND_WARN },
]);

// The causes in the order of their rules.
const CAUSES: readonly AdvisoryCause[] = ADVISORY_SKIP_RULES.map(({ cause }) => cause);

// Each skipped advisory once, in the order first seen, under its first cause.
export function firstCauses(skipped: readonly SkippedAdvisory[]): readonly Skipped[] {
  const causeById = new Map<string, AdvisoryCause>(); // a Map keeps the order each id was first seen
  for (const { id, kind } of skipped) {
    const held = causeById.get(id);
    if (held === undefined || CAUSES.indexOf(kind) < CAUSES.indexOf(held)) causeById.set(id, kind);
  }
  return Object.freeze([...causeById].map(([id, kind]) => skip(kind, id)));
}
