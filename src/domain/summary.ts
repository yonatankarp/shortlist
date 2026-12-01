import { planOf } from "./plan.ts";
import type { ScanReport } from "./scan-report.ts";
import { checkedLines, InvalidSummary, type SummaryLimits } from "./summary-check.ts";

// A plan line stays one glance long unless the server is set otherwise.
export const SUMMARY_LIMITS: SummaryLimits = Object.freeze({ maxLineLength: 200, maxSentences: 2 });

// A report's plan: a model's lines, or, with none, the lines the presenter builds from the plan's facts. It is shown
// beside the report and never read to decide anything.
export class Summary {
  readonly lines: readonly string[];

  private constructor(lines: readonly string[]) {
    this.lines = Object.freeze([...lines]);
    Object.freeze(this);
  }

  // Only a model's summary has lines: the plan's own are built by the presenter.
  get byModel(): boolean {
    return this.lines.length > 0;
  }

  // A clean report has nothing for a model to say, and a malicious action keeps the plan's fixed words: nothing a model
  // writes may soften them.
  static keepsPlanWords({ actions }: ScanReport): boolean {
    return actions.length === 0 || actions.some((action) => action.malicious);
  }

  // A model's lines as the page shows them, kept only when there is one per line of the plan and each names nothing
  // the report does not have and keeps within the limits.
  static of(report: ScanReport, lines: readonly string[], limits: SummaryLimits): Summary {
    if (Summary.keepsPlanWords(report)) {
      throw new InvalidSummary("A malicious or clean report gets the plan's own words.");
    }
    if (lines.length !== planOf(report).length) throw new InvalidSummary("It must have one line per line of the plan.");
    return new Summary(checkedLines(report, lines, limits));
  }

  // The plan built from its facts, for when there is no model or its answer is not accepted.
  static plan(): Summary {
    return new Summary([]);
  }
}
