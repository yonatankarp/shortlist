// An advisory's reviewed severity level. Unrated: the advisory has none, or one the adapter does not know.
export const Severity = {
  Critical: "critical",
  High: "high",
  Moderate: "moderate",
  Low: "low",
  Unrated: "unrated",
} as const;
export type Severity = (typeof Severity)[keyof typeof Severity];

const RANK: Readonly<Record<Severity, number>> = {
  [Severity.Critical]: 3,
  [Severity.High]: 2,
  [Severity.Moderate]: 1,
  [Severity.Unrated]: 1, // as moderate, so a missing rating is neither ignored nor exaggerated
  [Severity.Low]: 0,
};

// Higher is more severe.
export function severityRank(severity: Severity): number {
  return RANK[severity];
}

// The highest ranked of a non-empty list. On a tie in rank, a rated severity wins over Unrated, so
// "severity not rated" means no rating at the top.
export function mostSevere(severities: readonly Severity[]): Severity {
  const isWorse = (severity: Severity, worst: Severity) =>
    severityRank(severity) > severityRank(worst) ||
    (severityRank(severity) === severityRank(worst) && worst === Severity.Unrated);
  return severities.reduce((worst, severity) => (isWorse(severity, worst) ? severity : worst));
}
