import type { Advisory, Hop } from "./finding.ts";
import { Severity } from "./severity.ts";
import type { SemverVersion } from "./version-scheme.ts";

// Updating one installed package version to the lowest fixed version no fixable advisory affects, or, for a
// malicious package without one, removing it.
export type RemediationAction = {
  readonly name: string;
  readonly from: SemverVersion;
  readonly to: SemverVersion | undefined;
  readonly direct: boolean;
  readonly dev: boolean;
  readonly severity: Severity; // its most severe advisory
  readonly exploited: boolean; // any of its advisories is
  readonly malicious: boolean; // any of its advisories is
  readonly advisoriesResolved: readonly Advisory[];
  // Not empty marks the action "no fix yet": some advisory has no fix the target reaches. An action with a
  // target still counts as having a fix.
  readonly unfixed: readonly Advisory[];
  readonly path: readonly string[]; // empty when direct
  readonly otherWays: number;
  readonly ways: readonly (readonly Hop[])[]; // as its Dependency has them
  readonly wanted: readonly string[];
};

// Every advisory on it: those its target resolves, then those it does not.
export const advisoriesOf = ({ advisoriesResolved, unfixed }: RemediationAction): readonly Advisory[] => [
  ...advisoriesResolved,
  ...unfixed,
];

// Every advisory on the actions once, by its id: one affecting two installed versions counts once.
export const distinctAdvisoriesOf = (actions: readonly RemediationAction[]): Advisory[] => [
  ...new Map(actions.flatMap(advisoriesOf).map((advisory) => [advisory.id, advisory])).values(),
];

// The one alarm rule: a malicious package, or an advisory known to be exploited. The urgency rule makes it critical,
// and the plan names it first.
export const isAlarming = ({ malicious, exploited }: RemediationAction): boolean => malicious || exploited;

// The severity an action is urgent at.
export type UrgentSeverity = typeof Severity.Critical | typeof Severity.High;

// The one urgency rule, behind Fix first, the verdict and the critical advisories waiting: the severity an action is
// urgent at, or undefined when it can wait. Malicious and exploited are critical even when development only:
// development tools run in CI next to secrets. Otherwise only a critical or high advisory in runtime code is urgent.
export function urgentSeverityOf(action: RemediationAction): UrgentSeverity | undefined {
  const { dev, severity } = action;
  if (isAlarming(action)) return Severity.Critical;
  if (dev) return undefined;
  return severity === Severity.Critical || severity === Severity.High ? severity : undefined;
}

export const Reason = {
  Malicious: "malicious",
  Exploited: "exploited",
  DevelopmentOnly: "development only",
} as const;
export type Reason = (typeof Reason)[keyof typeof Reason] | Severity;

// The one reason an action ranks where it does: the first that applies. The ranking uses every signal.
export function reasonOf(action: RemediationAction): Reason {
  if (action.malicious) return Reason.Malicious;
  if (action.exploited) return Reason.Exploited;
  if (action.dev) return Reason.DevelopmentOnly;
  return action.severity;
}
