import type { Advisory, Hop } from "./finding.ts";
import type { Severity } from "./severity.ts";
import type { Version } from "./version-scheme.ts";

// Updating one installed package version to the lowest fixed version no fixable advisory affects, or, for a
// malicious package without one, removing it.
export type RemediationAction = {
  readonly name: string;
  readonly from: Version;
  readonly to: Version | undefined;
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
  readonly mayNeedCodeChanges: boolean; // the target crosses what the version scheme treats as compatible
};

// Every advisory on it: those its target resolves, then those it does not.
export const advisoriesOf = ({ advisoriesResolved, unfixed }: RemediationAction): readonly Advisory[] => [
  ...advisoriesResolved,
  ...unfixed,
];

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
