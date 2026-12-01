import type { Advisory } from "./finding.ts";
import type { Dependency, Way } from "./lockfile.ts";
import { mostSevere, Severity } from "./severity.ts";
import { InRange, type SemverVersion, type VersionScheme } from "./version-scheme.ts";

type RemediationActionOf = Pick<RemediationAction, "dependency" | "to" | "advisoriesResolved" | "unfixed">;

// Updating one installed package version to the lowest fixed version no fixable advisory affects, or, for a
// malicious package without one, removing it. It stores its Dependency, its target and its advisories; the rest
// follows from them. RemediationAction.of freezes it and copies of its lists.
export class RemediationAction {
  readonly dependency: Dependency;
  readonly to: SemverVersion | undefined;
  readonly advisoriesResolved: readonly Advisory[];
  // Not empty marks the action "no fix yet": some advisory has no fix the target reaches. An action with a
  // target still counts as having a fix.
  readonly unfixed: readonly Advisory[];

  private constructor({ dependency, to, advisoriesResolved, unfixed }: RemediationActionOf) {
    this.dependency = dependency;
    this.to = to;
    this.advisoriesResolved = Object.freeze([...advisoriesResolved]);
    this.unfixed = Object.freeze([...unfixed]);
  }

  static of(action: RemediationActionOf): RemediationAction {
    return Object.freeze(new RemediationAction(action));
  }

  get name(): string {
    return this.dependency.name;
  }

  get from(): SemverVersion {
    return this.dependency.version;
  }

  get direct(): boolean {
    return this.dependency.direct;
  }

  get dev(): boolean {
    return this.dependency.dev;
  }

  get ways(): readonly Way[] {
    return this.dependency.ways;
  }

  get wanted(): readonly string[] {
    return this.dependency.wanted;
  }

  // Every advisory on it: those its target resolves, then those it does not.
  get advisories(): readonly Advisory[] {
    return Object.freeze([...this.advisoriesResolved, ...this.unfixed]);
  }

  // Its most severe advisory's; an action always has one.
  get severity(): Severity {
    return mostSevere(this.advisories.map((advisory) => advisory.severity));
  }

  // Any of its advisories is.
  get exploited(): boolean {
    return this.advisories.some((advisory) => advisory.exploited);
  }

  // Any of its advisories is.
  get malicious(): boolean {
    return this.advisories.some((advisory) => advisory.malicious);
  }
}

// Every advisory on the actions once, by its id: one affecting two installed versions counts once.
export const distinctAdvisoriesOf = (actions: readonly RemediationAction[]): Advisory[] =>
  [...new Map(actions.flatMap((action) => action.advisories).map((advisory) => [advisory.id, advisory])).values()];

// The one alarm rule: malicious, or known to be exploited. It is urgent at critical, and first in the plan.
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

// Every range declared for it admits its target, so refreshing package-lock.json fixes it everywhere.
// shortcut: npm picks the highest version in range, which is taken to be clean when the lowest fixed one is in range.
export const isRefresh = ({ to, wanted }: RemediationAction, scheme: VersionScheme): boolean =>
  to !== undefined && wanted.length > 0 && wanted.every((range) => scheme.satisfies(to, range) === InRange.Yes);
