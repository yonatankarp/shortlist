import { type RemediationAction, urgentSeverityOf } from "./remediation-action.ts";

// A scan's actions, each list in rank order.
export type Ranked = {
  readonly fixFirst: readonly RemediationAction[];
  readonly canWait: readonly RemediationAction[];
};

const isFixFirst = (action: RemediationAction): boolean => urgentSeverityOf(action) !== undefined;

// Actions in rank order, split into Fix first, those urgent at some severity, and Can wait, each list keeping the order.
export function rankedOf(actions: readonly RemediationAction[]): Ranked {
  return Object.freeze({
    fixFirst: Object.freeze(actions.filter(isFixFirst)),
    canWait: Object.freeze(actions.filter((action) => !isFixFirst(action))),
  });
}
