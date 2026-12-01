import { isRefresh } from "./change.ts";
import { pathOf } from "./lockfile.ts";
import type { Ranked } from "./ranked.ts";
import type { RemediationAction } from "./remediation-action.ts";
import type { VersionScheme } from "./version-scheme.ts";

// A scan asks the registry for at most this many names unless the server is set otherwise.
export const MAX_REGISTRY_NAMES = 150;

// The names whose releases the changes need: those on the ways of indirect actions a refresh does not fix.
export function registryNames(actions: readonly RemediationAction[], scheme: VersionScheme): string[] {
  const climbing = actions.filter((action) => action.to && !action.direct && !isRefresh(action, scheme));
  return [...new Set(climbing.flatMap(({ ways }) => ways.flatMap(pathOf)))];
}

// Every name the changes need, the urgent changes' first, each once.
function neededNamesOf({ fixFirst, canWait }: Ranked, scheme: VersionScheme): readonly string[] {
  return [...new Set([...registryNames(fixFirst, scheme), ...registryNames(canWait, scheme)])];
}

// The names a scan asks the registry for, at most `max`: those the urgent changes need first, then the can-wait
// changes'. A package whose names fall past the cap is its own change.
export function registryNamesOf(ranked: Ranked, scheme: VersionScheme, max: number): readonly string[] {
  return Object.freeze(neededNamesOf(ranked, scheme).slice(0, max));
}

// The names the changes need that fall past the cap `max`, which the registry is not asked for.
export function namesPastCap(ranked: Ranked, scheme: VersionScheme, max: number): readonly string[] {
  return Object.freeze(neededNamesOf(ranked, scheme).slice(max));
}
