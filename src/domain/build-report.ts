import { Urgency } from "./change.ts";
import type { Releases } from "./release.ts";
import { planChanges } from "./plan-changes.ts";
import type { Ranked } from "./ranked.ts";
import { namesPastCap } from "./registry-names.ts";
import { ScanReport } from "./scan-report.ts";
import type { Skipped } from "./skipped.ts";
import type { VersionScheme } from "./version-scheme.ts";

// The review of ranked actions: their changes, and what the scan checked and skipped. An empty `releases` means
// the registry couldn't be read, so every nested action a refresh does not fix is a package change. `maxRegistryNames`
// is the cap the registry was asked under: a change that names its package only because of it is counted.
export function reportOf(
  ranked: Ranked,
  packagesChecked: number,
  skipped: readonly Skipped[],
  scheme: VersionScheme,
  releases: Releases,
  maxRegistryNames: number,
): ScanReport {
  const { fixFirst, canWait } = ranked;
  const pastCap = namesPastCap(ranked, scheme, maxRegistryNames);
  return ScanReport.of({
    fixFirst,
    canWait,
    changes: planChanges(fixFirst, Urgency.FixFirst, releases, scheme, pastCap),
    canWaitChanges: planChanges(canWait, Urgency.CanWait, releases, scheme, pastCap),
    packagesChecked,
    skipped,
    maxRegistryNames,
  });
}
