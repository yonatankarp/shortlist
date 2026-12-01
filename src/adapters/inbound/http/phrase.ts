import { type Change, Difficulty } from "../../../domain/change.ts";
import { DataSource, type FailureCases, FailureKind } from "../../../domain/failure.ts";
import type { RepoAddressScheme, RepoRef } from "../../../domain/repo-ref.ts";
import { ScanStep } from "../../../domain/scan.ts";
import { type ScanReport, Verdict } from "../../../domain/scan-report.ts";
import { SkippedKind } from "../../../domain/skipped.ts";

// Every word the page shows about a scan and its report as a whole, built here so every client says the same. A
// change's words are in change-phrase.ts, and the plan's in plan-phrase.ts.

// A count and its noun: "1 package", "2 packages".
export const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

// What the run screen calls each step.
export const STEP_LABEL: Readonly<Record<ScanStep, string>> = Object.freeze({
  [ScanStep.ReadingLockfile]: "Reading package-lock.json",
  [ScanStep.LookingUpAdvisories]: "Looking up advisories",
  [ScanStep.CheckingExploited]: "Checking known exploited",
  [ScanStep.FindingUpdates]: "Finding the right updates",
  [ScanStep.Ranking]: "Ranking",
  [ScanStep.WritingSummary]: "Writing the summary",
});

// What the customer calls each source, as the start of a sentence.
const SOURCE_NAME: Readonly<Record<DataSource, string>> = Object.freeze({
  [DataSource.LockfileHost]: "GitHub",
  [DataSource.AdvisoryDatabase]: "OSV.dev",
  [DataSource.ExploitedCatalog]: "The CISA KEV catalog",
});

// How long until GitHub lifts its rate limit, and how long a source that is down is given, as a reason says them.
const RATE_LIMIT_WAIT = "an hour";
const SOURCE_WAIT = "a few minutes";

// Why a scan failed, in terms the customer can act on. Nothing an upstream sent is in it.
export const failureReasons = (repo: RepoRef, addresses: RepoAddressScheme): FailureCases<string> =>
  Object.freeze({
    [FailureKind.RepositoryNotFound]: () =>
      `${addresses.addressOf(repo)} was not found. Check the URL; only public repositories can be scanned.`,
    [FailureKind.NoLockfile]: () =>
      "No package-lock.json at the repository root. Only npm's package-lock.json is read: run npm install, commit package-lock.json and scan again.",
    [FailureKind.LockfileVersion]: () =>
      "package-lock.json must be lockfile version 2 or 3. Regenerate it with npm 7 or later (npm install --package-lock-only) and commit it.",
    [FailureKind.RateLimited]: () =>
      `GitHub is rate-limiting requests. Setting GITHUB_TOKEN raises the limit; try again in ${RATE_LIMIT_WAIT}.`,
    [FailureKind.SourceUnavailable]: (source: DataSource) =>
      `${SOURCE_NAME[source]} is unavailable right now. Try again in ${SOURCE_WAIT}.`,
    [FailureKind.Unexpected]: () => "Something went wrong on our side. Scan again.",
  });

export const SKIPPED_HEADING: Readonly<Record<SkippedKind, string>> = Object.freeze({
  [SkippedKind.Link]: "Links to local folders",
  [SkippedKind.Git]: "Git dependencies",
  [SkippedKind.FileOrTarball]: "Files and tarballs",
  [SkippedKind.InvalidVersion]: "Versions we can't read",
  [SkippedKind.Withdrawn]: "Withdrawn advisories",
  [SkippedKind.NoReadableRange]: "Advisories without a readable range",
  [SkippedKind.RangeNotRead]: "Advisories read in part",
  [SkippedKind.NotFound]: "Advisories we couldn't find",
});

// What the page says about a verdict: its calm text, which only a result with nothing to fix first has, so a calm
// page does not claim more than the scan checked; its headline; and the parts of the line under the headline.
type VerdictWords = {
  readonly calm: string | undefined;
  readonly headline: (report: ScanReport) => string;
  readonly context: (report: ScanReport) => readonly string[] | undefined;
};

// Something to fix first: what to do, in a line, and the packages its changes fix.
const URGENT: VerdictWords = Object.freeze({
  calm: undefined,
  headline: urgentHeadline,
  context: ({ fixFirst, changes }: ScanReport) => packagesParts(fixFirst.length, changes),
});

const VERDICT_WORDS: Readonly<Record<Verdict, VerdictWords>> = Object.freeze({
  [Verdict.Clean]: Object.freeze({
    calm: "Only known advisories are checked, so this does not prove the packages are safe.",
    headline: ({ packagesChecked }: ScanReport) => `No known issues in ${plural(packagesChecked, "package", "packages")} checked`,
    context: () => undefined,
  }),
  [Verdict.NothingUrgent]: Object.freeze({
    calm: "Nothing is malicious, exploited, or critical or high in runtime code, so every update can wait.",
    headline: ({ canWaitChanges }: ScanReport) => `Nothing urgent: ${plural(canWaitChanges.length, "update", "updates")} can wait`,
    context: ({ canWait, canWaitChanges }: ScanReport) => packagesParts(canWait.length, canWaitChanges),
  }),
  [Verdict.Critical]: URGENT,
  [Verdict.High]: URGENT,
});

export const calmText = ({ verdict }: ScanReport): string | undefined => VERDICT_WORDS[verdict].calm;

// What to do, in a line: the malicious packages to remove, then the other urgent changes.
export const headline = (report: ScanReport): string => VERDICT_WORDS[report.verdict].headline(report);

// Under the headline, in parts the page shows apart: the vulnerable packages its updates fix, and how many of those
// updates drop in. With nothing urgent, the same for what can wait; nothing for a clean scan.
export const contextParts = (report: ScanReport): readonly string[] | undefined =>
  VERDICT_WORDS[report.verdict].context(report);

// Why some changes name the package itself: the registry is asked about only the first names, most urgent first.
export function pastCapText({ changesPastCap, maxRegistryNames }: ScanReport): string | undefined {
  if (changesPastCap === 0) return undefined;
  const changes = plural(changesPastCap, "change names", "changes name");
  const looked = `Shortlist looks up upgrade paths for the first ${plural(maxRegistryNames, "package", "packages")}`;
  return `${changes} the package itself: ${looked}, most urgent first.`;
}

export function verdictNote({ criticalWaiting: n }: ScanReport): string | undefined {
  if (n === 0) return undefined;
  const advisories = plural(n, "critical advisory", "critical advisories");
  return `${advisories} can wait because ${n === 1 ? "it is" : "they are"} only used in development.`;
}

function urgentHeadline({ fixFirst, changes }: ScanReport): string {
  const removals = fixFirst.filter(({ malicious }) => malicious).length;
  const updates = changes.filter(({ difficulty }) => difficulty !== Difficulty.Remove).length;
  const make = plural(updates, "update", "updates");
  if (removals === 0) return `Make ${make}`;
  const remove = `Remove ${plural(removals, "malicious package", "malicious packages")}`;
  return updates === 0 ? remove : `${remove}, then make ${make}`;
}

function packagesParts(packages: number, updates: readonly Change[]): readonly string[] {
  const dropIns = updates.filter(({ dropsIn }) => dropsIn).length;
  const some = `${dropIns} of the updates ${dropIns === 1 ? "is" : "are"} drop-in`;
  const easy = updates.length === 1 ? "the update is drop-in" : some;
  return Object.freeze([plural(packages, "vulnerable package", "vulnerable packages"), ...(dropIns > 0 ? [easy] : [])]);
}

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
