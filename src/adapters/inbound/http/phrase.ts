import { DataSource, type FailureCases, FailureKind } from "../../../domain/failure.ts";
import type { RepoAddressScheme, RepoRef } from "../../../domain/repo-ref.ts";
import { ScanStep } from "../../../domain/scan.ts";

// Every word the run screen shows about a scan, built here so every client says the same. The report's words are in
// report-phrase.ts, a change's in change-phrase.ts, and the plan's in plan-phrase.ts.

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
