// Writes web/src/mock/scenarios.json, the scans the page plays back in development with ?mock=<name>. Every
// state is a real Scan walked the way the scan runner walks it and run through the real presenter, so the page
// sees what the API sends. The file is not committed: `npm run dev`, `npm test` and `npm run typecheck` run this first.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { gitHubAddressScheme } from "../src/adapters/inbound/github-address.ts";
import { presentScan } from "../src/adapters/inbound/http/present.ts";
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { reportOf } from "../src/domain/build-report.ts";
import { Releases } from "../src/domain/release.ts";
import {
  type AnyFailure,
  DataSource,
  LockfileVersionFailure,
  NoLockfileFailure,
  RateLimitedFailure,
  RepositoryNotFoundFailure,
  SourceUnavailableFailure,
  UnexpectedFailure,
} from "../src/domain/failure.ts";
import type { Finding } from "../src/domain/finding.ts";
import { rankActions } from "../src/domain/prioritize.ts";
import { MAX_REGISTRY_NAMES, registryNamesOf } from "../src/domain/registry-names.ts";
import { RepoRef } from "../src/domain/repo-ref.ts";
import { type AnyScan, type RunningScan, Scan, STEPS } from "../src/domain/scan.ts";
import { ScanId } from "../src/domain/scan-id.ts";
import { Severity } from "../src/domain/severity.ts";
import type { Skipped } from "../src/domain/skipped.ts";
import { SUMMARY_LIMITS } from "../src/domain/summary-check.ts";
import { Summary } from "../src/domain/summary.ts";
import type { Played, Scenario } from "../web/src/mock/scenario.ts";
import { malicious, registry } from "./domain-support.ts";
import { APP, BSON, BULKY, BULKY_URGENT, BULKY_WAITING, LISTING, MODEL_LINES, MONGODB, NCONF, REFRESHED, SKIPPED, SWIG, TYPICAL, UGLIFY, UNDERSCORE } from "./mock-fixtures.ts";
import { PACKAGES_CHECKED, scanIdOf } from "./page-fixtures.ts";

export const SCENARIOS_FILE = join(import.meta.dirname, "..", "web", "src", "mock", "scenarios.json");

const LAST_STEP = STEPS.length - 1;

// A scan from queued through the step at `until`, the way the scan runner saves it: every state, and the last,
// still running.
type Walked = { readonly scans: AnyScan[]; readonly running: RunningScan };

function walk(serial: number, name: string, until: number): Walked {
  const queued = Scan.create(ScanId.of(scanIdOf(serial)), RepoRef.of("example-org", name));
  let running = queued.start();
  const scans: AnyScan[] = [queued, running];
  for (let step = 0; step < until; step++) scans.push((running = running.advance()));
  return { scans, running };
}

// Ticks before each state: none before the first, `slowLast` before the last, one before any other.
function ticksBefore(index: number, count: number, slowLast: number): number {
  if (index === 0) return 0;
  return index === count - 1 ? slowLast : 1;
}

const played = (scans: readonly AnyScan[], slowLast = 1): Played[] =>
  scans.map((scan, index) => ({ after: ticksBefore(index, scans.length, slowLast), scan: presentScan(scan, gitHubAddressScheme) }));

// `maxRegistryNames` is the cap the registry was asked under.
type Completed = {
  readonly findings: readonly Finding[];
  readonly packages?: number;
  readonly skipped?: readonly Skipped[];
  readonly modelLines?: readonly string[];
  readonly slowLast?: number;
  readonly releases?: Releases;
  readonly maxRegistryNames?: number;
};

function completed(
  serial: number,
  name: string,
  { findings, packages = PACKAGES_CHECKED, skipped = [], modelLines, slowLast, releases = Releases.none(), maxRegistryNames = MAX_REGISTRY_NAMES }: Completed,
): Played[] {
  const { scans, running } = walk(serial, name, LAST_STEP);
  const report = reportOf(rankActions(findings, npmVersionScheme), packages, skipped, npmVersionScheme, releases, maxRegistryNames);
  // Summary.of throws when the lines fail the grounding check, so a bad answer stops the generator.
  const summary = modelLines === undefined ? Summary.plan() : Summary.of(report, modelLines, SUMMARY_LIMITS);
  scans.push(running.complete(report, summary));
  return played(scans, slowLast);
}

function failed(serial: number, name: string, step: number, failure: AnyFailure): Played[] {
  const { scans, running } = walk(serial, name, step);
  scans.push(running.fail(failure));
  return played(scans);
}

const unavailable = SourceUnavailableFailure.of;

const RELEASES = registry(LISTING);

// As if the server ran with MAX_REGISTRY_NAMES=5, so the app's scan asks the registry for only some of its names.
const SMALL_CAP = 5;

// What the registry answers a scan of the findings under the cap: the releases of only the names the scan asks for.
function releasesUnder(findings: readonly Finding[], cap: number): Releases {
  const asked = registryNamesOf(rankActions(findings, npmVersionScheme), npmVersionScheme, cap);
  return registry(Object.fromEntries(Object.entries(LISTING).filter(([name]) => asked.includes(name))));
}

const refusedStart = (): string => {
  try {
    gitHubAddressScheme.parse("example.com/example-org/shop");
  } catch (error) {
    return (error as Error).message;
  }
  throw new Error("The URL was accepted.");
};

export function buildScenarios(): Record<string, Scenario> {
  return {
    "no-known-issues": { about: "No known issues", states: completed(1, "tidy", { findings: [] }) },
    "nothing-urgent": { about: "Only Can wait", states: completed(2, "calm", { findings: TYPICAL.filter(({ dependency, advisory }) => !advisory.exploited && (dependency.dev || advisory.severity === Severity.Moderate || advisory.severity === Severity.Low)) }) },
    "typical-repo": { about: "A few Fix first, some Can wait, the plan in its own words", states: completed(3, "shop", { findings: TYPICAL }) },
    "ai-summary": { about: "The typical repository with an AI-written plan", states: completed(4, "shop", { findings: TYPICAL, modelLines: MODEL_LINES }) },
    "template-summary": { about: "The typical repository with the plan in its own words", states: completed(5, "shop", { findings: TYPICAL }) },
    "malicious-first": {
      about: "A malicious package first",
      states: completed(6, "shop", { findings: [malicious({ name: "event-streamer", version: "3.3.6", summary: "Malicious code in event-streamer" }), ...TYPICAL.slice(1, 4), ...TYPICAL.slice(5)] }),
    },
    "bulky-repo": { about: `${BULKY_URGENT} Fix first, ${BULKY_WAITING} Can wait`, states: completed(7, "bulky-app", { findings: BULKY, packages: 1480 }) },
    "skipped-items": { about: "Skipped items of every kind", states: completed(8, "mixed", { findings: TYPICAL.slice(1, 3), skipped: SKIPPED }) },
    "repository-not-found": { about: "Failed: repository not found", states: failed(9, "shop", 0, RepositoryNotFoundFailure.of()) },
    "no-lockfile": { about: "Failed: no package-lock.json", states: failed(10, "shop", 0, NoLockfileFailure.of()) },
    "lockfile-version": { about: "Failed: an old lockfile version", states: failed(11, "shop", 0, LockfileVersionFailure.of()) },
    "rate-limited": { about: "Failed: rate limited", states: failed(12, "shop", 0, RateLimitedFailure.of()) },
    "repository-host-unavailable": { about: "Failed: the repository host is unavailable", states: failed(18, "shop", 0, unavailable(DataSource.LockfileHost)) },
    "advisories-unavailable": { about: "Failed: the advisory database is unavailable", states: failed(13, "shop", 1, unavailable(DataSource.AdvisoryDatabase)) },
    "exploited-list-unavailable": { about: "Failed: the known exploited list is unavailable", states: failed(14, "shop", 2, unavailable(DataSource.ExploitedCatalog)) },
    "unexpected-error": { about: "Failed: an unexpected error", states: failed(15, "shop", 4, UnexpectedFailure.of()) },
    "gone-mid-stream": { about: "The scan is lost before it ends", states: [...played(walk(16, "shop", 2).scans), { after: 1, gone: true }] },
    "slow-summary": { about: "The summary takes long", states: completed(17, "shop", { findings: TYPICAL, slowLast: 12 }) },
    "changes-app": { about: "Changes: a malicious refresh first, Do now and This week", states: completed(19, "node-app", { findings: APP, packages: 960, skipped: SKIPPED.slice(0, 1), releases: RELEASES }) },
    "changes-refresh": { about: "Changes: one refresh fixes many", states: completed(20, "shop", { findings: REFRESHED, releases: RELEASES }) },
    "changes-parent-upgrade": { about: "Changes: a parent upgrade", states: completed(21, "shop", { findings: [BSON], releases: RELEASES }) },
    "changes-folding": { about: "Changes: a parent upgrade folded into a direct update", states: completed(22, "shop", { findings: [BSON, MONGODB], releases: RELEASES }) },
    "changes-override": { about: "Changes: an override, or wait for a fix", states: completed(23, "shop", { findings: [NCONF, UNDERSCORE], releases: RELEASES }) },
    "changes-no-fix": { about: "Changes: no fix yet", states: completed(24, "shop", { findings: [SWIG, UGLIFY], releases: RELEASES }) },
    "changes-registry-down": { about: "Changes: the npm registry is unavailable", states: completed(25, "node-app", { findings: APP, packages: 960 }) },
    "changes-past-cap": {
      about: "Changes: past the registry cap, a package is its own change",
      states: completed(26, "node-app", { findings: APP, packages: 960, releases: releasesUnder(APP, SMALL_CAP), maxRegistryNames: SMALL_CAP }),
    },
    "start-refused": { about: "The start is refused: not a github.com URL", refused: refusedStart(), states: [] },
  };
}

export const scenariosJson = (): string => `${JSON.stringify(buildScenarios(), null, 2)}\n`;

if (import.meta.main) writeFileSync(SCENARIOS_FILE, scenariosJson());
