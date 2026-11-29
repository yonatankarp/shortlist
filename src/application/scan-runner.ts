import { type Dependency, Finding, InvalidFinding, packageKey } from "../domain/finding.ts";
import { registryNames } from "../domain/change.ts";
import { type Ranked, rankActions, reportOf } from "../domain/prioritize.ts";
import type { OpenScan, QueuedScan, RunningScan } from "../domain/scan.ts";
import type { ScanId } from "../domain/scan-id.ts";
import type { ScanReport } from "../domain/scan-report.ts";
import { type Skipped, skip, SkippedKind } from "../domain/skipped.ts";
import { Summary, SUMMARY_LIMITS, type SummaryLimits } from "../domain/summary.ts";
import type { VersionScheme } from "../domain/version-scheme.ts";
import type { Releases } from "../domain/change.ts";
import type {
  AdvisoryMatch,
  AdvisorySource,
  DependencyAdvisories,
  ExploitedCatalog,
  LockfileContents,
  LockfileSource,
  Logger,
  PackageRegistry,
  ScanRepository,
  SkippedAdvisory,
  Summarizer,
} from "./ports.ts";
import { reasonFor, ScanFailure } from "./scan-failure.ts";

// The order in which a skipped advisory's causes are tried: it is listed under the first that applies.
const CAUSE_ORDER: readonly SkippedAdvisory["kind"][] = [
  SkippedKind.NotFound,
  SkippedKind.Withdrawn,
  SkippedKind.NoReadableRange,
  SkippedKind.RangeNotRead,
];

// A scan's registry lookups stop here: the urgent changes' names come first, and a package past the cap is its own
// update.
export const MAX_REGISTRY_NAMES = 150;

// Never the error itself: its cause could hold a body.
const causeOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

// The lockfile port promises one Dependency per name and version; the count does not lean on it.
const packagesCheckedIn = ({ dependencies }: LockfileContents): number => new Set(dependencies.map(packageKey)).size;

type ScanRunnerOptions = {
  readonly scans: ScanRepository;
  readonly lockfiles: LockfileSource;
  readonly advisories: AdvisorySource;
  readonly catalog: ExploitedCatalog;
  readonly registry: PackageRegistry;
  readonly summarizer?: Summarizer | undefined; // none: the summary is the template
  readonly scheme: VersionScheme; // the lockfile's ecosystem; one per scan
  readonly logger: Logger;
  readonly maxRegistryNames?: number | undefined;
  readonly summaryLimits?: SummaryLimits | undefined;
};

// Runs one scan from queued to its end, in the background, saving every transition.
export class ScanRunner {
  readonly #options: ScanRunnerOptions;

  constructor(options: ScanRunnerOptions) {
    this.#options = options;
  }

  // Never rejects: every error ends the scan or is logged.
  async run(queued: QueuedScan): Promise<void> {
    const { scans, lockfiles, advisories, catalog, scheme, logger } = this.#options;
    let open: OpenScan | undefined = queued; // what fails if a step throws; none once it completed
    const save = (next: RunningScan): RunningScan => {
      open = next;
      scans.save(next);
      return next;
    };
    try {
      let scan = save(queued.start());
      const lockfile = await lockfiles.read(scan.repo);
      scan = save(scan.advance());
      const matched = await advisories.match(lockfile.dependencies);
      scan = save(scan.advance());
      const exploited = await catalog.load();
      scan = save(scan.advance());
      const { findings, skipped } = this.#findings(matched, exploited);
      const ranked = rankActions(findings, scheme);
      const releases = await this.#releases(scan.id, ranked);
      scan = save(scan.advance());
      const report = reportOf(ranked, packagesCheckedIn(lockfile), [...lockfile.skipped, ...skipped], scheme, releases);
      scan = save(scan.advance());
      const done = scan.complete(report, await this.#summarize(scan.id, report));
      open = undefined;
      scans.save(done);
    } catch (error) {
      if (open) this.#fail(open, error);
      else logger.error(`Scan ${queued.id.value} completed, but saving it failed.`, error);
    }
  }

  // Logs an error the customer cannot act on, then saves the scan failed with the reason they can read.
  #fail(scan: OpenScan, error: unknown): void {
    const { logger, scans } = this.#options;
    if (!(error instanceof ScanFailure)) logger.error(`Scan ${scan.id.value} failed unexpectedly.`, error);
    try {
      scans.save(scan.fail(reasonFor(error, { repo: scan.repo })));
    } catch (failing) {
      logger.error(`Scan ${scan.id.value} could not be marked failed.`, failing);
    }
  }

  // The releases of the names the changes need, at most maxRegistryNames; none when the registry cannot be read.
  async #releases(id: ScanId, { fixFirst, canWait }: Ranked): Promise<Releases> {
    const { registry, scheme, logger, maxRegistryNames = MAX_REGISTRY_NAMES } = this.#options;
    const needed = new Set([...registryNames(fixFirst, scheme), ...registryNames(canWait, scheme)]);
    const names = [...needed].slice(0, maxRegistryNames);
    if (names.length === 0) return new Map();
    return registry.releases(names).catch((error: unknown) => {
      const fallback = "the npm registry could not be read, so nested packages are their own updates.";
      logger.warn(`Scan ${id.value}: ${fallback} ${causeOf(error)}`);
      return new Map();
    });
  }

  // A model is asked only when it has something to say: a malicious action always keeps the plan's own words.
  async #summarize(id: ScanId, report: ScanReport): Promise<Summary> {
    const { summarizer, logger, summaryLimits = SUMMARY_LIMITS } = this.#options;
    if (!summarizer || report.actions.length === 0 || Summary.keepsPlanWords(report)) return Summary.plan();
    try {
      return Summary.of(report, await summarizer.summarize(report), summaryLimits);
    } catch (error) {
      logger.warn(`Scan ${id.value}: the plan fell back to its own words. ${causeOf(error)}`);
      return Summary.plan();
    }
  }

  // The findings, and the advisories skipped. An advisory none of whose ranges contains the installed version was
  // checked: it is neither.
  #findings(matched: readonly DependencyAdvisories[], exploited: ReadonlySet<string>) {
    const { scheme } = this.#options;
    const findings = matched.flatMap(({ dependency, advisories }) =>
      advisories.flatMap((advisory) => findingOf(dependency, advisory, exploited, scheme) ?? []),
    );
    return { findings, skipped: firstCauses(matched) };
  }
}

// One advisory's finding for the dependency; none when no range of it contains the installed version.
function findingOf(
  dependency: Dependency,
  { ranges, ...advisory }: AdvisoryMatch,
  exploited: ReadonlySet<string>,
  scheme: VersionScheme,
): Finding | undefined {
  const isExploited = advisory.cveAliases.some((cve) => exploited.has(cve));
  try {
    return Finding.of({ dependency, advisory: { ...advisory, exploited: isExploited }, ranges }, scheme);
  } catch (error) {
    if (!(error instanceof InvalidFinding)) throw error;
    return undefined;
  }
}

const causeRank = (kind: SkippedAdvisory["kind"]): number => CAUSE_ORDER.indexOf(kind);

// Each skipped advisory id once, in the order first seen, under the first cause in CAUSE_ORDER that applies to it.
function firstCauses(matched: readonly DependencyAdvisories[]): Skipped[] {
  const byId = Map.groupBy(
    matched.flatMap(({ skipped }) => skipped),
    ({ id }) => id,
  );
  return [...byId].map(([id, causes]) => {
    const [first] = causes.map(({ kind }) => kind).sort((a, b) => causeRank(a) - causeRank(b));
    return skip(first as SkippedAdvisory["kind"], id);
  });
}
