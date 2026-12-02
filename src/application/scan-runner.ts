import type { DependencyAdvisories } from "../domain/advisory-record.ts";
import { Releases } from "../domain/release.ts";
import { Finding } from "../domain/finding.ts";
import type { KnownExploited } from "../domain/known-exploited.ts";
import type { LockfileContents } from "../domain/lockfile.ts";
import { reportOf } from "../domain/build-report.ts";
import { rankActions } from "../domain/prioritize.ts";
import type { Ranked } from "../domain/ranked.ts";
import { registryNamesOf } from "../domain/registry-names.ts";
import type { OpenScan, QueuedScan, RunningScan } from "../domain/scan.ts";
import type { ScanId } from "../domain/scan-id.ts";
import type { ScanReport } from "../domain/scan-report.ts";
import { firstCauses } from "../domain/advisory-skip-rules.ts";
import type { Skipped } from "../domain/skipped.ts";
import { Summary } from "../domain/summary.ts";
import type { SummaryLimits } from "../domain/summary-check.ts";
import type { VersionScheme } from "../domain/version-scheme.ts";
import type {
  AdvisorySource,
  ExploitedCatalog,
  LockfileSource,
  Logger,
  PackageRegistry,
  ScanRepository,
  Summarizer,
} from "./ports.ts";
import { failureOf, ScanFailure } from "./scan-failure.ts";

// Never the error itself: its cause could hold a body.
const causeOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

type ScanRunnerOptions = {
  readonly scans: ScanRepository;
  readonly lockfiles: LockfileSource;
  readonly advisories: AdvisorySource;
  readonly catalog: ExploitedCatalog;
  readonly registry: PackageRegistry;
  readonly summarizer?: Summarizer | undefined; // none: the summary is the plan's own words
  readonly scheme: VersionScheme; // the lockfile's ecosystem; one per scan
  readonly logger: Logger;
  readonly maxRegistryNames: number; // the server's settings, from here down
  readonly summaryLimits: SummaryLimits;
};

// What a scan made of the advisories it matched: the findings, and each advisory it skipped, once.
type Checked = { readonly findings: readonly Finding[]; readonly skipped: readonly Skipped[] };

// Runs one scan from queued to its end, in the background, saving it as it enters each step.
export class ScanRunner {
  readonly #options: ScanRunnerOptions;

  constructor(options: ScanRunnerOptions) {
    this.#options = options;
    Object.freeze(this);
  }

  // Never rejects: an error fails the scan as it was last saved, or is logged once the scan completed.
  async run(queued: QueuedScan): Promise<void> {
    const { scans, lockfiles, advisories, catalog, scheme } = this.#options;
    try {
      const reading = this.#save(queued.start());
      const lockfile = await lockfiles.read(reading.repo);
      const lookingUp = this.#save(reading.advance());
      const matched = await advisories.match(lockfile.dependencies);
      const checking = this.#save(lookingUp.advance());
      const checked = this.#checked(matched, await catalog.load());
      const findingUpdates = this.#save(checking.advance());
      const ranked = rankActions(checked.findings, scheme);
      const releases = await this.#releases(findingUpdates.id, ranked);
      const ranking = this.#save(findingUpdates.advance());
      const report = this.#report(ranked, lockfile, checked, releases);
      const writing = this.#save(ranking.advance());
      scans.save(writing.complete(report, await this.#summary(writing.id, report)));
    } catch (error) {
      this.#end(queued.id, error);
    }
  }

  #save(scan: RunningScan): RunningScan {
    this.#options.scans.save(scan);
    return scan;
  }

  #checked(matched: readonly DependencyAdvisories[], exploited: KnownExploited): Checked {
    const { scheme } = this.#options;
    const findings = matched.flatMap(({ dependency, advisories }) =>
      advisories.flatMap((advisory) => Finding.affecting(dependency, advisory, exploited, scheme) ?? []),
    );
    return Object.freeze({ findings, skipped: firstCauses(matched.flatMap(({ skipped }) => skipped)) });
  }

  // The releases of the names the changes need; none when the registry cannot be read, which never fails a scan.
  async #releases(id: ScanId, ranked: Ranked): Promise<Releases> {
    const { registry, scheme, logger, maxRegistryNames } = this.#options;
    const names = registryNamesOf(ranked, scheme, maxRegistryNames);
    if (names.length === 0) return Releases.none();
    return registry.releases(names).catch((error: unknown) => {
      const fallback = "the package registry could not be read, so nested packages are their own updates.";
      logger.warn(`Scan ${id.value}: ${fallback} ${causeOf(error)}`);
      return Releases.none();
    });
  }

  // What the lockfile skipped comes before what the advisories did.
  #report(ranked: Ranked, lockfile: LockfileContents, { skipped }: Checked, releases: Releases): ScanReport {
    const { packagesChecked } = lockfile;
    const { scheme, maxRegistryNames } = this.#options;
    return reportOf(ranked, packagesChecked, [...lockfile.skipped, ...skipped], scheme, releases, maxRegistryNames);
  }

  // The model's lines when it is asked and they hold; else the plan's own words.
  async #summary(id: ScanId, report: ScanReport): Promise<Summary> {
    const { summarizer, logger, summaryLimits } = this.#options;
    if (!summarizer || Summary.keepsPlanWords(report)) return Summary.plan();
    try {
      return Summary.of(report, await summarizer.summarize(report), summaryLimits);
    } catch (error) {
      logger.warn(`Scan ${id.value}: the plan fell back to its own words. ${causeOf(error)}`);
      return Summary.plan();
    }
  }

  // Fails the scan as last saved. One saved completed stays completed: only its save threw, so that is logged.
  #end(id: ScanId, error: unknown): void {
    const last = this.#options.scans.get(id.value);
    if (last && !last.ended) this.#fail(last, error);
    else this.#options.logger.error(`Scan ${id.value} ended, but saving it failed.`, error);
  }

  // Logs an error the customer cannot act on, then saves the scan failed.
  #fail(scan: OpenScan, error: unknown): void {
    const { logger, scans } = this.#options;
    if (!(error instanceof ScanFailure)) logger.error(`Scan ${scan.id.value} failed unexpectedly.`, error);
    try {
      scans.save(scan.fail(failureOf(error)));
    } catch (failing) {
      logger.error(`Scan ${scan.id.value} could not be marked failed.`, failing);
    }
  }
}
