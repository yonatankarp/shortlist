// The ports the use cases need, one per external capability. Adapters implement them; tests fake them.
import type { Advisory, AffectedRange, Dependency } from "../domain/finding.ts";
import type { Releases } from "../domain/change.ts";
import type { RepoRef } from "../domain/repo-ref.ts";
import type { AnyScan } from "../domain/scan.ts";
import type { ScanId } from "../domain/scan-id.ts";
import type { ScanReport } from "../domain/scan-report.ts";
import type { Skipped, SkippedKind } from "../domain/skipped.ts";

// One Dependency per installed name and version, already merged over the lockfile's listings.
export type LockfileContents = {
  readonly dependencies: readonly Dependency[];
  readonly skipped: readonly Skipped[]; // entries not checked
};

// Reads the repository's lockfile from its default branch. Throws ScanFailure for every case the customer can act on.
export interface LockfileSource {
  read(repo: RepoRef): Promise<LockfileContents>;
}

// An advisory as the source has it, with its ranges for one package. Exploited is left to the catalog.
export type AdvisoryMatch = Omit<Advisory, "exploited"> & { readonly ranges: readonly AffectedRange[] };

// An advisory, or a range of one, the source could not use. One with a range not read may still be among the
// advisories.
export type SkippedAdvisory = {
  readonly id: string;
  readonly kind:
    | typeof SkippedKind.NotFound
    | typeof SkippedKind.Withdrawn
    | typeof SkippedKind.NoReadableRange
    | typeof SkippedKind.RangeNotRead;
};

export type DependencyAdvisories = {
  readonly dependency: Dependency;
  readonly advisories: readonly AdvisoryMatch[];
  readonly skipped: readonly SkippedAdvisory[];
};

// Returns one entry per dependency given, in the same order.
export interface AdvisorySource {
  match(dependencies: readonly Dependency[]): Promise<readonly DependencyAdvisories[]>;
}

// The CVE ids listed as known exploited.
export interface ExploitedCatalog {
  load(): Promise<ReadonlySet<string>>;
}

// What the npm registry lists for each name: the changes need the versions the lockfile does not hold. Never rejects:
// a name it could not read is left out, and the actions that needed it fall back to their own updates.
export interface PackageRegistry {
  releases(names: readonly string[]): Promise<Releases>;
}

// Asks a language model to reword the plan's facts, one short line each. Rejects on any failure, with a message safe
// to log: it names the cause, never what the model server sent or the key. The runner falls back to the plan's words.
export interface Summarizer {
  summarize(report: ScanReport): Promise<readonly string[]>;
}

// Synchronous, so a transition and its save run with nothing in between. Ids are raw strings, so an id that is
// not a scan id is simply not found.
export interface ScanRepository {
  save(scan: AnyScan): void;
  get(id: string): AnyScan | undefined;
  // Calls the listener with every Scan saved under this id from now on. Returns the way to stop.
  watch(id: string, listener: (scan: AnyScan) => void): () => void;
}

export interface IdGenerator {
  next(): ScanId;
}

// Server-side log; console satisfies it. Messages name packages, versions and advisory ids, never credentials or
// upstream bodies.
export interface Logger {
  warn(message: string): void;
  error(message: string, error: unknown): void;
}
