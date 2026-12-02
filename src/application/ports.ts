// The ports the use cases need, one per external capability, and the release cache the registry adapter needs.
// Adapters implement them; tests fake them.
import type { DependencyAdvisories } from "../domain/advisory-record.ts";
import type { Release, Releases } from "../domain/release.ts";
import type { KnownExploited } from "../domain/known-exploited.ts";
import type { Dependency, LockfileContents } from "../domain/lockfile.ts";
import type { RepoRef } from "../domain/repo-ref.ts";
import type { AnyScan, OpenScan } from "../domain/scan.ts";
import type { ScanId } from "../domain/scan-id.ts";
import type { ScanReport } from "../domain/scan-report.ts";

// Reads the repository's lockfile from its default branch. Throws ScanFailure for every case the customer can act on.
export interface LockfileSource {
  read(repo: RepoRef): Promise<LockfileContents>;
}

// Returns one entry per dependency given, in the same order.
export interface AdvisorySource {
  match(dependencies: readonly Dependency[]): Promise<readonly DependencyAdvisories[]>;
}

// The CVE ids listed as known exploited.
export interface ExploitedCatalog {
  load(): Promise<KnownExploited>;
}

// What the package registry lists for each name: the changes need the versions the lockfile does not hold. A name it
// could not read is left out, and the actions that needed it fall back to their own updates. The runner does not rely
// on it never rejecting: the registry never fails a scan.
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
  // The repository's scan that has not ended, if it has one.
  unfinished(repo: RepoRef): OpenScan | undefined;
  // Calls the listener with every Scan saved under this id from now on. Returns the way to stop.
  watch(id: string, listener: (scan: AnyScan) => void): () => void;
}

// Keeps the registry's releases per name between scans. Async, so a cache shared over the network fits. How long an
// entry stays fresh and which entries are dropped are each cache's own business.
export interface ReleaseCache {
  // The name's releases while the cache holds them as fresh; none otherwise. A cache that cannot answer gives none,
  // and never rejects, so the registry is asked instead.
  fresh(name: string): Promise<readonly Release[] | undefined>;
  // Keeps the name's releases. A cache that cannot keep a name drops it, and never rejects.
  remember(name: string, releases: readonly Release[]): Promise<void>;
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
