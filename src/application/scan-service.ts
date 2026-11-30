import type { RepoRef } from "../domain/repo-ref.ts";
import { type AnyScan, type OpenScan, type QueuedScan, Scan } from "../domain/scan.ts";
import type { IdGenerator, ScanRepository } from "./ports.ts";
import type { ScanRunner } from "./scan-runner.ts";

export class ScanNotFound extends Error {
  constructor() {
    super("No scan has this id.");
    this.name = "ScanNotFound";
  }
}

// Whether a start created the scan, or found the repository's unfinished one.
export const StartOutcome = {
  Created: "created",
  Reused: "reused",
} as const;
export type StartOutcome = (typeof StartOutcome)[keyof typeof StartOutcome];

// What a start returns: the repository's unfinished scan, and how the start came by it.
export type StartedScan = { readonly scan: OpenScan; readonly outcome: StartOutcome };

const started = (scan: OpenScan, outcome: StartOutcome): StartedScan => Object.freeze({ scan, outcome });

type ScanServiceOptions = {
  readonly scans: ScanRepository;
  readonly runner: ScanRunner;
  readonly ids: IdGenerator;
};

// The use cases: start a scan and follow it. Starting returns the queued scan at once; the runner then runs it
// in the background. A repository with an unfinished scan gets that one back instead.
export class ScanService {
  readonly #options: ScanServiceOptions;

  constructor(options: ScanServiceOptions) {
    this.#options = options;
    Object.freeze(this);
  }

  // Synchronous from the lookup to the save, so no other start can create a second scan in between.
  start(repo: RepoRef): StartedScan {
    const unfinished = this.#options.scans.unfinished(repo);
    if (unfinished) return started(unfinished, StartOutcome.Reused);
    return started(this.#create(repo), StartOutcome.Created);
  }

  #create(repo: RepoRef): QueuedScan {
    const queued = Scan.create(this.#options.ids.next(), repo);
    this.#options.scans.save(queued);
    void this.#options.runner.run(queued); // never rejects
    return queued;
  }

  get(id: string): AnyScan {
    const scan = this.#options.scans.get(id);
    if (!scan) throw new ScanNotFound();
    return scan;
  }

  watch(id: string, listener: (scan: AnyScan) => void): () => void {
    return this.#options.scans.watch(id, listener);
  }
}
