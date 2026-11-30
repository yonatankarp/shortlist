import type { RepoRef } from "../domain/repo-ref.ts";
import { type AnyScan, type QueuedScan, Scan } from "../domain/scan.ts";
import type { IdGenerator, ScanRepository } from "./ports.ts";
import type { ScanRunner } from "./scan-runner.ts";

export class ScanNotFound extends Error {
  constructor() {
    super("No scan has this id.");
    this.name = "ScanNotFound";
  }
}

type ScanServiceOptions = {
  readonly scans: ScanRepository;
  readonly runner: ScanRunner;
  readonly ids: IdGenerator;
};

// The use cases: start a scan and follow it. Starting returns the queued scan at once; the runner then runs it
// in the background.
export class ScanService {
  readonly #options: ScanServiceOptions;

  constructor(options: ScanServiceOptions) {
    this.#options = options;
    Object.freeze(this);
  }

  start(repo: RepoRef): QueuedScan {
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
