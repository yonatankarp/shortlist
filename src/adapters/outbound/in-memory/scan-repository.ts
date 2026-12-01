import type { Logger, ScanRepository } from "../../../application/ports.ts";
import type { RepoRef } from "../../../domain/repo-ref.ts";
import type { AnyScan, OpenScan } from "../../../domain/scan.ts";

type Listener = (scan: AnyScan) => void;

type InMemoryScanRepositoryOptions = { readonly logger: Logger };

// shortcut: forgets everything on restart and grows without limit; node:sqlite is the next ScanRepository.
// Scans are immutable, so they are kept as given. The repository is frozen; only the maps it holds change.
export class InMemoryScanRepository implements ScanRepository {
  readonly #scans = new Map<string, AnyScan>();
  readonly #listeners = new Map<string, Set<Listener>>();
  readonly #logger: Logger;

  constructor({ logger }: InMemoryScanRepositoryOptions) {
    this.#logger = logger;
    Object.freeze(this);
  }

  // Listeners run inside save, so each is guarded: a broken stream must not fail the scan.
  save(scan: AnyScan): void {
    const id = scan.id.value;
    this.#scans.set(id, scan);
    for (const listener of this.#listeners.get(id) ?? []) {
      try {
        listener(scan);
      } catch (error) {
        this.#logger.error(`A watcher of scan ${id} failed.`, error);
      }
    }
  }

  get(id: string): AnyScan | undefined {
    return this.#scans.get(id);
  }

  unfinished(repo: RepoRef): OpenScan | undefined {
    return this.#scans.values().find((scan): scan is OpenScan => !scan.ended && scan.repo.equals(repo));
  }

  watch(id: string, listener: Listener): () => void {
    const listeners = this.#listeners.get(id) ?? new Set();
    this.#listeners.set(id, listeners.add(listener));
    return () => {
      listeners.delete(listener);
      if (listeners.size === 0 && this.#listeners.get(id) === listeners) this.#listeners.delete(id);
    };
  }
}
