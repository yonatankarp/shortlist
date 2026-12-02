import type { ReleaseCache } from "../../../application/ports.ts";
import type { Release } from "../../../domain/release.ts";

// The defaults of the limits config.ts reads from REGISTRY_CACHE_MS and REGISTRY_CACHE_NAMES.
export const REGISTRY_CACHE_MS = 10 * 60_000;
export const REGISTRY_CACHE_NAMES = 2_000;

type InMemoryReleaseCacheOptions = {
  readonly maxAgeMs?: number | undefined; // how long a name's releases are kept
  readonly maxNames?: number | undefined; // how many names are kept
  readonly now?: () => number;
};

// A name's releases, and when they were read.
type CachedReleases = { readonly at: number; readonly releases: readonly Release[] };

// shortcut: forgets everything on restart and is not shared between servers; a shared ReleaseCache is the next one.
// The registry's answers per name, each kept for maxAgeMs, the oldest name dropped once maxNames are kept. A cache
// changes by nature: this class is the boundary, and only `fresh` and `remember` reach its entries.
export class InMemoryReleaseCache implements ReleaseCache {
  readonly #entries = new Map<string, CachedReleases>(); // a Map keeps the order names were remembered in
  readonly #maxAgeMs: number;
  readonly #maxNames: number;
  readonly #now: () => number;

  constructor(options: InMemoryReleaseCacheOptions = {}) {
    const { maxAgeMs = REGISTRY_CACHE_MS, maxNames = REGISTRY_CACHE_NAMES, now = Date.now } = options;
    this.#maxAgeMs = maxAgeMs;
    this.#maxNames = maxNames;
    this.#now = now;
    Object.freeze(this);
  }

  // The name's releases while they are younger than maxAgeMs; none otherwise.
  async fresh(name: string): Promise<readonly Release[] | undefined> {
    const cached = this.#entries.get(name);
    return cached && this.#now() - cached.at < this.#maxAgeMs ? cached.releases : undefined;
  }

  // Keeps the name's releases as the newest entry, dropping the oldest name once maxNames are kept.
  async remember(name: string, releases: readonly Release[]): Promise<void> {
    this.#entries.delete(name);
    const [oldest] = this.#entries.keys();
    if (oldest !== undefined && this.#entries.size >= this.#maxNames) this.#entries.delete(oldest);
    this.#entries.set(name, Object.freeze({ at: this.#now(), releases }));
  }
}
