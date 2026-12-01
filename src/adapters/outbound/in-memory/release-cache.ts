import type { Release } from "../../../domain/change.ts";

type ReleaseCacheOptions = {
  readonly maxAgeMs: number; // how long a name's releases are kept
  readonly maxNames: number; // how many names are kept
  readonly now: () => number;
};

// A name's releases, and when they were read.
type CachedReleases = { readonly at: number; readonly releases: readonly Release[] };

// The registry's answers per name, each kept for maxAgeMs, the oldest name dropped once maxNames are kept. A cache
// changes by nature: this class is the boundary, and only `fresh` and `remember` reach its entries.
export class ReleaseCache {
  readonly #entries = new Map<string, CachedReleases>(); // a Map keeps the order names were remembered in
  readonly #maxAgeMs: number;
  readonly #maxNames: number;
  readonly #now: () => number;

  constructor({ maxAgeMs, maxNames, now }: ReleaseCacheOptions) {
    this.#maxAgeMs = maxAgeMs;
    this.#maxNames = maxNames;
    this.#now = now;
    Object.freeze(this);
  }

  // The name's releases while they are younger than maxAgeMs; none otherwise.
  fresh(name: string): readonly Release[] | undefined {
    const cached = this.#entries.get(name);
    return cached && this.#now() - cached.at < this.#maxAgeMs ? cached.releases : undefined;
  }

  // Keeps the name's releases as the newest entry, dropping the oldest name once maxNames are kept.
  remember(name: string, releases: readonly Release[]): void {
    this.#entries.delete(name);
    const [oldest] = this.#entries.keys();
    if (oldest !== undefined && this.#entries.size >= this.#maxNames) this.#entries.delete(oldest);
    this.#entries.set(name, Object.freeze({ at: this.#now(), releases }));
  }
}
