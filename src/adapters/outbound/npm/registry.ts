import type { Logger, PackageRegistry } from "../../../application/ports.ts";
import type { Release, Releases } from "../../../domain/change.ts";
import { eachAtMost } from "../at-once.ts";
import { discard, type Fetch } from "../http.ts";
import { isRecord } from "../json.ts";
import { printable } from "../printable.ts";
import { ENTRY_LISTS, rangesIn } from "./package-lock.ts";
import { npmVersionScheme } from "./version-scheme.ts";

const REGISTRY = "https://registry.npmjs.org";
const ABBREVIATED = "application/vnd.npm.install-v1+json"; // versions and their dependencies, without readmes
const SCOPE = "@";

// The defaults of the limits config.ts reads from REGISTRY_TIMEOUT_MS, REGISTRY_AT_ONCE, REGISTRY_CACHE_MS and
// REGISTRY_CACHE_NAMES.
export const REGISTRY_TIMEOUT_MS = 10_000;
export const REGISTRY_AT_ONCE = 8;
export const REGISTRY_CACHE_MS = 10 * 60_000;
export const REGISTRY_CACHE_NAMES = 2_000;

type NamePath = { readonly applies: (name: string) => boolean; readonly pathOf: (name: string) => string };

// A scoped name keeps its @ and encodes its slash.
const SCOPED: NamePath = {
  applies: (name) => name.startsWith(SCOPE),
  pathOf: (name) => `${SCOPE}${encodeURIComponent(name.slice(SCOPE.length))}`,
};

// Any other name is encoded whole.
const PLAIN: NamePath = { applies: () => true, pathOf: encodeURIComponent };

// How a name becomes the registry's path: the first of these that applies.
const NAME_PATHS: readonly NamePath[] = [SCOPED];

const urlOf = (name: string): string => `${REGISTRY}/${(NAME_PATHS.find(({ applies }) => applies(name)) ?? PLAIN).pathOf(name)}`;

// The releases in an answer; versions npm's scheme does not read are left out. Undefined for an answer of the wrong
// shape.
function releasesOf(body: unknown): readonly Release[] | undefined {
  if (!isRecord(body) || !isRecord(body.versions)) return undefined;
  return Object.entries(body.versions).flatMap(([raw, meta]) => {
    const version = npmVersionScheme.parse(raw).semver;
    return version ? [{ version, dependencies: rangesIn(meta, ENTRY_LISTS) }] : [];
  });
}

// A name's releases, and when they were read.
type CachedReleases = { readonly at: number; readonly releases: readonly Release[] };

// How the registry failed, in the words of the log line.
class RegistryFailure extends Error {}

type NpmRegistryOptions = {
  readonly fetch: Fetch;
  readonly logger: Logger;
  readonly timeoutMs?: number | undefined;
  readonly atOnce?: number | undefined; // requests in flight
  readonly cacheMs?: number | undefined; // how long a name's releases are kept
  readonly cacheNames?: number | undefined; // how many names are kept
  readonly now?: () => number;
};

// The public npm registry's abbreviated metadata. Every failure is logged and leaves the name out: the scan goes on.
export class NpmRegistry implements PackageRegistry {
  readonly #fetch: Fetch;
  readonly #logger: Logger;
  readonly #timeoutMs: number;
  readonly #atOnce: number;
  readonly #cacheMs: number;
  readonly #cacheNames: number;
  readonly #now: () => number;
  readonly #cache = new Map<string, CachedReleases>();

  constructor(options: NpmRegistryOptions) {
    const { fetch, logger, timeoutMs = REGISTRY_TIMEOUT_MS, atOnce = REGISTRY_AT_ONCE, now = Date.now } = options;
    const { cacheMs = REGISTRY_CACHE_MS, cacheNames = REGISTRY_CACHE_NAMES } = options;
    this.#fetch = fetch;
    this.#logger = logger;
    this.#timeoutMs = timeoutMs;
    this.#atOnce = atOnce;
    this.#cacheMs = cacheMs;
    this.#cacheNames = cacheNames;
    this.#now = now;
  }

  async releases(names: readonly string[]): Promise<Releases> {
    const found = new Map<string, readonly Release[]>();
    await eachAtMost([...new Set(names)], this.#atOnce, async (name) => {
      const releases = await this.#read(name);
      if (releases) found.set(name, releases);
    });
    return found;
  }

  // The name's releases, from the cache while they are fresh; none, and logged, when the registry fails for it.
  async #read(name: string): Promise<readonly Release[] | undefined> {
    const cached = this.#cache.get(name);
    if (cached && this.#now() - cached.at < this.#cacheMs) return cached.releases;
    try {
      const releases = await this.#fetchReleases(name);
      this.#remember(name, releases);
      return releases;
    } catch (error) {
      const cause = error instanceof RegistryFailure ? error.message : "could not be reached";
      const fallback = "so its updates fall back to the package's own";
      this.#logger.warn(`The npm registry ${cause} for ${printable(name)}, ${fallback}.`);
      return undefined;
    }
  }

  // Throws a RegistryFailure that says how the registry answered; any other error means it could not be reached.
  async #fetchReleases(name: string): Promise<readonly Release[]> {
    const response = await this.#fetch(urlOf(name), {
      headers: { accept: ABBREVIATED },
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    if (!response.ok) {
      await discard(response);
      throw new RegistryFailure(`answered HTTP ${response.status}`);
    }
    const releases = await response
      .json()
      .then(releasesOf)
      .catch(() => undefined);
    if (!releases) throw new RegistryFailure("sent an answer it could not read");
    return releases;
  }

  // Kept for cacheMs, the oldest name dropped once cacheNames are kept.
  #remember(name: string, releases: readonly Release[]): void {
    this.#cache.delete(name);
    if (this.#cache.size >= this.#cacheNames) this.#cache.delete(this.#cache.keys().next().value as string); // the oldest
    this.#cache.set(name, { at: this.#now(), releases });
  }
}
