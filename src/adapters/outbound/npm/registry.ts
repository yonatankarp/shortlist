import type { Logger, PackageRegistry } from "../../../application/ports.ts";
import { type Release, Releases } from "../../../domain/change.ts";
import { unreachable } from "../../../domain/unreachable.ts";
import { eachAtMost } from "../at-once.ts";
import { type AnyHttpFailure, type Fetch, fetchJson, HttpOutcomeKind, type RequestOptions, UnreadableOutcome } from "../http.ts";
import { isRecord } from "../json.ts";
import { printable } from "../printable.ts";
import { ENTRY_LISTS, rangesIn } from "./package-lock.ts";
import { ReleaseCache } from "./release-cache.ts";
import { npmVersionScheme } from "./version-scheme.ts";

const REGISTRY = "https://registry.npmjs.org";
const ABBREVIATED = "application/vnd.npm.install-v1+json"; // versions and their dependencies, without readmes
const SCOPE = "@";
const FALLBACK = "so its updates fall back to the package's own";

// The defaults of the limits config.ts reads from REGISTRY_TIMEOUT_MS, REGISTRY_AT_ONCE, REGISTRY_CACHE_MS and
// REGISTRY_CACHE_NAMES.
export const REGISTRY_TIMEOUT_MS = 10_000;
export const REGISTRY_AT_ONCE = 8;
export const REGISTRY_CACHE_MS = 10 * 60_000;
export const REGISTRY_CACHE_NAMES = 2_000;

type NamePath = { readonly applies: (name: string) => boolean; readonly pathOf: (name: string) => string };

// How a name becomes the registry's path: the first of these that applies, else the name encoded whole. A scoped
// name keeps its @ and encodes its slash.
const NAME_PATHS: readonly NamePath[] = Object.freeze([
  {
    applies: (name: string) => name.startsWith(SCOPE),
    pathOf: (name: string) => `${SCOPE}${encodeURIComponent(name.slice(SCOPE.length))}`,
  },
]);

const pathOf = (name: string): string => (NAME_PATHS.find(({ applies }) => applies(name))?.pathOf ?? encodeURIComponent)(name);

// The releases in an answer; versions npm's scheme does not read are left out. Undefined for an answer of the wrong
// shape.
function releasesOf(body: unknown): readonly Release[] | undefined {
  if (!isRecord(body) || !isRecord(body.versions)) return undefined;
  return Object.freeze(
    Object.entries(body.versions).flatMap(([raw, meta]) => {
      const version = npmVersionScheme.parse(raw).semver;
      return version ? [Object.freeze({ version, dependencies: rangesIn(meta, ENTRY_LISTS) })] : [];
    }),
  );
}

// How the registry failed, in the words of the log line.
function causeOf(failure: AnyHttpFailure): string {
  switch (failure.kind) {
    case HttpOutcomeKind.Refused:
      return `answered HTTP ${failure.status}`;
    case HttpOutcomeKind.TimedOut:
    case HttpOutcomeKind.Unreachable:
      return "could not be reached";
    case HttpOutcomeKind.Unreadable:
      return "sent an answer it could not read";
    default:
      return unreachable(failure);
  }
}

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
  readonly #request: RequestOptions;
  readonly #atOnce: number;
  readonly #cache: ReleaseCache;

  constructor(options: NpmRegistryOptions) {
    const { fetch, logger, timeoutMs = REGISTRY_TIMEOUT_MS, atOnce = REGISTRY_AT_ONCE, now = Date.now } = options;
    const { cacheMs = REGISTRY_CACHE_MS, cacheNames = REGISTRY_CACHE_NAMES } = options;
    this.#fetch = fetch;
    this.#logger = logger;
    this.#request = Object.freeze({ timeoutMs, headers: Object.freeze({ accept: ABBREVIATED }) });
    this.#atOnce = atOnce;
    this.#cache = new ReleaseCache({ maxAgeMs: cacheMs, maxNames: cacheNames, now });
    Object.freeze(this);
  }

  async releases(names: readonly string[]): Promise<Releases> {
    const found = new Map<string, readonly Release[]>();
    await eachAtMost([...new Set(names)], this.#atOnce, async (name) => {
      const releases = await this.#read(name);
      if (releases) found.set(name, releases);
    });
    return Releases.of(found);
  }

  // The name's releases, from the cache while they are fresh; none, and logged, when the registry fails for it.
  async #read(name: string): Promise<readonly Release[] | undefined> {
    return this.#cache.fresh(name) ?? this.#fetchReleases(name);
  }

  async #fetchReleases(name: string): Promise<readonly Release[] | undefined> {
    const outcome = await fetchJson(this.#fetch, `${REGISTRY}/${pathOf(name)}`, this.#request);
    return outcome.read({ json: (body) => this.#releasesIn(name, body), failed: (failure) => this.#skip(name, failure) });
  }

  // The releases an answer holds, remembered; an answer of the wrong shape is unreadable.
  #releasesIn(name: string, body: unknown): readonly Release[] | undefined {
    const releases = releasesOf(body);
    if (!releases) return this.#skip(name, UnreadableOutcome.of());
    this.#cache.remember(name, releases);
    return releases;
  }

  // Logs how the registry failed for the name, on one line with nothing it sent; the name is left out.
  #skip(name: string, failure: AnyHttpFailure): undefined {
    this.#logger.warn(`The npm registry ${causeOf(failure)} for ${printable(name)}, ${FALLBACK}.`);
    return undefined;
  }
}
