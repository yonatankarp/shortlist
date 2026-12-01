import type { AdvisorySource, Logger } from "../../../application/ports.ts";
import {
  type AdvisoryIdScheme,
  type AnyAdvisoryRecord,
  DependencyAdvisories,
  NotFoundAdvisoryRecord,
} from "../../../domain/advisory-record.ts";
import { DataSource } from "../../../domain/failure.ts";
import type { Dependency } from "../../../domain/lockfile.ts";
import { skip } from "../../../domain/skipped.ts";
import { eachAtMost } from "../at-once.ts";
import { discard, type Fetch } from "../http.ts";
import { getJson, readJson, send, type SendOptions, unavailable } from "../http-send.ts";
import { isRecord } from "../json.ts";
import { printable } from "../printable.ts";
import { skipReason } from "../../skip-reason.ts";
import { ECOSYSTEM, foundRecordOf, type OsvRecord } from "./found-record.ts";

// The defaults of the limits config.ts reads from OSV_TIMEOUT_MS and OSV_DETAILS_AT_ONCE.
export const OSV_TIMEOUT_MS = 10_000;
export const DETAILS_AT_ONCE = 16;

const API = "https://api.osv.dev/v1";
const QUERIES_PER_BATCH = 1000; // OSV.dev rejects a querybatch request with more queries than this
const NOT_FOUND = 404;

type OsvAdvisorySourceOptions = {
  readonly fetch: Fetch;
  readonly logger: Logger;
  readonly ids: AdvisoryIdScheme;
  readonly timeoutMs?: number | undefined;
  readonly detailsAtOnce?: number | undefined;
};

// One advisory as the domain reads it for one package, from what its details answered.
type RecordFor = (name: string) => AnyAdvisoryRecord;

// One dependency, the advisory ids OSV.dev listed for it in order, and each id's record, filled in at the same place
// once its details are read.
type Listing = { readonly dependency: Dependency; readonly ids: readonly string[]; readonly records: AnyAdvisoryRecord[] };

// Where one listed id sits: in which listing, at which place.
type Place = { readonly id: string; readonly listing: Listing; readonly at: number };

// A query waiting for its first page of ids, or for the page its token names. Each page adds to the same ids.
type Pending = { readonly query: Dependency; readonly ids: Set<string>; readonly pageToken?: string };

// One query of a querybatch request, as OSV.dev reads it.
export type BatchQuery = {
  readonly package: { readonly name: string; readonly ecosystem: string };
  readonly version: string;
  readonly page_token?: string;
};

// The body of a querybatch request.
export type QueryBatch = { readonly queries: readonly BatchQuery[] };

// Matches dependencies against OSV.dev: querybatch for the ids per package, then each distinct advisory's
// details once per scan. The lockfile adapter already merged each name and version, so each is queried once.
// shortcut: details are fetched again by every scan; add a process-wide cache keyed by id and modified when
// rescans of large apps must be faster.
export class OsvAdvisorySource implements AdvisorySource {
  readonly #fetch: Fetch;
  readonly #logger: Logger;
  readonly #ids: AdvisoryIdScheme;
  readonly #request: SendOptions;
  readonly #detailsAtOnce: number;

  constructor({ fetch, logger, ids, timeoutMs = OSV_TIMEOUT_MS, detailsAtOnce = DETAILS_AT_ONCE }: OsvAdvisorySourceOptions) {
    this.#fetch = fetch;
    this.#logger = logger;
    this.#ids = ids;
    this.#request = Object.freeze({ source: DataSource.AdvisoryDatabase, timeoutMs });
    this.#detailsAtOnce = detailsAtOnce;
    Object.freeze(this);
  }

  async match(dependencies: readonly Dependency[]): Promise<readonly DependencyAdvisories[]> {
    const listings = await this.#listings(dependencies);
    await this.#readRecords(listings);
    return Object.freeze(listings.map((listing) => this.#matchOne(listing)));
  }

  // One dependency's advisories, by the domain's skip rules, with each skipped advisory logged with its cause.
  #matchOne({ dependency, records }: Listing): DependencyAdvisories {
    const matched = DependencyAdvisories.read(dependency, records);
    for (const { id, kind } of matched.skipped) {
      this.#logger.warn(`Skipped ${printable(id)} for ${printable(dependency.name)}: ${skipReason(skip(kind, id))}.`);
    }
    return matched;
  }

  // Each dependency's listing, in the order given, QUERIES_PER_BATCH queries at a time.
  async #listings(dependencies: readonly Dependency[]): Promise<readonly Listing[]> {
    const listings: Listing[] = [];
    for (let start = 0; start < dependencies.length; start += QUERIES_PER_BATCH) {
      listings.push(...(await this.#listed(dependencies.slice(start, start + QUERIES_PER_BATCH))));
    }
    return listings;
  }

  // One batch's listings, asking again for the queries whose result names a next_page_token.
  async #listed(batch: readonly Dependency[]): Promise<readonly Listing[]> {
    const first: readonly Pending[] = batch.map((query) => ({ query, ids: new Set<string>() }));
    let pending = first;
    while (pending.length > 0) {
      const results = await this.#queryBatch(pending);
      pending = pending.flatMap((each, index) => pageOf(each, results[index]));
    }
    return first.map(({ query, ids }) => ({ dependency: query, ids: [...ids], records: [] }));
  }

  // One querybatch request: one result per query, in the same order.
  async #queryBatch(pending: readonly Pending[]): Promise<readonly unknown[]> {
    const body: QueryBatch = { queries: pending.map(queryOf) };
    const answer = await getJson(this.#fetch, `${API}/querybatch`, { ...this.#request, method: "POST", body });
    const results = isRecord(answer) ? answer.results : undefined;
    if (!Array.isArray(results) || results.length !== pending.length) throw unavailable(DataSource.AdvisoryDatabase);
    return results;
  }

  // Each distinct id's details once, read into every place that lists it. At most detailsAtOnce requests in flight;
  // the first failure stops the others from starting, and a 404 is no failure.
  async #readRecords(listings: readonly Listing[]): Promise<void> {
    const places: readonly Place[] = listings.flatMap((listing) => listing.ids.map((id, at) => ({ id, listing, at })));
    await eachAtMost([...Map.groupBy(places, ({ id }) => id)], this.#detailsAtOnce, async ([id, placed]) => {
      const recordFor = await this.#detail(id);
      for (const { listing, at } of placed) listing.records[at] = recordFor(listing.dependency.name);
    });
  }

  // How to read one advisory for a package: from its record, or as not found when OSV.dev answers 404.
  async #detail(id: string): Promise<RecordFor> {
    const response = await send(this.#fetch, `${API}/vulns/${encodeURIComponent(id)}`, this.#request);
    if (response.status === NOT_FOUND) {
      await discard(response);
      return notFound(id);
    }
    const record = recordOf(await readJson(response, DataSource.AdvisoryDatabase));
    return (name) => foundRecordOf(record, name, this.#ids);
  }
}

// An advisory whose details OSV.dev could not find, for any package.
function notFound(id: string): RecordFor {
  return () => NotFoundAdvisoryRecord.of(id);
}

// Throws unless the value is a record with an id.
function recordOf(value: unknown): OsvRecord {
  if (!isRecord(value) || typeof value.id !== "string") throw unavailable(DataSource.AdvisoryDatabase);
  return { ...value, id: value.id };
}

const queryOf = ({ query, pageToken }: Pending): BatchQuery => ({
  package: { name: query.name, ecosystem: ECOSYSTEM },
  version: query.version.value,
  ...(pageToken === undefined ? {} : { page_token: pageToken }),
});

// Adds the ids a query's result lists to its own; the query again, with the next page's token, when the result names
// one. Throws when the result is not a record.
function pageOf(pending: Pending, result: unknown): readonly Pending[] {
  if (!isRecord(result)) throw unavailable(DataSource.AdvisoryDatabase);
  const vulns = Array.isArray(result.vulns) ? result.vulns.filter(isRecord) : [];
  for (const { id } of vulns) if (typeof id === "string") pending.ids.add(id);
  const token = result.next_page_token;
  return typeof token === "string" ? [{ ...pending, pageToken: token }] : [];
}
