import type { AdvisorySource, Logger } from "../../../application/ports.ts";
import {
  type AdvisoryIdScheme,
  type AnyAdvisoryRecord,
  DependencyAdvisories,
  FoundAdvisoryRecord,
  NotFoundAdvisoryRecord,
} from "../../../domain/advisory-record.ts";
import { DataSource } from "../../../domain/failure.ts";
import { AffectedRange, type RangeEnd, type RangeStart } from "../../../domain/finding.ts";
import type { Dependency } from "../../../domain/lockfile.ts";
import { Severity } from "../../../domain/severity.ts";
import { skip } from "../../../domain/skipped.ts";
import type { SemverVersion } from "../../../domain/version-scheme.ts";
import { eachAtMost } from "../at-once.ts";
import { discard, type Fetch, getJson, readJson, send, type SendOptions, unavailable } from "../http.ts";
import { isRecord } from "../json.ts";
import { printable } from "../printable.ts";
import { skipReason } from "../../skip-reason.ts";
import { npmVersionScheme } from "../npm/version-scheme.ts";

// The defaults of the limits config.ts reads from OSV_TIMEOUT_MS and OSV_DETAILS_AT_ONCE.
export const OSV_TIMEOUT_MS = 10_000;
export const DETAILS_AT_ONCE = 16;

const API = "https://api.osv.dev/v1";
const ECOSYSTEM = "npm";
const RANGE_TYPE = "SEMVER";
const QUERIES_PER_BATCH = 1000; // OSV.dev rejects a querybatch request with more queries than this
const FROM_FIRST_VERSION = "0"; // an introduced event of "0" means affected from the first version
const NOT_FOUND = 404;

const SEVERITY: Readonly<Record<string, Severity>> = Object.freeze({
  CRITICAL: Severity.Critical,
  HIGH: Severity.High,
  MODERATE: Severity.Moderate,
  LOW: Severity.Low,
});

const strings = (value: unknown): readonly string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];

type OsvAdvisorySourceOptions = {
  readonly fetch: Fetch;
  readonly logger: Logger;
  readonly ids: AdvisoryIdScheme;
  readonly timeoutMs?: number | undefined;
  readonly detailsAtOnce?: number | undefined;
};

// An advisory record OSV.dev sent, whose id was checked.
type OsvRecord = Readonly<Record<string, unknown>> & { readonly id: string };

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

// The record in the domain's terms, for one package: what it says, and its npm ranges for that package, read or not.
function foundRecordOf(record: OsvRecord, name: string, ids: AdvisoryIdScheme): FoundAdvisoryRecord {
  const { severity, cwe_ids: cweIds } = isRecord(record.database_specific) ? record.database_specific : {};
  const read = entriesOf(record, name).flatMap(readRangesOf);
  const ranges = read.flatMap(toRange);
  return FoundAdvisoryRecord.of(
    {
      id: record.id,
      aliases: strings(record.aliases),
      cweIds: strings(cweIds),
      summary: typeof record.summary === "string" ? record.summary : "",
      severity: (typeof severity === "string" && SEVERITY[severity.toUpperCase()]) || Severity.Unrated,
      withdrawn: record.withdrawn !== undefined,
      ranges,
      unread: read.length - ranges.length,
    },
    ids,
  );
}

// The record's affected entries for this npm package.
function entriesOf(record: OsvRecord, name: string): readonly Record<string, unknown>[] {
  const affected = Array.isArray(record.affected) ? record.affected.filter(isRecord) : [];
  return affected.filter(({ package: pkg }) => isRecord(pkg) && pkg.ecosystem === ECOSYSTEM && pkg.name === name);
}

// One range as read: each side in the domain's terms, or none when its version is not one npm's scheme accepts.
type ReadRange = { readonly start: RangeStart | undefined; readonly end: RangeEnd | undefined };

const versionOf = (raw: string): SemverVersion | undefined => npmVersionScheme.parse(raw).semver;

type StartRule = { readonly applies: (raw: string) => boolean; readonly startOf: (raw: string) => RangeStart | undefined };

const FROM_FIRST: RangeStart = Object.freeze({});

// How an introduced event reads: the first of these that applies.
const START_RULES: readonly StartRule[] = Object.freeze([
  { applies: (raw) => raw === FROM_FIRST_VERSION, startOf: () => FROM_FIRST },
  { applies: () => true, startOf: (raw) => sideOf(raw, (introduced) => ({ introduced })) },
]);

type EndRule = { readonly event: string; readonly endOf: (version: SemverVersion) => RangeEnd };

const FIXED: EndRule = Object.freeze({ event: "fixed", endOf: (fixed: SemverVersion) => ({ fixed }) });
const LAST_AFFECTED: EndRule = Object.freeze({ event: "last_affected", endOf: (lastAffected: SemverVersion) => ({ lastAffected }) });
const OPEN: RangeEnd = Object.freeze({});

// The events that close a range, checked in this order on each event after the one that opens it.
const END_RULES: readonly EndRule[] = Object.freeze([FIXED, LAST_AFFECTED]);

type EntryRule = {
  readonly applies: (entry: Record<string, unknown>) => boolean;
  readonly rangesOf: (entry: Record<string, unknown>) => readonly ReadRange[];
};

const semverRangesOf = (entry: Record<string, unknown>): readonly Record<string, unknown>[] =>
  (Array.isArray(entry.ranges) ? entry.ranges.filter(isRecord) : []).filter((range) => range.type === RANGE_TYPE);

// How an affected entry lists what it affects: the first of these that applies. An entry with no SEMVER range lists
// the exact versions it affects, as a malicious-package record of one release does: one range each.
const ENTRY_RULES: readonly EntryRule[] = Object.freeze([
  {
    applies: (entry) => semverRangesOf(entry).length > 0,
    rangesOf: (entry) =>
      semverRangesOf(entry).flatMap((range) => (Array.isArray(range.events) ? pairsOf(range.events.filter(isRecord)) : [])),
  },
  { applies: () => true, rangesOf: (entry) => strings(entry.versions).map(exactly) },
]);

const readRangesOf = (entry: Record<string, unknown>): readonly ReadRange[] =>
  ENTRY_RULES.find(({ applies }) => applies(entry))?.rangesOf(entry) ?? [];

// One side of a range from a version; none when it is not one npm's scheme accepts.
function sideOf<S>(raw: string, side: (version: SemverVersion) => S): S | undefined {
  const version = versionOf(raw);
  return version && Object.freeze(side(version));
}

const startOf = (raw: string): RangeStart | undefined => START_RULES.find(({ applies }) => applies(raw))?.startOf(raw);

// The range of one exact version: from it, to it as the last affected.
const exactly = (version: string): ReadRange => ({ start: startOf(version), end: sideOf(version, LAST_AFFECTED.endOf) });

// Each introduced event opens a range, closed by the first fixed or last_affected event after it and before the next
// introduced one; a range with neither stays open. Events before the first introduced one, and limit events, are
// ignored.
function pairsOf(events: readonly Record<string, unknown>[]): readonly ReadRange[] {
  const opens = events.flatMap(({ introduced }, at) => (typeof introduced === "string" ? [{ introduced, at }] : []));
  return opens.map(({ introduced, at }, index) => ({
    start: startOf(introduced),
    end: endOf(events.slice(at + 1, opens[index + 1]?.at)),
  }));
}

// The end the first closing event after the opening one names, by the first end rule it matches; open when none does.
function endOf(after: readonly Record<string, unknown>[]): RangeEnd | undefined {
  for (const event of after) {
    const rule = END_RULES.find(({ event: name }) => typeof event[name] === "string");
    if (rule) return sideOf(String(event[rule.event]), rule.endOf);
  }
  return OPEN;
}

// A range whose sides were both read.
const toRange = ({ start, end }: ReadRange): readonly AffectedRange[] =>
  start && end ? [AffectedRange.of({ ...start, ...end })] : [];
