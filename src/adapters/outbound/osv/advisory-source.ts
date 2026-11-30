import type { AdvisorySource, DependencyAdvisories, Logger } from "../../../application/ports.ts";
import { DataSource } from "../../../domain/failure.ts";
import { AffectedRange, type AdvisoryMatch, packageKey } from "../../../domain/finding.ts";
import type { Dependency } from "../../../domain/lockfile.ts";
import { Severity } from "../../../domain/severity.ts";
import { type AdvisoryCause, skip, type SkippedAdvisory, SkippedKind } from "../../../domain/skipped.ts";
import type { SemverVersion } from "../../../domain/version-scheme.ts";
import { eachAtMost } from "../at-once.ts";
import { discard, type Fetch, getJson, readJson, send, type SendOptions, unavailable } from "../http.ts";
import { isRecord } from "../json.ts";
import { printable } from "../printable.ts";
import { npmVersionScheme } from "../npm/version-scheme.ts";

// The defaults of the limits config.ts reads from OSV_TIMEOUT_MS and OSV_DETAILS_AT_ONCE.
export const OSV_TIMEOUT_MS = 10_000;
export const DETAILS_AT_ONCE = 16;

const API = "https://api.osv.dev/v1";
const ECOSYSTEM = "npm";
const RANGE_TYPE = "SEMVER";
const QUERIES_PER_BATCH = 1000; // the API's limit
const FROM_FIRST_VERSION = "0"; // an introduced event of "0" means affected from the first version
const CVE_PREFIX = "CVE-";
const MALICIOUS_PREFIX = "MAL-"; // OSV.dev's malicious-package records
const NOT_FOUND = 404;
const NO_IDS: ReadonlySet<string> = new Set();

const SEVERITY: Readonly<Record<string, Severity>> = {
  CRITICAL: Severity.Critical,
  HIGH: Severity.High,
  MODERATE: Severity.Moderate,
  LOW: Severity.Low,
};

const strings = (value: unknown): readonly string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];

type OsvAdvisorySourceOptions = {
  readonly fetch: Fetch;
  readonly logger: Logger;
  readonly timeoutMs?: number | undefined;
  readonly detailsAtOnce?: number | undefined;
};

// An advisory record OSV.dev sent, whose id was checked.
type OsvRecord = Readonly<Record<string, unknown>> & { readonly id: string };

// The records of the ids whose details were found, by id.
type Records = ReadonlyMap<string, OsvRecord>;

// One advisory id that querybatch listed for one name@version.
type Listed = { readonly key: string; readonly id: string };

// A query waiting for its first page of ids, or for the page its token names.
type Pending = { readonly query: Dependency; readonly pageToken?: string };

// Matches dependencies against OSV.dev: querybatch for the ids per package, then each distinct advisory's
// details once per scan. The lockfile adapter already merged each name and version, so each is queried once.
// shortcut: details are fetched again by every scan; add a process-wide cache keyed by id and modified when
// rescans of large apps must be faster.
export class OsvAdvisorySource implements AdvisorySource {
  readonly #fetch: Fetch;
  readonly #logger: Logger;
  readonly #request: SendOptions;
  readonly #detailsAtOnce: number;

  constructor({ fetch, logger, timeoutMs = OSV_TIMEOUT_MS, detailsAtOnce = DETAILS_AT_ONCE }: OsvAdvisorySourceOptions) {
    this.#fetch = fetch;
    this.#logger = logger;
    this.#request = Object.freeze({ source: DataSource.AdvisoryDatabase, timeoutMs });
    this.#detailsAtOnce = detailsAtOnce;
  }

  async match(dependencies: readonly Dependency[]): Promise<readonly DependencyAdvisories[]> {
    const idsByKey = await this.#ids(dependencies);
    const records = await this.#details([...new Set([...idsByKey.values()].flatMap((ids) => [...ids]))]);
    return Object.freeze(
      dependencies.map((dependency) => this.#matchOne(dependency, idsByKey.get(packageKey(dependency)) ?? NO_IDS, records)),
    );
  }

  // One dependency's advisories from the records of its ids, and the ids skipped, each logged with its cause.
  #matchOne(dependency: Dependency, ids: ReadonlySet<string>, records: Records): DependencyAdvisories {
    const read = [...ids].map((id) => readOne(id, records.get(id), dependency.name));
    const skipped = read.flatMap((each) => each.skipped);
    for (const { id, kind } of skipped) {
      this.#logger.warn(`Skipped ${printable(id)} for ${printable(dependency.name)}: ${skip(kind, id).reason}.`);
    }
    const advisories = read.flatMap((each) => each.advisory ?? []);
    return Object.freeze({ dependency, advisories: Object.freeze(advisories), skipped: Object.freeze(skipped) });
  }

  // The advisory ids per name@version, QUERIES_PER_BATCH queries at a time.
  async #ids(dependencies: readonly Dependency[]): Promise<ReadonlyMap<string, ReadonlySet<string>>> {
    const listed: Listed[] = [];
    for (let start = 0; start < dependencies.length; start += QUERIES_PER_BATCH) {
      listed.push(...(await this.#listed(dependencies.slice(start, start + QUERIES_PER_BATCH))));
    }
    const byKey = Map.groupBy(listed, ({ key }) => key);
    return new Map([...byKey].map(([key, each]) => [key, new Set(each.map(({ id }) => id))]));
  }

  // One batch's ids, asking again for the queries whose result names a next_page_token.
  async #listed(batch: readonly Dependency[]): Promise<readonly Listed[]> {
    const listed: Listed[] = [];
    let pending: readonly Pending[] = batch.map((query) => ({ query }));
    while (pending.length > 0) {
      const results = await this.#queryBatch(pending);
      listed.push(...pending.flatMap(({ query }, index) => listedOf(query, results[index])));
      pending = pending.flatMap(({ query }, index) => nextPageOf(query, results[index]));
    }
    return listed;
  }

  // One querybatch request: one result per query, in the same order.
  async #queryBatch(pending: readonly Pending[]): Promise<readonly unknown[]> {
    const body = { queries: pending.map(queryOf) };
    const answer = await getJson(this.#fetch, `${API}/querybatch`, { ...this.#request, method: "POST", body });
    const results = isRecord(answer) ? answer.results : undefined;
    if (!Array.isArray(results) || results.length !== pending.length) throw unavailable(DataSource.AdvisoryDatabase);
    return results;
  }

  // At most detailsAtOnce requests in flight. The first failure stops the others from starting; a 404 is no failure.
  async #details(ids: readonly string[]): Promise<Records> {
    const records = new Map<string, OsvRecord>();
    await eachAtMost(ids, this.#detailsAtOnce, async (id) => {
      const record = await this.#detail(id);
      if (record) records.set(id, record);
    });
    return records;
  }

  // One advisory's record, or none when OSV.dev answers 404.
  async #detail(id: string): Promise<OsvRecord | undefined> {
    const response = await send(this.#fetch, `${API}/vulns/${encodeURIComponent(id)}`, this.#request);
    if (response.status !== NOT_FOUND) return recordOf(await readJson(response, DataSource.AdvisoryDatabase));
    await discard(response);
    return undefined;
  }
}

// Throws unless the value is a record with an id.
function recordOf(value: unknown): OsvRecord {
  if (!isRecord(value) || typeof value.id !== "string") throw unavailable(DataSource.AdvisoryDatabase);
  return { ...value, id: value.id };
}

const queryOf = ({ query, pageToken }: Pending) => ({
  package: { name: query.name, ecosystem: ECOSYSTEM },
  version: query.version.value,
  ...(pageToken === undefined ? {} : { page_token: pageToken }),
});

// The ids a query's result lists. Throws when the result is not a record.
function listedOf(query: Dependency, result: unknown): readonly Listed[] {
  if (!isRecord(result)) throw unavailable(DataSource.AdvisoryDatabase);
  const vulns = Array.isArray(result.vulns) ? result.vulns.filter(isRecord) : [];
  const key = packageKey(query);
  return vulns.flatMap(({ id }) => (typeof id === "string" ? [{ key, id }] : []));
}

// The query again, with the next page's token, when its result names one.
function nextPageOf(query: Dependency, result: unknown): readonly Pending[] {
  const token = isRecord(result) ? result.next_page_token : undefined;
  return typeof token === "string" ? [{ query, pageToken: token }] : [];
}

// What one advisory gives one package: its record, when its details were found, and the ranges npm's scheme read.
type Reading = {
  readonly record: OsvRecord | undefined;
  readonly ranges: readonly AffectedRange[];
  readonly unread: number; // ranges with a bound npm's scheme does not accept
};

type SkipRule = { readonly kind: AdvisoryCause; readonly drops: boolean; readonly applies: (reading: Reading) => boolean };

// An advisory is skipped under the first of these that applies to it. One that drops it leaves it unused; a range not
// read keeps it, with the ranges that were read.
const SKIP_RULES: readonly SkipRule[] = [
  { kind: SkippedKind.NotFound, drops: true, applies: ({ record }) => record === undefined },
  { kind: SkippedKind.Withdrawn, drops: true, applies: ({ record }) => record?.withdrawn !== undefined },
  { kind: SkippedKind.NoReadableRange, drops: true, applies: ({ ranges }) => ranges.length === 0 },
  { kind: SkippedKind.RangeNotRead, drops: false, applies: ({ unread }) => unread > 0 },
];

// One advisory for one package: in the domain's terms unless a rule drops it, and skipped under the rule that applies.
type ReadAdvisory = { readonly advisory: AdvisoryMatch | undefined; readonly skipped: readonly SkippedAdvisory[] };

function readOne(id: string, record: OsvRecord | undefined, name: string): ReadAdvisory {
  const reading = readingOf(record, name);
  const rule = SKIP_RULES.find(({ applies }) => applies(reading));
  const skipped = rule ? [Object.freeze({ id: record?.id ?? id, kind: rule.kind })] : [];
  const used = record !== undefined && !rule?.drops;
  return { advisory: used ? advisoryMatchOf(record, reading.ranges) : undefined, skipped };
}

function readingOf(record: OsvRecord | undefined, name: string): Reading {
  const bounds = record ? entriesOf(record, name).flatMap(boundsOfEntry) : [];
  const ranges = bounds.flatMap((each) => toRange(each) ?? []);
  return { record, ranges, unread: bounds.length - ranges.length };
}

// The record's affected entries for this npm package.
function entriesOf(record: OsvRecord, name: string): readonly Record<string, unknown>[] {
  const affected = Array.isArray(record.affected) ? record.affected.filter(isRecord) : [];
  return affected.filter(({ package: pkg }) => isRecord(pkg) && pkg.ecosystem === ECOSYSTEM && pkg.name === name);
}

type RawBounds = { readonly introduced: string; readonly fixed?: string; readonly lastAffected?: string };

// One affected entry's bounds: its SEMVER ranges' events, or, without one, each version it lists exactly, as a
// malicious-package record of one release does.
function boundsOfEntry(entry: Record<string, unknown>): readonly RawBounds[] {
  const listed = Array.isArray(entry.ranges) ? entry.ranges.filter(isRecord) : [];
  const semver = listed.filter((range) => range.type === RANGE_TYPE);
  if (semver.length === 0) {
    return strings(entry.versions).map((version) => ({ introduced: version, lastAffected: version }));
  }
  return semver.flatMap((range) => (Array.isArray(range.events) ? pairsOf(range.events.filter(isRecord)) : []));
}

// The advisory in the domain's terms, from a record no rule drops.
function advisoryMatchOf(record: OsvRecord, ranges: readonly AffectedRange[]): AdvisoryMatch {
  const { severity, cwe_ids: cweIds } = isRecord(record.database_specific) ? record.database_specific : {};
  return Object.freeze({
    id: record.id,
    cveAliases: Object.freeze(strings(record.aliases).filter((alias) => alias.startsWith(CVE_PREFIX))),
    cweIds: Object.freeze(strings(cweIds)),
    summary: typeof record.summary === "string" ? record.summary : "",
    severity: (typeof severity === "string" && SEVERITY[severity.toUpperCase()]) || Severity.Unrated,
    malicious: record.id.startsWith(MALICIOUS_PREFIX),
    ranges: Object.freeze(ranges),
  });
}

// Each introduced event opens a range, closed by the first fixed or last_affected event after it and before the next
// introduced one; a range with neither stays open. Events before the first introduced one, and limit events, are
// ignored.
function pairsOf(events: readonly Record<string, unknown>[]): readonly RawBounds[] {
  const opens = events.flatMap(({ introduced }, at) => (typeof introduced === "string" ? [{ introduced, at }] : []));
  return opens.map(({ introduced, at }, index) => closed(introduced, events.slice(at + 1, opens[index + 1]?.at)));
}

// The range from `introduced`, closed by the first event after it that closes one.
function closed(introduced: string, after: readonly Record<string, unknown>[]): RawBounds {
  const end = after.find((event) => typeof event.fixed === "string" || typeof event.last_affected === "string");
  if (typeof end?.fixed === "string") return { introduced, fixed: end.fixed };
  if (typeof end?.last_affected === "string") return { introduced, lastAffected: end.last_affected };
  return { introduced };
}

// The version a bound names, or none when it is not one npm's scheme accepts.
const versionOf = (raw: string): SemverVersion | undefined => npmVersionScheme.parse(raw).semver;

// None when a bound it has is not a version npm's scheme accepts.
function toRange({ introduced, fixed, lastAffected }: RawBounds): AffectedRange | undefined {
  const start = introduced === FROM_FIRST_VERSION ? undefined : versionOf(introduced);
  const end = fixed ?? lastAffected;
  const stop = end === undefined ? undefined : versionOf(end);
  if ((introduced !== FROM_FIRST_VERSION && !start) || (end !== undefined && !stop)) return undefined;
  const from = start ? { introduced: start } : {};
  if (!stop) return AffectedRange.of(from);
  return AffectedRange.of(fixed === undefined ? { ...from, lastAffected: stop } : { ...from, fixed: stop });
}
