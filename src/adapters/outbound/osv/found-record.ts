import { type AdvisoryIdScheme, FoundAdvisoryRecord } from "../../../domain/advisory-record.ts";
import { AffectedRange, type RangeEnd, type RangeStart } from "../../../domain/finding.ts";
import { Severity } from "../../../domain/severity.ts";
import type { SemverVersion } from "../../../domain/version-scheme.ts";
import { isRecord } from "../json.ts";
import { npmVersionScheme } from "../npm/version-scheme.ts";

// The ecosystem OSV.dev files npm packages under, in a query and in a record.
export const ECOSYSTEM = "npm";
const RANGE_TYPE = "SEMVER";
const FROM_FIRST_VERSION = "0"; // an introduced event of "0" means affected from the first version

// An advisory record OSV.dev sent, whose id was checked.
export type OsvRecord = Readonly<Record<string, unknown>> & { readonly id: string };

const SEVERITY: Readonly<Record<string, Severity>> = Object.freeze({
  CRITICAL: Severity.Critical,
  HIGH: Severity.High,
  MODERATE: Severity.Moderate,
  LOW: Severity.Low,
});

const strings = (value: unknown): readonly string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];

// The record in the domain's terms, for one package: what it says, and its npm ranges for that package, read or not.
export function foundRecordOf(record: OsvRecord, name: string, ids: AdvisoryIdScheme): FoundAdvisoryRecord {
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
