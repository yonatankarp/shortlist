import { AdvisoryMatch, type AffectedRange } from "./finding.ts";
import type { Dependency } from "./lockfile.ts";
import type { Severity } from "./severity.ts";
import { ADVISORY_SKIP_RULES } from "./advisory-skip-rules.ts";
import { type AdvisoryCause, type SkippedAdvisory, SkippedKind } from "./skipped.ts";

// One advisory source's id rules. Declared here, implemented next to that source's adapter and passed in, as a
// VersionScheme is, so the domain knows no source's id format.
export interface AdvisoryIdScheme {
  // Whether the id is the source's own id for a malicious-package record.
  isMalicious(id: string): boolean;
  // The aliases that are CVE ids, the ids an exploited catalog lists.
  cveAliases(aliases: readonly string[]): readonly string[];
}

export const AdvisoryRecordKind = { Found: "found", NotFound: "not found" } as const;
export type AdvisoryRecordKind = (typeof AdvisoryRecordKind)[keyof typeof AdvisoryRecordKind];

// What a source answered for one advisory id, read for one package: its details, or that they could not be found.
// Like a sealed class: one final class per kind, AnyAdvisoryRecord is every one of them. Each final class's `of`
// freezes it. Each kind says which skip causes it holds, so nothing that reads one checks its kind.
export abstract class AdvisoryRecord<K extends AdvisoryRecordKind = AdvisoryRecordKind> {
  readonly kind: K;
  readonly id: string;

  protected constructor(kind: K, id: string) {
    this.kind = kind;
    this.id = id;
  }

  // Every skip cause that holds for it, in no order: the skip rules decide which one it is listed under.
  abstract get causes(): readonly AdvisoryCause[];
  // The advisory it gives the package when no rule drops it: none without its details.
  abstract get advisories(): readonly AdvisoryMatch[];
}

// What the adapter read from a found record, before the id scheme names its CVE aliases and whether it is malicious.
type FoundAdvisoryRecordOf = {
  readonly id: string;
  readonly aliases: readonly string[];
  readonly cweIds: readonly string[];
  readonly summary: string;
  readonly severity: Severity;
  readonly withdrawn: boolean;
  readonly ranges: readonly AffectedRange[];
  readonly unread: number;
};

export class FoundAdvisoryRecord extends AdvisoryRecord<typeof AdvisoryRecordKind.Found> {
  readonly #advisory: AdvisoryMatch;
  readonly #withdrawn: boolean;
  readonly #unread: number;

  private constructor(advisory: AdvisoryMatch, withdrawn: boolean, unread: number) {
    super(AdvisoryRecordKind.Found, advisory.id);
    this.#advisory = advisory;
    this.#withdrawn = withdrawn;
    this.#unread = unread;
  }

  // `ids` is the source's id scheme, which names the CVE aliases and whether the record is malicious.
  static of({ id, aliases, withdrawn, unread, ...rest }: FoundAdvisoryRecordOf, ids: AdvisoryIdScheme): FoundAdvisoryRecord {
    const advisory = AdvisoryMatch.of({ ...rest, id, cveAliases: ids.cveAliases(aliases), malicious: ids.isMalicious(id) });
    const record = new FoundAdvisoryRecord(advisory, withdrawn, unread);
    Object.freeze(record); // freeze's return type would drop the private fields
    return record;
  }

  // Withdrawn by its publisher; no range for this package read; or some range with a bound the scheme does not accept.
  get causes(): readonly AdvisoryCause[] {
    const held = [
      this.#withdrawn && SkippedKind.Withdrawn,
      this.#advisory.ranges.length === 0 && SkippedKind.NoReadableRange,
      this.#unread > 0 && SkippedKind.RangeNotRead,
    ];
    return Object.freeze(held.filter((cause) => cause !== false));
  }

  get advisories(): readonly AdvisoryMatch[] {
    return Object.freeze([this.#advisory]);
  }
}

const NOT_FOUND_CAUSES: readonly AdvisoryCause[] = Object.freeze([SkippedKind.NotFound]);

export class NotFoundAdvisoryRecord extends AdvisoryRecord<typeof AdvisoryRecordKind.NotFound> {
  private constructor(id: string) {
    super(AdvisoryRecordKind.NotFound, id);
  }

  static of(id: string): NotFoundAdvisoryRecord {
    return Object.freeze(new NotFoundAdvisoryRecord(id));
  }

  get causes(): readonly AdvisoryCause[] {
    return NOT_FOUND_CAUSES;
  }

  get advisories(): readonly AdvisoryMatch[] {
    return [];
  }
}

// Every kind of advisory record. A switch over it whose default takes `never` stops compiling when a kind is added.
export type AnyAdvisoryRecord = FoundAdvisoryRecord | NotFoundAdvisoryRecord;

type DependencyAdvisoriesOf = Pick<DependencyAdvisories, "dependency" | "advisories" | "skipped">;

// One dependency's advisories, as its source matched them, and the advisories it skipped. DependencyAdvisories.of
// freezes it and copies of its lists.
export class DependencyAdvisories {
  readonly dependency: Dependency;
  readonly advisories: readonly AdvisoryMatch[];
  readonly skipped: readonly SkippedAdvisory[];

  private constructor({ dependency, advisories, skipped }: DependencyAdvisoriesOf) {
    this.dependency = dependency;
    this.advisories = Object.freeze([...advisories]);
    this.skipped = Object.freeze(skipped.map((each) => Object.freeze({ ...each })));
  }

  static of(advisories: DependencyAdvisoriesOf): DependencyAdvisories {
    return Object.freeze(new DependencyAdvisories(advisories));
  }

  // The advisories a dependency's records give it: each record is skipped under the first rule whose cause it holds,
  // and its rule's outcome says what it still gives. A record no rule applies to gives its advisory.
  static read(dependency: Dependency, records: readonly AnyAdvisoryRecord[]): DependencyAdvisories {
    const ruled = records.map((record) => ({ record, rule: ADVISORY_SKIP_RULES.find(({ cause }) => record.causes.includes(cause)) }));
    return DependencyAdvisories.of({
      dependency,
      advisories: ruled.flatMap(({ record, rule }) => rule?.outcome.advisoriesOf(record.advisories) ?? record.advisories),
      skipped: ruled.flatMap(({ record, rule }) => (rule ? [{ id: record.id, kind: rule.cause }] : [])),
    });
  }
}
