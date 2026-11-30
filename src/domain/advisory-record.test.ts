import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../test/domain-support.ts";
import { type AdvisoryIdScheme, DependencyAdvisories, FoundAdvisoryRecord, NotFoundAdvisoryRecord } from "./advisory-record.ts";
import { AdvisoryMatch, AffectedRange } from "./finding.ts";
import { Dependency } from "./lockfile.ts";
import { Severity } from "./severity.ts";
import { SkippedKind } from "./skipped.ts";

// A source whose malicious records start with BAD- and whose CVE aliases start with CVE-.
const IDS: AdvisoryIdScheme = {
  isMalicious: (id) => id.startsWith("BAD-"),
  cveAliases: (aliases) => aliases.filter((alias) => alias.startsWith("CVE-")),
};

const LODASH = Dependency.of({ name: "lodash", version: v("4.17.15"), direct: true, dev: false, ways: [], wanted: [] });
const RANGE = AffectedRange.of({ fixed: v("4.17.21") });

function found(id: string, { withdrawn = false, ranges = [RANGE], unread = 0 } = {}): FoundAdvisoryRecord {
  return FoundAdvisoryRecord.of({ id, aliases: [], cweIds: [], summary: id, severity: Severity.High, withdrawn, ranges, unread }, IDS);
}

describe("FoundAdvisoryRecord", () => {
  test("gives its advisory, with the CVE aliases and malicious mark its source's id scheme names", () => {
    const record = FoundAdvisoryRecord.of(
      { id: "BAD-1", aliases: ["GHSA-1", "CVE-2020-0001"], cweIds: ["CWE-506"], summary: "Malicious", severity: Severity.Unrated, withdrawn: false, ranges: [RANGE], unread: 0 },
      IDS,
    );
    const [advisory] = record.advisories;
    assert.ok(advisory instanceof AdvisoryMatch);
    assert.deepEqual(
      { id: advisory.id, cveAliases: advisory.cveAliases, cweIds: advisory.cweIds, malicious: advisory.malicious, ranges: advisory.ranges },
      { id: "BAD-1", cveAliases: ["CVE-2020-0001"], cweIds: ["CWE-506"], malicious: true, ranges: [RANGE] },
    );
    assert.equal(found("GHSA-2").advisories[0]?.malicious, false);
    assert.ok(Object.isFrozen(record));
  });
});

describe("AdvisoryRecord", () => {
  test("holds every skip cause that applies to it, in no rule's order", () => {
    const causes = (record: { readonly causes: readonly string[] }) => [...record.causes].sort();
    assert.deepEqual(causes(NotFoundAdvisoryRecord.of("GHSA-missing")), [SkippedKind.NotFound]);
    assert.deepEqual(causes(found("GHSA-all", { withdrawn: true, ranges: [], unread: 1 })), [SkippedKind.NoReadableRange, SkippedKind.RangeNotRead, SkippedKind.Withdrawn].sort());
    assert.deepEqual(causes(found("GHSA-whole")), []);
  });
});

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("each record is skipped under the first rule that applies, and only a range not read keeps its advisory", () => {
    const records = [
      NotFoundAdvisoryRecord.of("GHSA-missing"),
      found("GHSA-gone", { withdrawn: true, ranges: [], unread: 1 }),
      found("GHSA-unreadable", { ranges: [], unread: 1 }),
      found("GHSA-partly", { unread: 1 }),
      found("GHSA-whole"),
    ];
    const matched = DependencyAdvisories.read(LODASH, records);
    assert.equal(matched.dependency, LODASH);
    assert.deepEqual(
      matched.advisories.map(({ id }) => id),
      ["GHSA-partly", "GHSA-whole"],
    );
    assert.deepEqual(matched.skipped, [
      { id: "GHSA-missing", kind: SkippedKind.NotFound },
      { id: "GHSA-gone", kind: SkippedKind.Withdrawn },
      { id: "GHSA-unreadable", kind: SkippedKind.NoReadableRange },
      { id: "GHSA-partly", kind: SkippedKind.RangeNotRead },
    ]);
  });
});

describe("DependencyAdvisories", () => {
  test("cannot be changed, nor its lists, nor through the lists it was given", () => {
    const advisories = [...found("GHSA-1").advisories];
    const skipped = [{ id: "GHSA-gone", kind: SkippedKind.Withdrawn }];
    const matched = DependencyAdvisories.of({ dependency: LODASH, advisories, skipped });
    advisories.pop();
    skipped.push({ id: "GHSA-2", kind: SkippedKind.Withdrawn });
    assert.equal(matched.advisories.length, 1);
    assert.equal(matched.skipped.length, 1);
    for (const value of [matched, matched.advisories, matched.skipped, matched.skipped[0]]) assert.ok(Object.isFrozen(value));
  });
});
