import { describe, test } from "node:test";
import assert from "node:assert/strict";
import type { AffectedRange } from "../../../domain/finding.ts";
import { Severity } from "../../../domain/severity.ts";
import { SkippedKind } from "../../../domain/skipped.ts";
import { osvAdvisoryIds } from "./advisory-ids.ts";
import { foundRecordOf, type OsvRecord } from "./found-record.ts";

// One npm package entry of a record, with the ranges or exact versions it lists.
type Entry = Readonly<Record<string, unknown>>;

const lodashEntry = (rest: Entry): Entry => ({ package: { ecosystem: "npm", name: "lodash" }, ...rest });

// A record read for lodash, as the client hands it over once its id was checked.
const forLodash = (record: OsvRecord) => foundRecordOf(record, "lodash", osvAdvisoryIds);

function rangesOf(ranges: readonly AffectedRange[]) {
  return ranges.map(({ introduced, fixed, lastAffected }) => ({ introduced: introduced?.value, fixed: fixed?.value, lastAffected: lastAffected?.value }));
}

describe("Requirement: Advisories come from OSV.dev", () => {
  test("a record is read with its id, CVE aliases, weaknesses, summary, severity and ranges", () => {
    const record = forLodash({
      id: "GHSA-35jh-r3h4-6jhm",
      summary: "Command Injection in lodash",
      aliases: ["CVE-2021-23337"],
      affected: [lodashEntry({ ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] })],
      database_specific: { severity: "HIGH", cwe_ids: ["CWE-77"] },
    });
    const [advisory] = record.advisories;
    assert.deepEqual(
      { id: advisory?.id, cveAliases: advisory?.cveAliases, cweIds: advisory?.cweIds, summary: advisory?.summary, severity: advisory?.severity, malicious: advisory?.malicious },
      { id: "GHSA-35jh-r3h4-6jhm", cveAliases: ["CVE-2021-23337"], cweIds: ["CWE-77"], summary: "Command Injection in lodash", severity: Severity.High, malicious: false },
    );
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [{ introduced: undefined, fixed: "4.17.21", lastAffected: undefined }]);
    assert.deepEqual(record.causes, []);
  });

  test("an advisory keeps its weakness ids as given, and has none when it lists none", () => {
    const entry = lodashEntry({ ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] });
    const odd = forLodash({ id: "GHSA-odd", affected: [entry], database_specific: { cwe_ids: ["CWE-1321", 7, "CWE-20"] } });
    const none = forLodash({ id: "GHSA-none", affected: [entry] });
    assert.deepEqual(
      [odd, none].map(({ advisories: [advisory] }) => ({ id: advisory?.id, cweIds: advisory?.cweIds })),
      [
        { id: "GHSA-odd", cweIds: ["CWE-1321", "CWE-20"] },
        { id: "GHSA-none", cweIds: [] },
      ],
    );
  });

  test("Scenario: Exact affected versions", () => {
    const record = foundRecordOf(
      { id: "MAL-2025-46969", summary: "Malicious code in chalk (npm)", aliases: ["GHSA-2v46-p5h4-248w"], affected: [{ package: { ecosystem: "npm", name: "chalk" }, versions: ["5.6.1"] }] },
      "chalk",
      osvAdvisoryIds,
    );
    const [advisory] = record.advisories;
    assert.equal(advisory?.id, "MAL-2025-46969");
    assert.equal(advisory?.malicious, true);
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [{ introduced: "5.6.1", fixed: undefined, lastAffected: "5.6.1" }]);
    assert.deepEqual(record.causes, []);
  });

  test("exact versions are read only for a package entry without a SEMVER range, and only for the dependency's package", () => {
    const record = forLodash({
      id: "GHSA-both",
      affected: [
        lodashEntry({ ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }], versions: ["4.17.15", "4.17.20"] }),
        lodashEntry({ ranges: [{ type: "GIT", repo: "https://example.test/lodash.git", events: [{ introduced: "abc" }] }], versions: ["4.17.15"] }),
        { package: { ecosystem: "npm", name: "lodash-es" }, versions: ["4.17.15"] },
        lodashEntry({ versions: ["4.17", 7] }),
      ],
    });
    assert.deepEqual(rangesOf(record.advisories[0]?.ranges ?? []), [
      { introduced: undefined, fixed: "4.17.21", lastAffected: undefined },
      { introduced: "4.17.15", fixed: undefined, lastAffected: "4.17.15" },
    ]);
    assert.deepEqual(record.causes, [SkippedKind.RangeNotRead], "the version 4.17 cannot be read");
  });

  test("only npm SEMVER ranges of the dependency's own package are read, one range per introduced event", () => {
    const record = forLodash({
      id: "GHSA-many-ranges",
      aliases: ["GHSA-other-id", "CVE-2020-0001"],
      affected: [
        lodashEntry({
          ranges: [
            { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }, { introduced: "4.17.13" }, { fixed: "4.17.21" }] },
            { type: "SEMVER", events: [{ introduced: "5.0.0" }, { last_affected: "5.0.2" }] },
            { type: "SEMVER", events: [{ introduced: "6.0.0" }, { limit: "7.0.0" }] },
            { type: "GIT", repo: "https://example.test/lodash.git", events: [{ introduced: "abc" }, { fixed: "def" }] },
          ],
        }),
        { package: { ecosystem: "npm", name: "lodash-es" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }] },
        { package: { ecosystem: "PyPI", name: "lodash" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }] },
      ],
      database_specific: { severity: "SEVERE" },
    });
    const [advisory] = record.advisories;
    assert.deepEqual(advisory?.cveAliases, ["CVE-2020-0001"]);
    assert.equal(advisory?.severity, Severity.Unrated, "a severity it does not know is unrated");
    assert.equal(advisory?.summary, "");
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [
      { introduced: undefined, fixed: "4.17.12", lastAffected: undefined },
      { introduced: "4.17.13", fixed: "4.17.21", lastAffected: undefined },
      { introduced: "5.0.0", fixed: undefined, lastAffected: "5.0.2" },
      { introduced: "6.0.0", fixed: undefined, lastAffected: undefined },
    ]);
  });

  test("events before the first introduced, and closing events after a range is closed, are ignored; an open range stays open", () => {
    const events = [
      { fixed: "1.0.0" },
      { introduced: "2.0.0" },
      { introduced: "3.0.0" },
      { fixed: "3.1.0", last_affected: "3.0.9" },
      { fixed: "3.2.0" },
      { introduced: "4.0.0" },
      { last_affected: "4.0.5" },
      { introduced: "5.0.0" },
    ];
    const [advisory] = forLodash({ id: "GHSA-odd-events", affected: [lodashEntry({ ranges: [{ type: "SEMVER", events }] })] }).advisories;
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [
      { introduced: "2.0.0", fixed: undefined, lastAffected: undefined },
      { introduced: "3.0.0", fixed: "3.1.0", lastAffected: undefined },
      { introduced: "4.0.0", fixed: undefined, lastAffected: "4.0.5" },
      { introduced: "5.0.0", fixed: undefined, lastAffected: undefined },
    ]);
  });

  test("a withdrawn record, or one with no range read for the package, holds its cause", () => {
    assert.deepEqual(forLodash({ id: "GHSA-gone", withdrawn: "2024-01-01T00:00:00Z", affected: [lodashEntry({ versions: ["4.17.15"] })] }).causes, [SkippedKind.Withdrawn]);
    assert.deepEqual(forLodash({ id: "GHSA-unreadable", affected: [lodashEntry({ versions: ["4.17"] })] }).causes, [SkippedKind.NoReadableRange, SkippedKind.RangeNotRead]);
  });
});
