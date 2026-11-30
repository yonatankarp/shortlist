import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, v } from "../../test/domain-support.ts";
import { AdvisoryMatch, AffectedRange, Finding, InvalidFinding } from "./finding.ts";
import { KnownExploited } from "./known-exploited.ts";
import { Dependency } from "./lockfile.ts";
import { Severity } from "./severity.ts";

function affects(range: AffectedRange, version: string): boolean {
  return range.contains(v(version), npmVersionScheme);
}

describe("AffectedRange", () => {
  test("starts at its introduced version, which is affected", () => {
    const range = AffectedRange.of({ introduced: v("5.0.0"), fixed: v("5.0.1") });
    assert.ok(!affects(range, "4.17.21"));
    assert.ok(affects(range, "5.0.0"));
  });

  test("without an introduced version, starts at the first version", () => {
    const range = AffectedRange.of({ fixed: v("4.17.21") });
    assert.ok(affects(range, "0.0.0"));
    assert.ok(affects(range, "0.0.1-alpha"));
  });

  test("ends before its fixed version, which is not affected", () => {
    const range = AffectedRange.of({ fixed: v("4.17.21") });
    assert.ok(affects(range, "4.17.20"));
    assert.ok(affects(range, "4.17.21-rc.1"));
    assert.ok(!affects(range, "4.17.21"));
  });

  test("ends at its last affected version, which is affected", () => {
    const range = AffectedRange.of({ lastAffected: v("1.2.5") });
    assert.ok(affects(range, "1.2.5"));
    assert.ok(!affects(range, "1.2.6"));
  });

  test("cannot be changed", () => {
    const range = AffectedRange.of({ introduced: v("1.0.0"), fixed: v("1.0.1") });
    assert.ok(Object.isFrozen(range));
    assert.throws(() => Object.assign(range, { fixed: v("9.0.0") }), TypeError);
  });

  test("without an end, affects every version from where it starts", () => {
    const range = AffectedRange.of({ introduced: v("2.0.0") });
    assert.ok(!affects(range, "1.9.9"));
    assert.ok(affects(range, "99.0.0"));
    assert.ok(affects(AffectedRange.of({}), "0.0.0"));
  });
});

describe("Finding", () => {
  test("cannot be changed through the advisory or arrays it was given", () => {
    const dependency = Dependency.of({ name: "lodash", version: v("4.17.15"), direct: true, dev: false, ways: [], wanted: [] });
    const advisory = { id: "GHSA-1", cveAliases: ["CVE-2020-8203"], cweIds: [], summary: "Prototype pollution", severity: Severity.High, exploited: false, malicious: false };
    const ranges = [AffectedRange.of({ fixed: v("4.17.19") })];
    const finding = Finding.of({ dependency, advisory, ranges }, npmVersionScheme);

    advisory.cveAliases.push("CVE-0000-0000");
    advisory.exploited = true;
    ranges.pop();

    assert.deepEqual(finding.advisory.cveAliases, ["CVE-2020-8203"]);
    assert.equal(finding.advisory.exploited, false);
    assert.equal(finding.ranges.length, 1);
  });
});

const JQUERY = Dependency.of({ name: "jquery", version: v("3.4.1"), direct: true, dev: false, ways: [], wanted: [] });
const matchOf = (cveAliases: string[], ranges = [AffectedRange.of({})]) =>
  AdvisoryMatch.of({ id: "GHSA-1", cveAliases, cweIds: [], summary: "XSS", severity: Severity.Moderate, malicious: false, ranges });

describe("AdvisoryMatch", () => {
  test("cannot be changed, nor its lists, nor through the lists it was given", () => {
    const cveAliases = ["CVE-2020-11023"];
    const ranges = [AffectedRange.of({})];
    const match = AdvisoryMatch.of({ id: "GHSA-1", cveAliases, cweIds: ["CWE-79"], summary: "XSS", severity: Severity.Moderate, malicious: false, ranges });
    cveAliases.push("CVE-0000-0000");
    ranges.pop();
    assert.deepEqual(match.cveAliases, ["CVE-2020-11023"]);
    assert.equal(match.ranges.length, 1);
    for (const value of [match, match.cveAliases, match.cweIds, match.ranges]) assert.ok(Object.isFrozen(value));
  });
});

describe("Requirement: Not affecting is a checked answer, not a skip", () => {
  test("Finding.affecting answers none when no range holds the installed version", () => {
    const fixedBefore = [AffectedRange.of({ fixed: v("3.4.0") })];
    assert.equal(Finding.affecting(JQUERY, matchOf([], fixedBefore), KnownExploited.of([]), npmVersionScheme), undefined);
  });
});

describe("Requirement: Exploited status comes from KEV", () => {
  test("an advisory is exploited when one of its CVE aliases is in the catalog, and only then", () => {
    const exploited = (cveAliases: string[]) => Finding.affecting(JQUERY, matchOf(cveAliases), KnownExploited.of(["CVE-2020-11023"]), npmVersionScheme)?.advisory.exploited;
    assert.deepEqual([[], ["CVE-2021-0001"], ["CVE-2021-0001", "CVE-2020-11023"]].map(exploited), [false, false, true]);
  });
});

describe("Requirement: An upgrade targets the lowest version no fixable advisory affects", () => {
  test("Scenario: Advisory that does not affect the installed version", () => {
    for (const ranges of [[AffectedRange.of({ fixed: v("4.17.21") })], []]) {
      assert.throws(() => finding({ name: "lodash", version: "4.17.21", ranges }), InvalidFinding, `${ranges.length} ranges`);
    }
  });
});
