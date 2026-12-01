import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { InRange, OtherVersion, SemverVersion } from "../../../domain/version-scheme.ts";
import { npmVersionScheme } from "./version-scheme.ts";

// A version npm's scheme reads; the test fails for text that is not one.
function semverOf(raw: string): SemverVersion {
  const version = npmVersionScheme.parse(raw);
  assert.ok(version instanceof SemverVersion, `${raw} is a version`);
  return version;
}

function compare(a: string, b: string): number {
  return npmVersionScheme.compare(semverOf(a), semverOf(b));
}

function assertLower(lower: string, higher: string): void {
  assert.ok(compare(lower, higher) < 0, `${lower} < ${higher}`);
  assert.ok(compare(higher, lower) > 0, `${higher} > ${lower}`);
}

// Not a version: parse answers an OtherVersion that keeps the text as it was written.
function assertOther(raw: string): void {
  const version = npmVersionScheme.parse(raw);
  assert.ok(version instanceof OtherVersion, `${raw} is not a version`);
  assert.equal(version.value, raw);
}

describe("npmVersionScheme orders and reads versions", () => {
  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(npmVersionScheme));
  });

  test("numbers compare as numbers", () => {
    assertLower("4.17.9", "4.17.10");
  });

  test("a pre-release comes before its release", () => {
    assertLower("2.0.0-beta.1", "2.0.0");
    assertLower("1.0.0-rc-1", "1.0.0");
  });

  test("text that is not a version is kept as it was written", () => {
    assertOther("latest");
  });

  test("a part with a leading zero is not a version", () => {
    assertOther("2024.01.05");
    assert.equal(semverOf("2024.1.5").value, "2024.1.5");
  });

  test("build metadata is ignored for ordering", () => {
    assert.equal(compare("1.0.0+build.1", "1.0.0+build.2"), 0);
    assert.equal(compare("1.0.0+build.1", "1.0.0"), 0);
    assertLower("1.0.0-rc.1+build-5", "1.0.0");
  });

  test("major, minor and patch are compared in turn, as numbers up to the largest exact one", () => {
    assertLower("1.9.9", "2.0.0");
    assertLower("1.2.9", "1.10.0");
    assertLower("9007199254740990.0.0", "9007199254740991.0.0");
    assertOther("9007199254740992.0.0");
    assert.equal(compare("1.2.3", "1.2.3"), 0);
  });

  test("pre-release identifiers: numbers as numbers, below text, and a shorter list first when the rest is equal", () => {
    assertLower("1.0.0-alpha.2", "1.0.0-alpha.10");
    assertLower("1.0.0-1", "1.0.0-alpha");
    assertLower("1.0.0-alpha", "1.0.0-beta");
    assertLower("1.0.0-alpha", "1.0.0-alpha.1");
  });

  test("refuses leading zeros in numeric pre-release identifiers, but not in build metadata, which it drops", () => {
    assertOther("1.0.0-01");
    assert.equal(semverOf("1.0.0+001").value, "1.0.0");
  });

  test("a leading v and surrounding spaces are dropped, as npm drops them", () => {
    assert.equal(semverOf("v1.0.0").value, "1.0.0");
    assert.equal(semverOf(" 1.0.0 ").value, "1.0.0");
  });

  test("refuses empty parts and anything that is not major.minor.patch", () => {
    for (const raw of ["1.0.0-", "1.0.0-a..b", "1.0.0+", "1.0", "1.0.0.0", "=1.0.0", "1.0.0-a+b+c", "1.0.0-é", ""]) {
      assertOther(raw);
    }
  });
});

function isBreaking(from: string, to: string): boolean {
  return npmVersionScheme.isBreaking(semverOf(from), semverOf(to));
}

// An update from one version to a higher one.
type Upgrade = { readonly from: string; readonly to: string };
const upgrade = (from: string, to: string): Upgrade => ({ from, to });

const lineOf = (raw: string): string => npmVersionScheme.line(semverOf(raw));

describe("Requirement: Updates that may need code changes are marked", () => {
  test("Scenario: Compatible update", () => {
    for (const { from, to } of [upgrade("4.17.15", "4.17.21"), upgrade("1.2.0", "1.5.0"), upgrade("0.21.0", "0.21.2")]) {
      assert.equal(isBreaking(from, to), false, `${from} -> ${to}`);
    }
  });

  test("Scenario: Major update", () => {
    assert.equal(isBreaking("2.8.0", "3.0.1"), true);
    assert.equal(isBreaking("0.0.8", "1.2.6"), true);
  });

  test("a minor update below 1.0.0, or any update on 0.0.x, may need code changes", () => {
    assert.equal(isBreaking("0.21.0", "0.22.0"), true);
    assert.equal(isBreaking("0.0.3", "0.0.4"), true);
  });

  test("a version's release line is its major, its major and minor below 1.0.0, and the whole version, pre-release included, on 0.0.x", () => {
    assert.deepEqual(["4.0.10", "4.17.21-rc.1", "0.3.5", "0.0.3", "0.0.3-beta.1"].map(lineOf), ["4", "4", "0.3", "0.0.3", "0.0.3-beta.1"]);
  });

  test("an update may need code changes exactly when it leaves its release line", () => {
    const upgrades = [
      upgrade("4.17.15", "4.17.21"),
      upgrade("2.8.0", "3.0.1"),
      upgrade("0.21.0", "0.21.2"),
      upgrade("0.21.0", "0.22.0"),
      upgrade("0.0.3", "0.0.4"),
      upgrade("0.0.8", "1.2.6"),
      upgrade("1.0.0-beta.1", "1.0.0"),
      upgrade("0.0.3-beta.1", "0.0.3"),
      upgrade("0.0.3-beta.1", "0.0.3-beta.2"),
    ];
    for (const { from, to } of upgrades) assert.equal(lineOf(from) !== lineOf(to), isBreaking(from, to), `${from} -> ${to}`);
  });
});

// A range, the versions it holds, and those it does not.
type RangeCase = { readonly range: string; readonly inside: readonly string[]; readonly outside: readonly string[] };
const rangeCase = (range: string, inside: readonly string[], outside: readonly string[]): RangeCase => ({ range, inside, outside });

const RANGES: readonly RangeCase[] = [
  rangeCase("1.2.3", ["1.2.3"], ["1.2.4", "1.2.2"]),
  rangeCase("=1.2.3", ["1.2.3"], ["1.2.4"]),
  rangeCase("v1.2.3", ["1.2.3"], ["1.2.4"]),
  rangeCase("^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0", "2.0.0-0"]),
  rangeCase("^1.2", ["1.2.0", "1.9.9"], ["1.1.9", "2.0.0"]),
  rangeCase("^1.2.x", ["1.2.0", "1.9.0"], ["2.0.0"]),
  rangeCase("^1.x", ["1.0.0", "1.9.0"], ["2.0.0"]),
  rangeCase("^1", ["1.0.0", "1.9.0"], ["2.0.0", "0.9.0"]),
  rangeCase("^0.2.3", ["0.2.3", "0.2.9"], ["0.3.0", "0.2.2"]),
  rangeCase("^0.0.3", ["0.0.3"], ["0.0.4", "0.1.0"]),
  rangeCase("^0.0.x", ["0.0.0", "0.0.9"], ["0.1.0"]),
  rangeCase("^0.0", ["0.0.9"], ["0.1.0"]),
  rangeCase("^0.x", ["0.0.1", "0.9.0"], ["1.0.0"]),
  rangeCase("~1.2.3", ["1.2.3", "1.2.9"], ["1.3.0", "1.2.2"]),
  rangeCase("~1.2", ["1.2.0", "1.2.9"], ["1.3.0"]),
  rangeCase("~1", ["1.0.0", "1.9.9"], ["2.0.0"]),
  rangeCase("~0.2.3", ["0.2.3", "0.2.9"], ["0.3.0"]),
  rangeCase("~>1.2.3", ["1.2.5"], ["1.3.0"]),
  rangeCase("*", ["0.0.0", "9.9.9"], ["1.0.0-beta"]),
  rangeCase("", ["1.0.0"], []),
  rangeCase("x", ["1.0.0"], []),
  rangeCase("1.x", ["1.0.0", "1.9.9"], ["2.0.0", "0.9.9"]),
  rangeCase("1.2.X", ["1.2.0", "1.2.9"], ["1.3.0"]),
  rangeCase("1", ["1.0.0", "1.9.9"], ["2.0.0"]),
  rangeCase("1.2", ["1.2.0", "1.2.9"], ["1.3.0"]),
  rangeCase(">1.2.3", ["1.2.4"], ["1.2.3"]),
  rangeCase(">1.2", ["1.3.0"], ["1.2.9"]),
  rangeCase(">1", ["2.0.0"], ["1.9.9"]),
  rangeCase(">=1.2", ["1.2.0"], ["1.1.9"]),
  rangeCase("<1.2", ["1.1.9"], ["1.2.0", "1.2.0-beta"]),
  rangeCase("<1.2.3", ["1.2.2"], ["1.2.3"]),
  rangeCase("<=1.2", ["1.2.9"], ["1.3.0"]),
  rangeCase("<=1", ["1.9.9"], ["2.0.0"]),
  rangeCase(">*", [], ["1.0.0"]),
  rangeCase(">= 1.2.3 < 2", ["1.2.3", "1.9.9"], ["2.0.0", "1.2.2"]),
  rangeCase(">=1.2.7 <1.3.0", ["1.2.7", "1.2.99"], ["1.2.6", "1.3.0"]),
  rangeCase("1.2.3 - 2.3.4", ["1.2.3", "2.3.4"], ["1.2.2", "2.3.5"]),
  rangeCase("1.2 - 2.3.4", ["1.2.0"], ["1.1.9"]),
  rangeCase("1.2.3 - 2.3", ["2.3.9"], ["2.4.0"]),
  rangeCase("1.2.3 - 2", ["2.9.9"], ["3.0.0"]),
  rangeCase("* - 2", ["0.0.1"], ["3.0.0"]),
  rangeCase("1.2.7 || >=1.2.9 <2.0.0", ["1.2.7", "1.2.9", "1.4.6"], ["1.2.8", "2.0.0"]),
  rangeCase("^1.0.0 || ^2.0.0", ["1.5.0", "2.5.0"], ["3.0.0"]),
  rangeCase("  ^1.2.3  ", ["1.5.0"], ["2.0.0"]),
  // A prerelease is in a range only when a comparator names a prerelease of the same major, minor and patch.
  rangeCase(">1.2.3-alpha.3", ["1.2.3-alpha.7", "3.4.5"], ["3.4.5-alpha.9", "1.2.3-alpha.2"]),
  rangeCase("^1.2.3-beta.2", ["1.2.3-beta.4", "1.3.0"], ["1.3.0-beta", "1.2.3-beta.1"]),
  rangeCase("~1.2.3-beta.2", ["1.2.3-beta.4", "1.2.4"], ["1.2.4-beta.2"]),
  rangeCase("1.2.3-beta.2", ["1.2.3-beta.2"], ["1.2.3-beta.3", "1.2.3"]),
  rangeCase("^1.2.3", ["1.2.3+build.5"], ["1.3.0-rc.1"]),
  // Each operator on a partial or a wildcard.
  rangeCase("<1", ["0.9.9"], ["1.0.0", "1.0.0-beta"]),
  rangeCase("<=1.2.3", ["1.2.3", "1.2.2"], ["1.2.4"]),
  rangeCase("<=1.2.x", ["1.2.9"], ["1.3.0"]),
  rangeCase("=1.2", ["1.2.0", "1.2.9"], ["1.3.0", "1.1.9"]),
  rangeCase("~1.x", ["1.0.0", "1.9.9"], ["2.0.0"]),
  rangeCase("~>1.2", ["1.2.0", "1.2.9"], ["1.3.0"]),
  rangeCase(">=1", ["1.0.0", "9.0.0"], ["0.9.9"]),
  rangeCase("<*", [], ["0.0.0", "1.0.0"]),
  rangeCase(">=*", ["0.0.0", "1.0.0"], []),
  rangeCase("<=*", ["0.0.0", "1.0.0"], []),
  rangeCase("^*", ["0.0.0", "1.0.0"], []),
  rangeCase("~*", ["0.0.0", "1.0.0"], []),
  rangeCase("=*", ["0.0.0", "1.0.0"], []),
  rangeCase("^0.0.3-beta.1", ["0.0.3-beta.2", "0.0.3"], ["0.0.4", "0.0.3-alpha"]),
];

const satisfies = (version: string, range: string) => npmVersionScheme.satisfies(semverOf(version), range);

describe("Requirement: npm ranges are read, or are unknown", () => {
  test("each range holds its versions and no others", () => {
    for (const { range, inside, outside } of RANGES) {
      for (const version of inside) assert.equal(satisfies(version, range), InRange.Yes, `${range} holds ${version}`);
      for (const version of outside) assert.equal(satisfies(version, range), InRange.No, `${range} does not hold ${version}`);
    }
  });

  test("Scenario: Caret below 1.0.0", () => {
    assert.equal(satisfies("0.2.9", "^0.2.3"), InRange.Yes);
    assert.equal(satisfies("0.3.0", "^0.2.3"), InRange.No);
    assert.equal(satisfies("0.0.3", "^0.0.3"), InRange.Yes);
    assert.equal(satisfies("0.0.4", "^0.0.3"), InRange.No);
  });

  test("Scenario: Prerelease", () => {
    assert.equal(satisfies("1.2.3-beta.4", "^1.2.3-beta.2"), InRange.Yes);
    assert.equal(satisfies("1.3.0", "^1.2.3-beta.2"), InRange.Yes);
    assert.equal(satisfies("1.3.0-beta", "^1.2.3-beta.2"), InRange.No);
  });

  test("Scenario: Not a range", () => {
    for (const range of ["github:user/repo", "latest", "npm:lodash@^4", "file:../lib", "https://example.com/a.tgz", "^1.2.3.4", "1.2.3-", "^01.2.3", ">=", "1.2.3 -", "~1.2-beta", "1 - 2 - 3", "^^1"]) {
      assert.equal(satisfies("1.2.3", range), InRange.Unread, range);
    }
  });

  test("a wildcard before a number, a bad pre-release, leading zeros, or an operator on a hyphen range's end is not read", () => {
    for (const range of ["x.1", "*.2.3", "1.x.3", "1.2.3-a..b", "1.2.3-é", "1.2-rc.1", "01.2", "1.02", "1.2.3-01", "^1.2.3 - 2", "1.2.3 - <2", ">1 - 2"]) {
      assert.equal(satisfies("1.2.3", range), InRange.Unread, range);
    }
  });

  test("text that is not a version is in no range: unread", () => {
    for (const range of ["*", "^1.0.0", "latest"]) {
      assert.equal(npmVersionScheme.satisfies(npmVersionScheme.parse("github:user/repo"), range), InRange.Unread, range);
    }
  });

  test("stable is a release, not a prerelease", () => {
    assert.equal(npmVersionScheme.stable(semverOf("1.2.3")), true);
    assert.equal(npmVersionScheme.stable(semverOf("1.2.3+build.1")), true);
    assert.equal(npmVersionScheme.stable(semverOf("1.2.3-rc.1")), false);
  });
});
