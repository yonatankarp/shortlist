import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { InRange, InvalidVersion } from "../../../domain/version-scheme.ts";
import { createNpmVersionScheme, npmVersionScheme } from "./version-scheme.ts";

function compare(a: string, b: string): number {
  return npmVersionScheme.compare(npmVersionScheme.parse(a), npmVersionScheme.parse(b));
}

function assertLower(lower: string, higher: string): void {
  assert.ok(compare(lower, higher) < 0, `${lower} < ${higher}`);
  assert.ok(compare(higher, lower) > 0, `${higher} > ${lower}`);
}

function assertRefused(raw: string, why: RegExp): void {
  assert.throws(() => npmVersionScheme.parse(raw), (error) => error instanceof InvalidVersion && why.test(error.message), raw);
}

describe("Requirement: Versions are ordered by their ecosystem's version scheme", () => {
  test("Scenario: Numeric comparison", () => {
    assertLower("4.17.9", "4.17.10");
  });

  test("Scenario: Pre-release before release", () => {
    assertLower("2.0.0-beta.1", "2.0.0");
    assertLower("1.0.0-rc-1", "1.0.0");
  });

  test("Scenario: Not a version", () => {
    assertRefused("latest", /not a semantic version/);
  });

  test("Scenario: Leading zeros", () => {
    assertRefused("2024.01.05", /leading zeros/);
    assert.equal(npmVersionScheme.parse("2024.1.5").value, "2024.1.5");
  });

  test("build metadata is ignored for ordering", () => {
    assert.equal(compare("1.0.0+build.1", "1.0.0+build.2"), 0);
    assert.equal(compare("1.0.0+build.1", "1.0.0"), 0);
    assertLower("1.0.0-rc.1+build-5", "1.0.0");
  });

  test("major, minor and patch are compared in turn, as numbers of any size", () => {
    assertLower("1.9.9", "2.0.0");
    assertLower("1.2.9", "1.10.0");
    assertLower("9007199254740993.0.0", "9007199254740994.0.0");
    assert.equal(compare("1.2.3", "1.2.3"), 0);
  });

  test("pre-release identifiers: numbers as numbers, below text, and a shorter list first when the rest is equal", () => {
    assertLower("1.0.0-alpha.2", "1.0.0-alpha.10");
    assertLower("1.0.0-1", "1.0.0-alpha");
    assertLower("1.0.0-alpha", "1.0.0-beta");
    assertLower("1.0.0-alpha", "1.0.0-alpha.1");
  });

  test("refuses leading zeros in numeric pre-release identifiers, but not in build metadata", () => {
    assertRefused("1.0.0-01", /leading zeros/);
    assert.equal(npmVersionScheme.parse("1.0.0+001").value, "1.0.0+001");
  });

  test("refuses empty parts and anything that is not major.minor.patch", () => {
    for (const raw of ["1.0.0-", "1.0.0-a..b", "1.0.0+", "1.0", "1.0.0.0", "v1.0.0", "=1.0.0", " 1.0.0", "1.0.0-a+b+c", "1.0.0-é", ""]) {
      assertRefused(raw, /not a semantic version/);
    }
  });
});

function isBreaking(from: string, to: string): boolean {
  return npmVersionScheme.isBreaking(npmVersionScheme.parse(from), npmVersionScheme.parse(to));
}

describe("Requirement: Updates that may need code changes are marked", () => {
  test("Scenario: Compatible update", () => {
    for (const [from, to] of [["4.17.15", "4.17.21"], ["1.2.0", "1.5.0"], ["0.21.0", "0.21.2"]] as const) {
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
});

// [range, versions it holds, versions it does not]
const RANGES: readonly (readonly [string, readonly string[], readonly string[]])[] = [
  ["1.2.3", ["1.2.3"], ["1.2.4", "1.2.2"]],
  ["=1.2.3", ["1.2.3"], ["1.2.4"]],
  ["v1.2.3", ["1.2.3"], ["1.2.4"]],
  ["^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0", "2.0.0-0"]],
  ["^1.2", ["1.2.0", "1.9.9"], ["1.1.9", "2.0.0"]],
  ["^1.2.x", ["1.2.0", "1.9.0"], ["2.0.0"]],
  ["^1.x", ["1.0.0", "1.9.0"], ["2.0.0"]],
  ["^1", ["1.0.0", "1.9.0"], ["2.0.0", "0.9.0"]],
  ["^0.2.3", ["0.2.3", "0.2.9"], ["0.3.0", "0.2.2"]],
  ["^0.0.3", ["0.0.3"], ["0.0.4", "0.1.0"]],
  ["^0.0.x", ["0.0.0", "0.0.9"], ["0.1.0"]],
  ["^0.0", ["0.0.9"], ["0.1.0"]],
  ["^0.x", ["0.0.1", "0.9.0"], ["1.0.0"]],
  ["~1.2.3", ["1.2.3", "1.2.9"], ["1.3.0", "1.2.2"]],
  ["~1.2", ["1.2.0", "1.2.9"], ["1.3.0"]],
  ["~1", ["1.0.0", "1.9.9"], ["2.0.0"]],
  ["~0.2.3", ["0.2.3", "0.2.9"], ["0.3.0"]],
  ["~>1.2.3", ["1.2.5"], ["1.3.0"]],
  ["*", ["0.0.0", "9.9.9"], ["1.0.0-beta"]],
  ["", ["1.0.0"], []],
  ["x", ["1.0.0"], []],
  ["1.x", ["1.0.0", "1.9.9"], ["2.0.0", "0.9.9"]],
  ["1.2.X", ["1.2.0", "1.2.9"], ["1.3.0"]],
  ["1", ["1.0.0", "1.9.9"], ["2.0.0"]],
  ["1.2", ["1.2.0", "1.2.9"], ["1.3.0"]],
  [">1.2.3", ["1.2.4"], ["1.2.3"]],
  [">1.2", ["1.3.0"], ["1.2.9"]],
  [">1", ["2.0.0"], ["1.9.9"]],
  [">=1.2", ["1.2.0"], ["1.1.9"]],
  ["<1.2", ["1.1.9"], ["1.2.0", "1.2.0-beta"]],
  ["<1.2.3", ["1.2.2"], ["1.2.3"]],
  ["<=1.2", ["1.2.9"], ["1.3.0"]],
  ["<=1", ["1.9.9"], ["2.0.0"]],
  [">*", [], ["1.0.0"]],
  [">= 1.2.3 < 2", ["1.2.3", "1.9.9"], ["2.0.0", "1.2.2"]],
  [">=1.2.7 <1.3.0", ["1.2.7", "1.2.99"], ["1.2.6", "1.3.0"]],
  ["1.2.3 - 2.3.4", ["1.2.3", "2.3.4"], ["1.2.2", "2.3.5"]],
  ["1.2 - 2.3.4", ["1.2.0"], ["1.1.9"]],
  ["1.2.3 - 2.3", ["2.3.9"], ["2.4.0"]],
  ["1.2.3 - 2", ["2.9.9"], ["3.0.0"]],
  ["* - 2", ["0.0.1"], ["3.0.0"]],
  ["1.2.7 || >=1.2.9 <2.0.0", ["1.2.7", "1.2.9", "1.4.6"], ["1.2.8", "2.0.0"]],
  ["^1.0.0 || ^2.0.0", ["1.5.0", "2.5.0"], ["3.0.0"]],
  ["  ^1.2.3  ", ["1.5.0"], ["2.0.0"]],
  // A prerelease is in a range only when a comparator names a prerelease of the same major, minor and patch.
  [">1.2.3-alpha.3", ["1.2.3-alpha.7", "3.4.5"], ["3.4.5-alpha.9", "1.2.3-alpha.2"]],
  ["^1.2.3-beta.2", ["1.2.3-beta.4", "1.3.0"], ["1.3.0-beta", "1.2.3-beta.1"]],
  ["~1.2.3-beta.2", ["1.2.3-beta.4", "1.2.4"], ["1.2.4-beta.2"]],
  ["1.2.3-beta.2", ["1.2.3-beta.2"], ["1.2.3-beta.3", "1.2.3"]],
  ["^1.2.3", ["1.2.3+build.5"], ["1.3.0-rc.1"]],
  // Each operator on a partial or a wildcard.
  ["<1", ["0.9.9"], ["1.0.0", "1.0.0-beta"]],
  ["<=1.2.3", ["1.2.3", "1.2.2"], ["1.2.4"]],
  ["<=1.2.x", ["1.2.9"], ["1.3.0"]],
  ["=1.2", ["1.2.0", "1.2.9"], ["1.3.0", "1.1.9"]],
  ["~1.x", ["1.0.0", "1.9.9"], ["2.0.0"]],
  ["~>1.2", ["1.2.0", "1.2.9"], ["1.3.0"]],
  [">=1", ["1.0.0", "9.0.0"], ["0.9.9"]],
  ["<*", [], ["0.0.0", "1.0.0"]],
  [">=*", ["0.0.0", "1.0.0"], []],
  ["<=*", ["0.0.0", "1.0.0"], []],
  ["^*", ["0.0.0", "1.0.0"], []],
  ["~*", ["0.0.0", "1.0.0"], []],
  ["=*", ["0.0.0", "1.0.0"], []],
  ["^0.0.3-beta.1", ["0.0.3-beta.2", "0.0.3"], ["0.0.4", "0.0.3-alpha"]],
];

const satisfies = (version: string, range: string) => npmVersionScheme.satisfies(npmVersionScheme.parse(version), range);

describe("Requirement: npm ranges are read, or are unknown", () => {
  test("each range holds its versions and no others", () => {
    for (const [range, inside, outside] of RANGES) {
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

  test("a scheme told to keep few read ranges still answers each range right", () => {
    const scheme = createNpmVersionScheme({ maxParsedRanges: 1 });
    const version = scheme.parse("1.2.3");
    for (const [range, expected] of [["^1.0.0", InRange.Yes], ["^2.0.0", InRange.No], ["latest", InRange.Unread], ["^1.0.0", InRange.Yes]] as const) {
      assert.equal(scheme.satisfies(version, range), expected, range);
    }
  });

  test("stable is a release, not a prerelease", () => {
    assert.equal(npmVersionScheme.stable(npmVersionScheme.parse("1.2.3")), true);
    assert.equal(npmVersionScheme.stable(npmVersionScheme.parse("1.2.3+build.1")), true);
    assert.equal(npmVersionScheme.stable(npmVersionScheme.parse("1.2.3-rc.1")), false);
  });
});
