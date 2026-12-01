import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, fixedIn, way } from "../../test/domain-support.ts";
import { bsonViaMongodb } from "../../test/domain-fixtures.ts";
import { reportOf } from "./build-report.ts";
import { Releases } from "./change.ts";
import { rankActions } from "./prioritize.ts";
import { Severity } from "./severity.ts";
import { skip, SkippedKind } from "./skipped.ts";

const QS = finding({ name: "qs", version: "6.5.2", severity: Severity.Moderate, direct: false, ways: [way("express@4.0.0 ^4.0.0", "qs@6.5.2 6.5.2")], wanted: ["6.5.2"], ranges: fixedIn("6.5.3") });

describe("Requirement: Registry lookups are bounded", () => {
  test("the review keeps its cap, and counts the changes that name the package itself because their names fell past it", () => {
    const ranked = rankActions([QS, bsonViaMongodb()], npmVersionScheme);
    const pastCap = (max: number) => reportOf(ranked, 2, [], npmVersionScheme, Releases.none(), max);
    assert.deepEqual([0, 3, 10].map((max) => pastCap(max).changesPastCap), [2, 1, 0], "both lists count; a name asked for but not read does not");
    assert.equal(pastCap(3).maxRegistryNames, 3);
  });
});

describe("reportOf", () => {
  test("the review holds the ranked lists, the changes of each, and what the scan checked and skipped", () => {
    const ranked = rankActions([QS, bsonViaMongodb()], npmVersionScheme);
    const skipped = [skip(SkippedKind.Git, "left-pad")];
    const report = reportOf(ranked, 2, skipped, npmVersionScheme, Releases.none(), 10);
    assert.deepEqual([report.fixFirst, report.canWait], [ranked.fixFirst, ranked.canWait]);
    assert.deepEqual([report.changes.length, report.canWaitChanges.length], [1, 1]);
    assert.deepEqual([report.packagesChecked, report.skipped], [2, skipped]);
  });
});
