import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { bsonViaMongodb, qsViaExpress } from "../../test/domain-fixtures.ts";
import { reportOf } from "./build-report.ts";
import { Releases } from "./release.ts";
import { rankActions } from "./prioritize.ts";
import { skip, SkippedKind } from "./skipped.ts";

// qs comes in through express and can wait; bson comes in through mongodb and mongodb-core, and is Fix first.
const QS = qsViaExpress();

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
