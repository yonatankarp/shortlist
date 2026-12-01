import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../test/domain-support.ts";
import { ADVISORY_SKIP_RULES, DropOutcome, firstCauses, KeepAndWarnOutcome, type SkipOutcome, SkipOutcomeKind } from "./advisory-skip-rules.ts";
import { AdvisoryMatch, AffectedRange } from "./finding.ts";
import { Severity } from "./severity.ts";
import { skip, SkippedKind } from "./skipped.ts";

const ADVISORIES = [
  AdvisoryMatch.of({ id: "GHSA-1", cveAliases: [], cweIds: [], summary: "", severity: Severity.High, malicious: false, ranges: [AffectedRange.of({ fixed: v("1.0.1") })] }),
];

describe("SkipOutcome", () => {
  test("a dropped advisory gives its package nothing; one kept with a warning gives what was read", () => {
    const [drop, keep]: readonly SkipOutcome[] = [DropOutcome.of(), KeepAndWarnOutcome.of()];
    assert.deepEqual(drop?.advisoriesOf(ADVISORIES), []);
    assert.equal(keep?.advisoriesOf(ADVISORIES), ADVISORIES);
  });

  test("each outcome has its kind and cannot be changed", () => {
    for (const outcome of [DropOutcome.of(), KeepAndWarnOutcome.of()]) assert.ok(Object.isFrozen(outcome));
    assert.deepEqual([DropOutcome.of().kind, KeepAndWarnOutcome.of().kind], [SkipOutcomeKind.Drop, SkipOutcomeKind.KeepAndWarn]);
  });
});

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("only a range not read keeps its advisory, and its rule comes last", () => {
    assert.deepEqual(
      ADVISORY_SKIP_RULES.map(({ cause, outcome }) => [cause, outcome.kind]),
      [
        [SkippedKind.NotFound, SkipOutcomeKind.Drop],
        [SkippedKind.Withdrawn, SkipOutcomeKind.Drop],
        [SkippedKind.NoReadableRange, SkipOutcomeKind.Drop],
        [SkippedKind.RangeNotRead, SkipOutcomeKind.KeepAndWarn],
      ],
    );
    assert.ok(Object.isFrozen(ADVISORY_SKIP_RULES));
  });

  test("a skipped advisory is listed once, in the order first seen, under its first cause", () => {
    const skipped = firstCauses([
      { id: "GHSA-lost", kind: SkippedKind.RangeNotRead },
      { id: "GHSA-gone", kind: SkippedKind.Withdrawn },
      { id: "GHSA-lost", kind: SkippedKind.NoReadableRange },
      { id: "GHSA-gone", kind: SkippedKind.Withdrawn },
    ]);
    assert.deepEqual(skipped, [skip(SkippedKind.NoReadableRange, "GHSA-lost"), skip(SkippedKind.Withdrawn, "GHSA-gone")]);
    assert.ok(Object.isFrozen(skipped));
  });
});
