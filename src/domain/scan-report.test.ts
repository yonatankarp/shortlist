import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { actionFor, finding } from "../../test/domain-support.ts";
import { bsonViaMongodb } from "../../test/domain-fixtures.ts";
import { Urgency } from "./change.ts";
import { Releases } from "./release.ts";
import { planChanges } from "./plan-changes.ts";
import type { RemediationAction } from "./remediation-action.ts";
import { ScanReport } from "./scan-report.ts";

// Object.isFrozen is also true for undefined, so a missing list must not pass as a frozen one.
function assertFrozen(...values: unknown[]): void {
  for (const value of values) assert.ok(typeof value === "object" && value !== null && Object.isFrozen(value), String(value));
}

const action = (name: string): RemediationAction => actionFor(finding({ name }));

function report(fixFirst = [action("a")], canWait = [action("b")]): ScanReport {
  return ScanReport.of({ fixFirst, canWait, changes: [], canWaitChanges: [], packagesChecked: 10, skipped: [], maxRegistryNames: 150 });
}

describe("ScanReport", () => {
  test("lists every action: Fix first, then Can wait", () => {
    assert.deepEqual(report().actions.map((listed) => listed.name), ["a", "b"]);
  });

  test("a report, its lists and the actions in them cannot be changed", () => {
    const made = report();
    assertFrozen(made, made.fixFirst, made.canWait, made.skipped, made.actions, ...made.actions);
  });

  test("counts the changes in both lists that name the package itself only because of the cap", () => {
    const bson = [actionFor(bsonViaMongodb())];
    const plan = (urgency: Urgency, pastCap: string[]) => planChanges(bson, urgency, Releases.none(), npmVersionScheme, pastCap);
    const made = ScanReport.of({
      fixFirst: bson,
      canWait: bson,
      changes: plan(Urgency.FixFirst, ["mongodb"]),
      canWaitChanges: [...plan(Urgency.CanWait, ["mongodb"]), ...plan(Urgency.CanWait, [])],
      packagesChecked: 1,
      skipped: [],
      maxRegistryNames: 2,
    });
    assert.equal(made.changesPastCap, 2);
    assert.equal(made.maxRegistryNames, 2);
  });

  test("cannot be changed through the lists it was given", () => {
    const fixFirst = [action("a")];
    const made = report(fixFirst, []);
    fixFirst.push(action("z"));
    assert.deepEqual(made.fixFirst.map((listed) => listed.name), ["a"]);
    assert.deepEqual(made.actions.map((listed) => listed.name), ["a"]);
  });
});
