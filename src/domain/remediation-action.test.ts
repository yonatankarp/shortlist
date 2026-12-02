import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { actionFor, finding, fixedIn, way } from "../../test/domain-support.ts";
import { AffectedRange } from "./finding.ts";
import { isRefresh, RemediationAction } from "./remediation-action.ts";
import { Severity } from "./severity.ts";

describe("RemediationAction", () => {
  test("cannot be changed, nor its advisory lists, nor through the lists it was given", () => {
    const { dependency, advisory } = finding({ severity: Severity.Moderate });
    const advisoriesResolved = [advisory];
    const unfixed = [{ ...advisory, id: "GHSA-unfixed", severity: Severity.Critical }];
    const action = RemediationAction.of({ dependency, to: undefined, advisoriesResolved, unfixed });
    advisoriesResolved.pop();
    unfixed.pop();
    assert.deepEqual({ advisories: action.advisories.length, severity: action.severity }, { advisories: 2, severity: Severity.Critical });
    assert.ok([action, action.advisoriesResolved, action.unfixed, action.advisories].every(Object.isFrozen));
  });
});

describe("isRefresh", () => {
  test("an action every declared range of which admits its target is a refresh; one range that does not, no range, or no target, is not", () => {
    const nested = (wanted: string[], target = "1.2.6") =>
      actionFor(finding({ name: "minimist", version: "1.2.5", direct: false, ways: [way("mkdirp@0.5.5 ^0.5.0", "minimist@1.2.5 ^1.2.5")], wanted, ranges: fixedIn(target) }));
    assert.equal(isRefresh(nested(["^1.2.5", "^1.2.0"]), npmVersionScheme), true);
    assert.equal(isRefresh(nested(["^1.2.5", "1.2.5"]), npmVersionScheme), false);
    assert.equal(isRefresh(nested([]), npmVersionScheme), false);
    assert.equal(isRefresh(actionFor(finding({ name: "nofix", wanted: ["^1.0.0"], ranges: [AffectedRange.of({})] })), npmVersionScheme), false);
  });
});
