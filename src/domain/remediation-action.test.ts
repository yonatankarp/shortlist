import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding } from "../../test/domain-support.ts";
import { RemediationAction } from "./remediation-action.ts";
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
