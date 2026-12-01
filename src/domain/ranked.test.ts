import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { actionFor, finding, malicious } from "../../test/domain-support.ts";
import { rankedOf } from "./ranked.ts";
import { Severity } from "./severity.ts";

describe("rankedOf", () => {
  test("urgent actions are Fix first and the rest Can wait, each list in the order given", () => {
    const actions = [
      finding({ name: "bad" }),
      finding({ name: "later", severity: Severity.Moderate }),
      finding({ name: "tool", severity: Severity.Critical, dev: true }),
      malicious({ name: "evil", dev: true }),
    ].map(actionFor);
    const { fixFirst, canWait } = rankedOf(actions);
    assert.deepEqual(fixFirst.map(({ name }) => name), ["bad", "evil"]);
    assert.deepEqual(canWait.map(({ name }) => name), ["later", "tool"]);
  });

  test("cannot be changed, nor its lists", () => {
    const ranked = rankedOf([finding()].map(actionFor));
    for (const value of [ranked, ranked.fixFirst, ranked.canWait]) assert.ok(Object.isFrozen(value));
  });
});
