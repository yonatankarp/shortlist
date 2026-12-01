import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding } from "../../../../test/domain-support.ts";
import { nested, reportOf } from "../../../../test/presenter-support.ts";
import { Severity } from "../../../domain/severity.ts";
import { BarPartCode, barParts } from "./bar-parts.ts";
import { headline } from "./report-phrase.ts";

describe("Requirement: The proportion bar", () => {
  test("the bar counts remove changes, as the headline counts malicious packages: two in one refresh are one remove", () => {
    const bad = (name: string) =>
      nested(name, "1.2.9", "1.2.11", [["nodemon", name]], ["^1.2.7"], { id: `MAL-${name}`, malicious: true, severity: Severity.Unrated });
    const report = reportOf([bad("fsevents"), bad("chokidar")]);
    assert.equal(headline(report), "Remove 2 malicious packages");
    assert.deepEqual(
      barParts(report).map(({ part, count, label }) => `${part}: ${count} ${label}`),
      ["remove: 1 remove", "urgent: 0 urgent updates", "can-wait: 0 can wait", "skipped: 0 skipped"],
    );
  });

  test("one urgent update is named in the singular, and the parts cannot be changed", () => {
    const parts = barParts(reportOf([finding({ name: "a" })]));
    assert.equal(parts[1]?.label, "urgent update");
    assert.ok([parts, ...parts].every(Object.isFrozen));
  });
});

describe("barParts", () => {
  test("the parts come in the bar's order, each with its code, a part with nothing in it included", () => {
    assert.deepEqual(barParts(reportOf([])).map(({ part, count }) => [part, count]), [
      [BarPartCode.Remove, 0],
      [BarPartCode.Urgent, 0],
      [BarPartCode.CanWait, 0],
      [BarPartCode.Skipped, 0],
    ]);
  });
});
