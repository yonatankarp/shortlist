import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { Theme, themeOf, Weakness, weaknessOf } from "./weakness.ts";

describe("Requirement: What a weakness lets an attacker do", () => {
  test("each theme groups the weaknesses that do the same harm", () => {
    const themes: [string[], Theme][] = [
      [["CWE-400"], Theme.Outage],
      [["CWE-674"], Theme.Outage],
      [["CWE-94"], Theme.RunCode],
      [["CWE-78"], Theme.RunCode],
      [["CWE-502"], Theme.RunCode],
      [["CWE-22"], Theme.Files],
      [["CWE-1321"], Theme.Objects],
      [["CWE-79"], Theme.Browser],
    ];
    for (const [cweIds, theme] of themes) assert.equal(themeOf(cweIds), theme, cweIds.join());
  });

  test("a weakness no theme groups has no theme", () => {
    assert.equal(weaknessOf(["CWE-89"]), Weakness.Database);
    assert.equal(themeOf(["CWE-89"]), undefined);
  });

  test("an advisory naming a specific and a generic weakness gets the specific one", () => {
    assert.equal(weaknessOf(["CWE-400", "CWE-1321"]), Weakness.Objects);
    assert.equal(weaknessOf(["CWE-1333", "CWE-94"]), Weakness.Code);
    assert.equal(themeOf(["CWE-200", "CWE-22"]), Theme.Files);
  });

  test("an unknown CWE, or none, names no weakness and no theme", () => {
    for (const cweIds of [["CWE-20"], []]) {
      assert.equal(weaknessOf(cweIds), undefined);
      assert.equal(themeOf(cweIds), undefined);
    }
  });
});
