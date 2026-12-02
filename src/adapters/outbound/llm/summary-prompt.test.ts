import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { OWN_LIMITS, OWN_PROMPT, OWN_PROMPT_FILLED, PROMPT_WITHOUT_SENTENCES, WITHOUT_SENTENCES_REFUSED } from "../../../../test/prompt-support.ts";
import { SUMMARY_LIMITS } from "../../../domain/summary-check.ts";
import { filledPrompt, readSummaryPrompt } from "./summary-prompt.ts";

describe("the summary prompt", () => {
  test("the prompt file beside the adapter is filled at every placeholder by the summary's limits", () => {
    const file = readSummaryPrompt();
    const rules = filledPrompt(file, SUMMARY_LIMITS);
    assert.match(file, /\{maxLineLength\}/);
    assert.match(file, /\{maxSentences\}/);
    assert.doesNotMatch(rules, /\{\w+\}/, "no placeholder is left");
    for (const limit of Object.values(SUMMARY_LIMITS)) assert.match(rules, new RegExp(`\\b${limit}\\b`));
  });

  test("the file is read without the newline it ends with", () => {
    assert.equal(readSummaryPrompt(), readSummaryPrompt().trimEnd());
  });

  test("each placeholder is replaced by its limit, every time it is named", () => {
    assert.equal(filledPrompt(OWN_PROMPT, OWN_LIMITS), OWN_PROMPT_FILLED);
  });

  test("a placeholder no limit fills is refused", () => {
    assert.throws(() => filledPrompt(`${OWN_PROMPT} {maxWords} {maxLinelength}`, SUMMARY_LIMITS), {
      message: "Placeholders in the summary prompt that no limit fills: {maxWords}, {maxLinelength}.",
    });
  });

  test("a prompt that leaves out a limit is refused", () => {
    assert.throws(() => filledPrompt(PROMPT_WITHOUT_SENTENCES, SUMMARY_LIMITS), { message: WITHOUT_SENTENCES_REFUSED });
  });
});
