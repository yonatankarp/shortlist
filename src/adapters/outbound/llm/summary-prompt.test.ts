import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { SUMMARY_LIMITS } from "../../../domain/summary.ts";
import { filledPrompt, readSummaryPrompt } from "./summary-prompt.ts";

// A prompt of a test's own: each limit named once, and one named twice.
const OWN_PROMPT = "Write lines of at most {maxLineLength} characters and {maxSentences} sentence(s); {maxSentences} is the cap.";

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
    assert.equal(filledPrompt(OWN_PROMPT, { maxLineLength: 120, maxSentences: 1 }), "Write lines of at most 120 characters and 1 sentence(s); 1 is the cap.");
  });

  test("a placeholder no limit fills is refused", () => {
    assert.throws(() => filledPrompt(`${OWN_PROMPT} {maxWords} {maxLinelength}`, SUMMARY_LIMITS), {
      message: "Placeholders in the summary prompt that no limit fills: {maxWords}, {maxLinelength}.",
    });
  });

  test("a prompt that leaves out a limit is refused", () => {
    assert.throws(() => filledPrompt("Write lines of at most {maxLineLength} characters.", SUMMARY_LIMITS), {
      message: "Placeholders the summary prompt leaves out: {maxSentences}.",
    });
  });
});
