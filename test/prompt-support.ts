// A summary prompt of the tests' own, which the prompt's and the summarizer's tests share.
import type { SummaryLimits } from "../src/domain/summary-check.ts";

// Each limit named once, and one named twice.
export const OWN_PROMPT = "Write lines of at most {maxLineLength} characters and {maxSentences} sentence(s); {maxSentences} is the cap.";
export const OWN_LIMITS: SummaryLimits = Object.freeze({ maxLineLength: 120, maxSentences: 1 });

// OWN_PROMPT with each placeholder replaced by its limit in OWN_LIMITS.
export const OWN_PROMPT_FILLED = "Write lines of at most 120 characters and 1 sentence(s); 1 is the cap.";

// A prompt that leaves out {maxSentences}, and the message that refuses it.
export const PROMPT_WITHOUT_SENTENCES = "Write lines of at most {maxLineLength} characters.";
export const WITHOUT_SENTENCES_REFUSED = "Placeholders the summary prompt leaves out: {maxSentences}.";
