import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { SummaryLimits } from "../../../domain/summary-check.ts";

const SUMMARY_PROMPT_FILE = join(import.meta.dirname, "summary-prompt.md");

// Reads the summary prompt once, at startup: the text file beside this adapter, found wherever the server runs from.
// The file ends with a newline, as text files do; the prompt does not.
export const readSummaryPrompt = (): string => readFileSync(SUMMARY_PROMPT_FILE, "utf8").trimEnd();

// The prompt names each limit the summary's check holds a line to by a placeholder, such as {maxLineLength}.
const PLACEHOLDER = /\{\w+\}/g;

// Each placeholder, with the text that replaces it. The record names every limit, so a limit added to SummaryLimits
// does not compile until it is given a placeholder here.
function fillsOf({ maxLineLength, maxSentences }: SummaryLimits): ReadonlyMap<string, string> {
  const values: Readonly<Record<keyof SummaryLimits, number>> = { maxLineLength, maxSentences };
  return new Map(Object.entries(values).map(([name, value]) => [`{${name}}`, String(value)]));
}

const placeholdersIn = (prompt: string): ReadonlySet<string> =>
  new Set(Array.from(prompt.matchAll(PLACEHOLDER), ([placeholder]) => placeholder));

// The placeholders the prompt names, and those the limits fill.
type PromptCheck = { readonly named: ReadonlySet<string>; readonly known: ReadonlySet<string> };

type PromptRule = { readonly offending: (check: PromptCheck) => ReadonlySet<string>; readonly message: string };

// What stops the server from starting, checked in this order, so a typo in the prompt fails at startup, not mid-scan.
const PROMPT_RULES: readonly PromptRule[] = Object.freeze([
  {
    offending: ({ named, known }) => named.difference(known),
    message: "Placeholders in the summary prompt that no limit fills:",
  },
  { offending: ({ named, known }) => known.difference(named), message: "Placeholders the summary prompt leaves out:" },
]);

// The prompt with each placeholder replaced by its limit. Throws for a placeholder no limit fills, or a limit the
// prompt leaves out.
export function filledPrompt(prompt: string, limits: SummaryLimits): string {
  const fills = fillsOf(limits);
  const check: PromptCheck = { named: placeholdersIn(prompt), known: new Set(fills.keys()) };
  for (const { offending, message } of PROMPT_RULES) {
    const placeholders = offending(check);
    if (placeholders.size > 0) throw new Error(`${message} ${[...placeholders].join(", ")}.`);
  }
  return prompt.replace(PLACEHOLDER, (placeholder) => fills.get(placeholder) ?? placeholder);
}
