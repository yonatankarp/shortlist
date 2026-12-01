import type { Summarizer } from "../../../application/ports.ts";
import type { ScanReport } from "../../../domain/scan-report.ts";
import { SUMMARY_LIMITS } from "../../../domain/summary.ts";
import type { SummaryLimits } from "../../../domain/summary-check.ts";
import { unreachable } from "../../../domain/unreachable.ts";
import type { Fetch, RequestOptions } from "../http.ts";
import { type AnyHttpFailure, fetchJson, HttpOutcomeKind } from "../http-outcome.ts";
import { isRecord, parseJson } from "../json.ts";
import type { ChatCompletionsConfig } from "./chat-completions-config.ts";
import { type PlanFacts, planFactsOf } from "./plan-facts.ts";
import { filledPrompt } from "./summary-prompt.ts";

// The default of the limit config.ts reads from LLM_TIMEOUT_MS. The first request may wait while a local server loads
// the model.
export const CHAT_TIMEOUT_MS = 30_000;
const TEMPERATURE = 0; // the same facts give the same lines

const SCHEMA = Object.freeze({
  type: "object",
  properties: Object.freeze({ lines: Object.freeze({ type: "array", items: Object.freeze({ type: "string" }) }) }),
  required: Object.freeze(["lines"]),
  additionalProperties: false,
});

const NOT_THE_JSON = "The model's answer was not the JSON asked for.";

// How the request failed, in the summarizer's own words: nothing the server sent reaches them.
function failureMessage(failure: AnyHttpFailure): string {
  switch (failure.kind) {
    case HttpOutcomeKind.Refused:
      return `The model server answered HTTP ${failure.status}.`;
    case HttpOutcomeKind.TimedOut:
      return "The model server did not answer in time.";
    case HttpOutcomeKind.Unreachable:
      return "The model server could not be reached.";
    case HttpOutcomeKind.Unreadable:
      return NOT_THE_JSON;
    default:
      return unreachable(failure);
  }
}

type ChatCompletionsOptions = ChatCompletionsConfig & {
  readonly fetch: Fetch;
  readonly prompt: string; // the summary prompt, with a placeholder for each limit
  readonly timeoutMs?: number | undefined;
  readonly limits?: SummaryLimits | undefined;
};

// A model behind the chat completions API: a local model server, or a hosted one with a key. Every error it throws
// is its own, so nothing the server sent reaches a log.
export class ChatCompletionsSummarizer implements Summarizer {
  readonly #fetch: Fetch;
  readonly #config: ChatCompletionsConfig;
  readonly #timeoutMs: number;
  readonly #rules: string;

  // Throws, so the server does not start, for a prompt whose placeholders do not match the limits.
  constructor({ fetch, baseUrl, model, apiKey, prompt, timeoutMs = CHAT_TIMEOUT_MS, limits = SUMMARY_LIMITS }: ChatCompletionsOptions) {
    this.#fetch = fetch;
    this.#config = Object.freeze({ baseUrl, model, apiKey });
    this.#timeoutMs = timeoutMs;
    this.#rules = filledPrompt(prompt, limits);
    Object.freeze(this);
  }

  async summarize(report: ScanReport): Promise<readonly string[]> {
    const outcome = await fetchJson(this.#fetch, `${this.#config.baseUrl}/chat/completions`, this.#requestOf(planFactsOf(report)));
    return outcome.read({
      json: linesOf,
      failed: (failure) => {
        throw new Error(failureMessage(failure));
      },
    });
  }

  // The facts for the model with the rules, asking for the lines as JSON.
  #requestOf(facts: PlanFacts): RequestOptions {
    const { model, apiKey } = this.#config;
    return {
      timeoutMs: this.#timeoutMs,
      method: "POST",
      headers: apiKey ? { authorization: `Bearer ${apiKey}` } : {},
      body: {
        model,
        temperature: TEMPERATURE,
        messages: [
          { role: "system", content: this.#rules },
          { role: "user", content: JSON.stringify(facts) },
        ],
        response_format: { type: "json_schema", json_schema: { name: "plan", strict: true, schema: SCHEMA } },
      },
    };
  }
}

// The lines in a chat completion's body, trimmed; anything but the JSON asked for is refused.
function linesOf(body: unknown): readonly string[] {
  const content = contentOf(body);
  const answer = typeof content === "string" ? parseJson(content) : undefined;
  const lines = isRecord(answer) && Array.isArray(answer.lines) ? answer.lines : undefined;
  if (!lines?.every((line): line is string => typeof line === "string")) {
    throw new Error(NOT_THE_JSON);
  }
  return Object.freeze(lines.map((line) => line.trim()));
}

// The content of the first choice's message.
function contentOf(body: unknown): unknown {
  const [choice] = isRecord(body) && Array.isArray(body.choices) ? body.choices : [];
  return isRecord(choice) && isRecord(choice.message) ? choice.message.content : undefined;
}
