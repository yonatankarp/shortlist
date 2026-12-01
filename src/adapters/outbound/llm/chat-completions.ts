import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Summarizer } from "../../../application/ports.ts";
import { type AnyChange, type ChangeKind, Difficulty, type Group } from "../../../domain/change.ts";
import { type AnyPlanLine, type BlockedLine, type NeedsWorkLine, PlanLineKind, planOf, type TodayLine } from "../../../domain/plan.ts";
import type { RemediationAction } from "../../../domain/remediation-action.ts";
import type { ScanReport } from "../../../domain/scan-report.ts";
import type { Severity } from "../../../domain/severity.ts";
import { type MarkedChange, markedChanges } from "../../../domain/marked-changes.ts";
import { SUMMARY_LIMITS } from "../../../domain/summary.ts";
import type { SummaryLimits } from "../../../domain/summary-check.ts";
import { unreachable } from "../../../domain/unreachable.ts";
import { type AnyHttpFailure, type Fetch, fetchJson, HttpOutcomeKind, type RequestOptions } from "../http.ts";
import { isRecord, parseJson } from "../json.ts";
import { printable } from "../printable.ts";

// The default of the limit config.ts reads from LLM_TIMEOUT_MS. The first request may wait while a local server loads
// the model.
export const CHAT_TIMEOUT_MS = 30_000;
const DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1"; // the usual address of a local model server
const MAX_SUMMARY_LENGTH = 300; // an advisory's summary is untrusted text: enough to describe it, too little to steer
const MAX_ACTIONS = 10; // per list, so a large report stays a small request
const TEMPERATURE = 0; // the same facts give the same lines
const LOOPBACK: readonly string[] = Object.freeze(["localhost", "127.0.0.1", "[::1]"]);

export type ChatCompletionsConfig = {
  readonly baseUrl: string;
  readonly model: string;
  readonly apiKey: string | undefined;
};

const isWebUrl = (url: URL | null): url is URL => url?.protocol === "http:" || url?.protocol === "https:";
// Plain HTTP to another machine.
const crossesInPlainText = ({ protocol, hostname }: URL): boolean => protocol === "http:" && !LOOPBACK.includes(hostname);

// The base URL and key, as the checks read them.
type ConfigCheck = { readonly url: URL | null; readonly apiKey: string | undefined };

type ConfigRule = { readonly breaks: (check: ConfigCheck) => boolean; readonly message: string };

// What stops the server from starting, checked in this order; the first that breaks is the error.
const CONFIG_RULES: readonly ConfigRule[] = Object.freeze([
  { breaks: ({ url }) => !isWebUrl(url), message: "LLM_BASE_URL must be an http or https URL." },
  {
    breaks: ({ url, apiKey }) => apiKey !== undefined && isWebUrl(url) && crossesInPlainText(url),
    message: "LLM_API_KEY would be sent over plain HTTP. Use an https LLM_BASE_URL, or a server on this machine.",
  },
]);

// The model from LLM_BASE_URL, LLM_MODEL and LLM_API_KEY; none without LLM_MODEL. Throws, so the server does not
// start, for a base URL that is not http or https, or a key that would cross the network in plain text.
export function chatCompletionsConfig(
  env: Readonly<Record<string, string | undefined>>,
): ChatCompletionsConfig | undefined {
  const model = env.LLM_MODEL;
  if (!model) return undefined;
  const baseUrl = (env.LLM_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const apiKey = env.LLM_API_KEY || undefined;
  const broken = CONFIG_RULES.find(({ breaks }) => breaks({ url: URL.parse(baseUrl), apiKey }));
  if (broken) throw new Error(broken.message);
  return Object.freeze({ baseUrl, model, apiKey });
}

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
function filledPrompt(prompt: string, limits: SummaryLimits): string {
  const fills = fillsOf(limits);
  const check: PromptCheck = { named: placeholdersIn(prompt), known: new Set(fills.keys()) };
  for (const { offending, message } of PROMPT_RULES) {
    const placeholders = offending(check);
    if (placeholders.size > 0) throw new Error(`${message} ${[...placeholders].join(", ")}.`);
  }
  return prompt.replace(PLACEHOLDER, (placeholder) => fills.get(placeholder) ?? placeholder);
}

const SCHEMA = Object.freeze({
  type: "object",
  properties: Object.freeze({ lines: Object.freeze({ type: "array", items: Object.freeze({ type: "string" }) }) }),
  required: Object.freeze(["lines"]),
  additionalProperties: false,
});

// An advisory as the model reads it: its own words cleaned and capped.
type AdvisoryFacts = { readonly id: string; readonly severity: Severity; readonly summary: string };

// What the rules decided about an action.
type ActionFacts = {
  readonly from: string;
  readonly to: string | undefined;
  readonly direct: boolean;
  readonly developmentOnly: boolean;
  readonly severity: Severity;
  readonly exploited: boolean;
  readonly advisories: readonly AdvisoryFacts[];
};

// A change: its marker, how hard it is, and the actions it fixes.
type ChangeFacts = {
  readonly change: ChangeKind;
  readonly marker: string | undefined; // none for a refresh, which changes no one package
  readonly from: string | undefined;
  readonly to: string | undefined;
  readonly difficulty: string;
  readonly group: Group;
  readonly fixes: readonly ActionFacts[];
};

type LinesWithChanges = TodayLine | NeedsWorkLine;
type LinesOfCounts = Exclude<AnyPlanLine, LinesWithChanges | BlockedLine>;

// What the model is sent: the plan's facts, one per line, in order.
type PlanFacts = { readonly plan: readonly LineFacts[] };

// A line of the plan as facts: its changes in full, its counts as they are.
type LineFacts = LinesOfCounts | ChangesLineFacts | BlockedLineFacts;

// Today or Needs work: the changes it names.
type ChangesLineFacts = { readonly kind: LinesWithChanges["kind"]; readonly changes: readonly ChangeFacts[] };

// Blocked: the changes with no fix yet, and the overrides.
type BlockedLineFacts = {
  readonly kind: BlockedLine["kind"];
  readonly noFix: readonly ChangeFacts[];
  readonly overrides: readonly ChangeFacts[];
};

// Only what the rules decided about an action, and each advisory's own words cleaned and capped. Never the
// repository or its code, and no package name: the model names a package by its change's marker.
function facts(action: RemediationAction): ActionFacts {
  return {
    from: action.from.value,
    to: action.to?.value,
    direct: action.direct,
    developmentOnly: action.dev,
    severity: action.severity,
    exploited: action.exploited,
    advisories: action.advisories.map(({ id, severity, summary }) => ({
      id,
      severity,
      summary: printable(summary).slice(0, MAX_SUMMARY_LENGTH),
    })),
  };
}

// The model reads each difficulty in words.
const DIFFICULTY_WORDS: Readonly<Record<Difficulty, string>> = Object.freeze({
  [Difficulty.Remove]: "remove",
  [Difficulty.DropIn]: "drop-in",
  [Difficulty.CodeChanges]: "may need code changes",
  [Difficulty.NoFix]: "no fix yet",
});

function changeFacts(change: AnyChange, marked: readonly MarkedChange[]): ChangeFacts {
  const { kind, from, to, difficulty, group, items } = change;
  return {
    change: kind,
    marker: marked.find((each) => each.change === change)?.marker,
    from: from?.value,
    to: to?.value,
    difficulty: DIFFICULTY_WORDS[difficulty],
    group,
    fixes: items.map(({ action }) => facts(action)),
  };
}

const changesOf = (changes: readonly AnyChange[], marked: readonly MarkedChange[]): readonly ChangeFacts[] =>
  changes.map((change) => changeFacts(change, marked));

// A plan line in the facts the model reads. How a line is sent is this adapter's own format, so it switches over every
// kind, as Kotlin's `when` over a sealed class does.
function lineFacts(line: AnyPlanLine, marked: readonly MarkedChange[]): LineFacts {
  switch (line.kind) {
    case PlanLineKind.Clean:
    case PlanLineKind.Waiting:
    case PlanLineKind.QuickWins:
    case PlanLineKind.Risk:
      return line;
    case PlanLineKind.Today:
    case PlanLineKind.NeedsWork:
      return { kind: line.kind, changes: changesOf(line.changes.slice(0, MAX_ACTIONS), marked) };
    case PlanLineKind.Blocked:
      return { kind: line.kind, noFix: changesOf(line.noFix, marked), overrides: changesOf(line.overrides, marked) };
    default:
      return unreachable(line);
  }
}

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
    const marked = markedChanges(report);
    const facts: PlanFacts = { plan: planOf(report).map((line) => lineFacts(line, marked)) };
    const outcome = await fetchJson(this.#fetch, `${this.#config.baseUrl}/chat/completions`, this.#requestOf(facts));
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
