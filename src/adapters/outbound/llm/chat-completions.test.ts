import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { FakeFetch, json, noAnswer, type Route, type SentRequest } from "../../../../test/http-support.ts";
import { finding, v } from "../../../../test/domain-support.ts";
import { AffectedRange } from "../../../domain/finding.ts";
import { prioritize } from "../../../domain/prioritize.ts";
import type { ScanReport } from "../../../domain/scan-report.ts";
import { Severity } from "../../../domain/severity.ts";
import { SUMMARY_LIMITS } from "../../../domain/summary.ts";
import type { SummaryLimits } from "../../../domain/summary-check.ts";
import { npmVersionScheme } from "../npm/version-scheme.ts";
import { ChatCompletionsSummarizer } from "./chat-completions.ts";
import { planFactsOf } from "./plan-facts.ts";
import { filledPrompt, readSummaryPrompt } from "./summary-prompt.ts";
import { Releases } from "../../../domain/change.ts";

const BASE_URL = "https://models.example.com/v1";
const ENDPOINT = `${BASE_URL}/chat/completions`;

// ejs 1.0.0 → 3.1.10, with one advisory whose summary is given.
function ejs(summary = "Template injection in ejs"): ScanReport {
  const ejsFinding = finding({
    name: "ejs",
    id: "GHSA-phwq-j96m-2c2q",
    cveAliases: ["CVE-2022-29078"],
    summary,
    severity: Severity.Critical,
    ranges: [AffectedRange.of({ fixed: v("3.1.10") })],
  });
  return prioritize([ejsFinding], 10, [], npmVersionScheme, Releases.none());
}

const answer = (content: string) => json({ choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }] });
const LINES = ["Today: update [1], which lets an attacker run code on your server.", "It crosses a major version."];

type SummarizerOptions = {
  readonly apiKey?: string;
  readonly timeoutMs?: number;
  readonly limits?: SummaryLimits | undefined;
  readonly prompt?: string;
};

// A summarizer, and the fake model server it asks.
type FakeServed = { readonly fake: FakeFetch; readonly client: ChatCompletionsSummarizer };

// The summary prompt the server reads at startup, unless a test gives its own.
function summarizer(route: Route, { apiKey, timeoutMs, limits, prompt = readSummaryPrompt() }: SummarizerOptions = {}): FakeServed {
  const fake = new FakeFetch({ [ENDPOINT]: route });
  const client = new ChatCompletionsSummarizer({ fetch: fake.fetch, baseUrl: BASE_URL, model: "test-model", apiKey, prompt, timeoutMs, limits });
  return { fake, client };
}

async function sent(report: ScanReport, options: SummarizerOptions = {}): Promise<SentRequest> {
  const { fake, client } = summarizer(() => answer(JSON.stringify({ lines: LINES })), options);
  await client.summarize(report);
  const [request] = fake.sent;
  assert.ok(request);
  return request;
}

// The parts of a sent request body the tests read.
type Message = { readonly role: string; readonly content: string };
type JsonSchemaFormat = { readonly strict: boolean; readonly schema: Record<string, unknown> };
type ResponseFormat = { readonly type: string; readonly json_schema: JsonSchemaFormat };
type Body = {
  readonly model: string;
  readonly temperature: number;
  readonly messages: readonly Message[];
  readonly response_format: ResponseFormat;
};

const facts = (request: SentRequest) => JSON.parse((request.body as Body).messages[1]?.content ?? "");

describe("ChatCompletionsSummarizer", () => {
  test("asks the chat completions API for the plan's lines as strict JSON, with the key as a bearer token", async () => {
    assert.ok(Object.isFrozen(summarizer(() => answer("{}")).client), "the summarizer cannot be changed");
    const request = await sent(ejs(), { apiKey: "sk-secret" });
    assert.equal(request.url, ENDPOINT);
    assert.equal(request.method, "POST");
    assert.equal(request.headers.get("authorization"), "Bearer sk-secret");
    const body = request.body as Body;
    assert.equal(body.model, "test-model");
    assert.equal(body.temperature, 0);
    assert.deepEqual(body.messages.map(({ role }) => role), ["system", "user"]);
    assert.equal(body.response_format.type, "json_schema");
    assert.equal(body.response_format.json_schema.strict, true);
    assert.deepEqual(body.response_format.json_schema.schema.required, ["lines"]);
    assert.equal(body.response_format.json_schema.schema.additionalProperties, false);
  });

  test("the user message is the report's plan facts, as JSON", async () => {
    const report = ejs();
    assert.deepEqual(facts(await sent(report)), JSON.parse(JSON.stringify(planFactsOf(report))));
  });

  test("sends no authorization header without a key", async () => {
    assert.equal((await sent(ejs())).headers.get("authorization"), null);
  });
});

describe("Requirement: A model's plan is plain and short", () => {
  test("the answer's lines are read and trimmed", async () => {
    const { client } = summarizer(() => answer(JSON.stringify({ lines: LINES.map((line) => ` ${line} `) })));
    assert.deepEqual(await client.summarize(ejs()), LINES);
  });

  test("an answer that is not the JSON asked for is refused, and no error repeats what the server sent", async () => {
    const routes: Route[] = [
      () => new Response("upstream secret message", { status: 400 }),
      () => answer("upstream not json"),
      () => answer(JSON.stringify({ summary: "upstream summary" })),
      () => answer(JSON.stringify({ lines: ["upstream line", 7] })),
      () => json({ choices: [] }),
      noAnswer,
    ];
    for (const route of routes) {
      const { client } = summarizer(route, { timeoutMs: 10 });
      const error = await client.summarize(ejs()).then(
        () => undefined,
        (caught: unknown) => caught,
      );
      assert.ok(error instanceof Error, "it rejects");
      assert.ok(!error.message.includes("upstream"), error.message);
    }
  });

  test("each way an answer fails has its own words", async () => {
    const reasonOf = async (route: Route) => {
      const { client } = summarizer(route, { timeoutMs: 10 });
      return client.summarize(ejs()).then(() => "", (caught: unknown) => (caught instanceof Error ? caught.message : ""));
    };
    assert.equal(await reasonOf(() => new Response("no", { status: 400 })), "The model server answered HTTP 400.");
    assert.equal(await reasonOf(noAnswer), "The model server did not answer in time.");
    assert.equal(await reasonOf(() => Promise.reject(new TypeError("fetch failed"))), "The model server could not be reached.");
    assert.equal(await reasonOf(() => answer("not json")), "The model's answer was not the JSON asked for.");
  });
});

describe("the summary prompt", () => {
  // A prompt of a test's own: each limit named once, and one named twice.
  const OWN_PROMPT = "Write lines of at most {maxLineLength} characters and {maxSentences} sentence(s); {maxSentences} is the cap.";

  test("the prompt the server reads at startup is sent with every placeholder filled by the summary's limits", async () => {
    const rules = ((await sent(ejs())).body as Body).messages[0]?.content ?? "";
    assert.equal(rules, filledPrompt(readSummaryPrompt(), SUMMARY_LIMITS));
  });

  test("the summarizer sends the prompt it is given, with each placeholder replaced by its limit", async () => {
    const request = await sent(ejs(), { prompt: OWN_PROMPT, limits: { maxLineLength: 120, maxSentences: 1 } });
    assert.equal((request.body as Body).messages[0]?.content, "Write lines of at most 120 characters and 1 sentence(s); 1 is the cap.");
  });

  test("a prompt whose placeholders do not match the limits is refused when the summarizer is made", () => {
    assert.throws(() => summarizer(() => answer("{}"), { prompt: "Write lines of at most {maxLineLength} characters." }), {
      message: "Placeholders the summary prompt leaves out: {maxSentences}.",
    });
  });
});
