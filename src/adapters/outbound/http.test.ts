import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";
import { FakeFetch, json, noAnswer, type Route } from "../../../test/http-support.ts";
import { ScanFailure } from "../../application/scan-failure.ts";
import { DataSource, FailureKind } from "../../domain/failure.ts";
import { type AnyHttpOutcome, fetchJson, HttpOutcomeKind, getJson, readJson, readText, type RequestOptions, send, type SendOptions, unexpected } from "./http.ts";

const URL = "https://source.example/data";
const TOKEN = "test-token-not-real";
const SOURCE = DataSource.LockfileHost;
const OPTIONS: SendOptions = { source: SOURCE, timeoutMs: 5_000 };

const fakeOf = (route: Route) => new FakeFetch({ [URL]: route });

const isUnavailable = (error: unknown) =>
  error instanceof ScanFailure &&
  error.failure.kind === FailureKind.SourceUnavailable &&
  Object.getOwnPropertyDescriptor(error.failure, "source")?.value === SOURCE;

// A body whose stream fails as soon as it is read, as a connection reset mid-body does.
const brokenBody = () => new Response(new ReadableStream({ start: (controller) => controller.error(new Error("reset")) }));

describe("http", () => {
  test("send returns an answer below a server error as it came, ok or not, for the caller to read", async () => {
    for (const status of [200, 404, 499]) {
      const response = await send(fakeOf(() => new Response(`answer ${status}`, { status })).fetch, URL, OPTIONS);
      assert.equal(response.status, status);
      assert.equal(await response.text(), `answer ${status}`);
    }
  });

  test("send sends a body as JSON with its content type, keeps the caller's method and headers, and attaches a signal", async () => {
    const fake = fakeOf(() => json({}));
    await send(fake.fetch, URL, { ...OPTIONS, method: "POST", headers: { accept: "application/json" }, body: { query: ["ms"] } });
    await send(fake.fetch, URL, { ...OPTIONS, headers: { accept: "text/plain" } });
    const [withBody, withoutBody] = fake.sent;
    assert.equal(withBody?.method, "POST");
    assert.deepEqual(withBody?.body, { query: ["ms"] });
    assert.equal(withBody?.headers.get("content-type"), "application/json");
    assert.equal(withBody?.headers.get("accept"), "application/json");
    assert.ok(withBody?.signal);
    assert.equal(withoutBody?.headers.get("content-type"), null, "no content type without a body");
    assert.equal(withoutBody?.headers.get("accept"), "text/plain");
  });

  test("send gives up after the timeout, and the source is unavailable", async () => {
    await assert.rejects(send(fakeOf(noAnswer).fetch, URL, { ...OPTIONS, timeoutMs: 20 }), isUnavailable);
  });

  test("a network error is the source being unavailable", async () => {
    await assert.rejects(send(fakeOf(() => Promise.reject(new TypeError("fetch failed"))).fetch, URL, OPTIONS), isUnavailable);
  });

  test("a server error is the source being unavailable", async () => {
    for (const status of [500, 503]) {
      await assert.rejects(send(fakeOf(() => new Response("oops", { status })).fetch, URL, OPTIONS), isUnavailable);
    }
  });

  test("getJson returns the JSON an ok answer holds", async () => {
    assert.deepEqual(await getJson(fakeOf(() => json({ name: "ms" })).fetch, URL, OPTIONS), { name: "ms" });
  });

  test("readJson treats an answer that is not ok as the source being unavailable", async () => {
    for (const status of [404, 429]) {
      await assert.rejects(readJson(json({ message: "no" }, status), SOURCE), isUnavailable);
    }
  });

  test("readJson and getJson reject a body that is not JSON as the source being unavailable", async () => {
    const notJson = () => new Response("<html>not json</html>", { status: 200 });
    await assert.rejects(readJson(notJson(), SOURCE), isUnavailable);
    await assert.rejects(getJson(fakeOf(notJson).fetch, URL, OPTIONS), isUnavailable);
  });

  test("a body that breaks off while it is read is the source being unavailable", async () => {
    await assert.rejects(readText(brokenBody(), SOURCE), isUnavailable);
    await assert.rejects(readJson(brokenBody(), SOURCE), isUnavailable);
  });

  test("no error repeats the upstream body or the token", async () => {
    const leak = `Internal error for token ${TOKEN}\n    at Object.handler (/srv/app/server.js:12:5)`;
    const errors = [
      await send(fakeOf(() => Promise.reject(new TypeError(leak))).fetch, URL, OPTIONS).catch((caught: unknown) => caught),
      await send(fakeOf(() => new Response(leak, { status: 500 })).fetch, URL, OPTIONS).catch((caught: unknown) => caught),
      await unexpected(new Response(leak, { status: 401 }), SOURCE),
    ];
    for (const error of errors) {
      assert.ok(error instanceof Error);
      const everything = inspect(error, { depth: Infinity });
      assert.doesNotMatch(everything, new RegExp(TOKEN));
      assert.doesNotMatch(everything, /server\.js/);
    }
    assert.match(String(errors[2]), /401/, "an unexpected answer still names its status");
  });
});

const REQUEST: RequestOptions = { timeoutMs: 5_000 };

// What an outcome holds: its JSON, or the kind of failure, with a refusal's status.
type Held = { readonly body?: unknown; readonly failed?: HttpOutcomeKind; readonly status?: number };

const heldBy = (outcome: AnyHttpOutcome): Held =>
  outcome.read<Held>({ json: (body) => ({ body }), failed: (failure) => ({ failed: failure.kind, ...("status" in failure ? { status: failure.status } : {}) }) });

describe("fetchJson", () => {
  test("gives the JSON of an ok answer, and sends the caller's method, headers and body as JSON", async () => {
    const fake = fakeOf(() => json({ name: "ms" }));
    const outcome = await fetchJson(fake.fetch, URL, { ...REQUEST, method: "POST", headers: { accept: "application/json" }, body: { q: 1 } });
    assert.deepEqual(heldBy(outcome), { body: { name: "ms" } });
    assert.equal(outcome.kind, HttpOutcomeKind.Json);
    assert.equal(fake.sent[0]?.method, "POST");
    assert.deepEqual(fake.sent[0]?.body, { q: 1 });
    assert.equal(fake.sent[0]?.headers.get("accept"), "application/json");
    assert.ok(Object.isFrozen(outcome));
  });

  test("an answer that is not ok is refused with its status, a server error included", async () => {
    for (const status of [404, 429, 503]) {
      assert.deepEqual(heldBy(await fetchJson(fakeOf(() => new Response("no", { status })).fetch, URL, REQUEST)), { failed: HttpOutcomeKind.Refused, status });
    }
  });

  test("no answer within the timeout has timed out, and a network error is unreachable", async () => {
    assert.deepEqual(heldBy(await fetchJson(fakeOf(noAnswer).fetch, URL, { timeoutMs: 20 })), { failed: HttpOutcomeKind.TimedOut });
    assert.deepEqual(heldBy(await fetchJson(fakeOf(() => Promise.reject(new TypeError("fetch failed"))).fetch, URL, REQUEST)), { failed: HttpOutcomeKind.Unreachable });
  });

  test("a body still being read when the timeout aborts it has timed out", async () => {
    const slowBody: Route = ({ signal }) =>
      new Response(new ReadableStream({ start: (controller) => signal?.addEventListener("abort", () => controller.error(signal.reason), { once: true }) }));
    assert.deepEqual(heldBy(await fetchJson(fakeOf(slowBody).fetch, URL, { timeoutMs: 20 })), { failed: HttpOutcomeKind.TimedOut });
  });

  test("a body that is not JSON, or breaks off while it is read, is unreadable", async () => {
    for (const route of [() => new Response("<html>not json</html>"), brokenBody]) {
      assert.deepEqual(heldBy(await fetchJson(fakeOf(route).fetch, URL, REQUEST)), { failed: HttpOutcomeKind.Unreadable });
    }
  });
});
