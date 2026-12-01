import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { brokenBody, FakeFetch, json, noAnswer, type Route } from "../../../test/http-support.ts";
import type { RequestOptions } from "./http.ts";
import { type AnyHttpOutcome, fetchJson, HttpOutcomeKind } from "./http-outcome.ts";

const URL = "https://source.example/data";

const fakeOf = (route: Route) => new FakeFetch({ [URL]: route });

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
