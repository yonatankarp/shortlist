import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { brokenBody } from "../../../test/http-support.ts";
import { discard, initOf } from "./http.ts";

describe("initOf", () => {
  test("a body is sent as JSON with its content type, beside the caller's method and headers, given up when the signal aborts", () => {
    const signal = AbortSignal.timeout(5_000);
    const init = initOf({ timeoutMs: 5_000, method: "POST", headers: { accept: "application/json" }, body: { query: ["ms"] } }, signal);
    assert.deepEqual(init, { method: "POST", headers: { accept: "application/json", "content-type": "application/json" }, body: '{"query":["ms"]}', signal });
  });

  test("without a body it is a GET with the caller's headers and no content type", () => {
    const signal = AbortSignal.timeout(5_000);
    assert.deepEqual(initOf({ timeoutMs: 5_000, headers: { accept: "text/plain" } }, signal), { method: "GET", headers: { accept: "text/plain" }, signal });
  });
});

describe("discard", () => {
  test("drops the body unread", async () => {
    const response = new Response("upstream body");
    await discard(response);
    await assert.rejects(response.text(), "nothing is left to read");
  });

  test("an answer without a body, or one whose body breaks off, is dropped without an error", async () => {
    await assert.doesNotReject(discard(new Response(null, { status: 204 })));
    await assert.doesNotReject(discard(brokenBody()));
  });
});
