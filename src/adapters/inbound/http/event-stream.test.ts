import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import Fastify from "fastify";
import { ended, FakeLockfileSource, lockfile, NO_SCAN_HAS_THIS_ID, type Setup, setup, until } from "../../../../test/application-support.ts";
import { statesOf } from "../../../../test/http-support.ts";
import { type Api, events, startedId } from "../../../../test/server-support.ts";
import type { LockfileContents } from "../../../domain/lockfile.ts";
import { ScanKind } from "../../../domain/scan.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { errorAnswers } from "./error-answers.ts";
import { eventStream } from "./event-stream.ts";
import { scanRoutes } from "./scan-routes.ts";
import { LISTEN_HOST } from "./server.ts";

// A real socket closes on its own time, so a test of one waits on the clock: polling this often, up to this long.
const SOCKET_POLL_MS = 10;
const SOCKET_CLOSE_MS = 1000;

// The event stream over the wired use cases, with the scan API that starts the scans it follows, and the error
// answers its refusals need.
function api(given: Setup = {}): Api {
  const wired = setup(given);
  const app = Fastify();
  errorAnswers(app, wired.logger, gitHubAddressScheme);
  scanRoutes(app, wired.service, gitHubAddressScheme);
  eventStream(app, wired.service, gitHubAddressScheme);
  return { ...wired, app };
}

describe("Requirement: Progress is streamed as server-sent events", () => {
  test("Scenario: Follow a scan", async () => {
    const pending = Promise.withResolvers<LockfileContents>();
    const { app, scans } = api({ lockfiles: new FakeLockfileSource(() => pending.promise) });
    const id = await startedId(app);
    const stream = events(app, id);
    await until(() => scans.watching === 1);
    pending.resolve(lockfile());
    const response = await stream;
    assert.equal(response.statusCode, 200);
    assert.equal(response.headers["content-type"], "text/event-stream");
    assert.equal(response.headers["cache-control"], "no-cache");
    const states = statesOf(response.body);
    assert.deepEqual(states.slice(0, 2).map(({ status, stepIndex }) => `${status} ${stepIndex}`), ["running 0", "running 1"]);
    assert.equal(states.at(-1)?.status, ScanKind.Completed);
    assert.equal(states.at(-1)?.report?.verdict, "clean");
    assert.equal(scans.watching, 0, "the stream stopped listening when it closed");
  });

  test("Scenario: Already finished", async () => {
    const { app, service, scans } = api();
    const id = await startedId(app);
    await ended(service, id);
    const response = await events(app, id);
    assert.deepEqual(statesOf(response.body).map(({ status }) => status), [ScanKind.Completed]);
    assert.equal(scans.watching, 0);
  });

  test("Scenario: Malformed id", async () => {
    const { app } = api();
    for (const id of ["garbage", NO_SCAN_HAS_THIS_ID]) {
      const response = await events(app, id);
      assert.equal(response.statusCode, 404);
      assert.match(String(response.headers["content-type"]), /^application\/json/);
      assert.deepEqual(response.json(), { message: "No scan has this id." });
    }
  });

  test("a client that disconnects is no longer watched", async () => {
    const { app, scans } = api({ lockfiles: new FakeLockfileSource(() => new Promise(() => {})) });
    const id = await startedId(app);
    const address = await app.listen({ host: LISTEN_HOST, port: 0 });
    try {
      const client = new AbortController();
      const response = await fetch(`${address}/api/scans/${id}/events`, { signal: client.signal });
      const reader = response.body?.getReader();
      assert.ok(reader);
      const first = new TextDecoder().decode((await reader.read()).value);
      assert.match(first, /^data: /);
      assert.equal(scans.watching, 1);
      client.abort();
      for (let waited = 0; scans.watching > 0 && waited < SOCKET_CLOSE_MS; waited += SOCKET_POLL_MS) await sleep(SOCKET_POLL_MS);
      assert.equal(scans.watching, 0);
    } finally {
      await app.close();
    }
  });
});
