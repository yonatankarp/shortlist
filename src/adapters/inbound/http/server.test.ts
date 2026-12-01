import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { request } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";
import type { FastifyInstance } from "fastify";
import {
  ended,
  FakeAdvisorySource,
  FakeLockfileSource,
  FakeScanRepository,
  FIRST_ID,
  type Harness,
  lockfile,
  NO_SCAN_HAS_THIS_ID,
  type Setup,
  setup,
  until,
} from "../../../../test/application-support.ts";
import { EXAMPLE_ADDRESSES } from "../../../../test/domain-support.ts";
import { statesOf } from "../../../../test/http-support.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { NoLockfileFailure } from "../../../domain/failure.ts";
import type { LockfileContents } from "../../../domain/lockfile.ts";
import type { RepoAddressScheme } from "../../../domain/repo-ref.ts";
import { ScanKind, ScanStep } from "../../../domain/scan.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { buildServer, LISTEN_HOST } from "./server.ts";

const EXPRESS_URL = "https://github.com/expressjs/express";
const URL_REQUIRED = 'A repository URL is required, at most 2,048 characters: send {"url": "https://github.com/owner/name"}.';

// A real socket closes on its own time, so a test of one waits on the clock: polling this often, up to this long.
const SOCKET_POLL_MS = 10;
const SOCKET_CLOSE_MS = 1000;

// The routes over the wired use cases.
type Api = Harness & { readonly app: App };
type App = FastifyInstance;

function api(given: Setup = {}, addresses: RepoAddressScheme = gitHubAddressScheme): Api {
  const wired = setup(given);
  return { ...wired, app: buildServer({ service: wired.service, logger: wired.logger, addresses }) };
}

const start = (app: App, payload: object = { url: EXPRESS_URL }) => app.inject({ method: "POST", url: "/api/scans", payload });
const read = (app: App, id: string) => app.inject({ method: "GET", url: `/api/scans/${id}` });
const events = (app: App, id: string) => app.inject({ method: "GET", url: `/api/scans/${id}/events` });

const noLockfile = () => Promise.reject(new ScanFailure(NoLockfileFailure.of()));

// A repository that cannot save, as a full disk would make it.
class BrokenScans extends FakeScanRepository {
  override save(): void {
    throw new Error("disk full at /var/secret");
  }
}

async function startedId(app: App): Promise<string> {
  return (await start(app)).json().id;
}

describe("Requirement: A scan starts from a public GitHub repository URL", () => {
  test("Scenario: Scan accepted", async () => {
    const { app } = api();
    const response = await start(app);
    assert.equal(response.statusCode, 202);
    const body = response.json();
    assert.ok([ScanKind.Queued, ScanKind.Running].includes(body.status));
    assert.deepEqual(body.repo, { owner: "expressjs", name: "express", url: "github.com/expressjs/express" });
    assert.equal(response.headers.location, `/api/scans/${body.id}`);
  });

  test("a URL is read, and every answer names the repository, by the address scheme passed in", async () => {
    const { app, service } = api({}, EXAMPLE_ADDRESSES);
    assert.equal((await start(app)).statusCode, 400, "that scheme refuses a github.com URL");
    const started = await start(app, { url: "example.com/acme/shop" });
    assert.equal(started.statusCode, 202);
    const { id } = started.json();
    await ended(service, id);
    const answers = [started.json(), (await read(app, id)).json(), ...statesOf((await events(app, id)).body)];
    for (const answer of answers) assert.equal(answer.repo.url, "example.com/acme/shop");
  });

  test("Scenario: Not a repository", async () => {
    const { app } = api();
    const response = await start(app, { url: "https://github.com/expressjs" });
    assert.equal(response.statusCode, 400);
    assert.match(response.json().message, /^Link to the repository itself/);
    assert.deepEqual(Object.keys(response.json()), ["message"]);
  });

  test("Scenario: Credentials in the URL", async () => {
    const { app } = api();
    const response = await start(app, { url: "https://user:token@github.com/expressjs/express" });
    assert.equal(response.statusCode, 400);
    for (const part of ["user", "token", "github.com", "expressjs"]) assert.ok(!response.body.toLowerCase().includes(part), part);
  });

  test("a body without exactly a url is refused, and starts no scan", async () => {
    const { app, service } = api();
    for (const payload of [{}, { url: EXPRESS_URL, extra: true }, { repositoryUrl: EXPRESS_URL }]) {
      const response = await start(app, payload);
      assert.equal(response.statusCode, 400, JSON.stringify(payload));
      assert.deepEqual(response.json(), { message: URL_REQUIRED });
    }
    assert.throws(() => service.get(FIRST_ID), "no scan was started");
  });

  test("the URL a refused body is asked for is in the form of the address scheme passed in", async () => {
    const { app } = api({}, EXAMPLE_ADDRESSES);
    const response = await start(app, {});
    assert.equal(response.statusCode, 400);
    assert.deepEqual(response.json(), { message: 'A repository URL is required, at most 2,048 characters: send {"url": "example.com/owner/name"}.' });
  });

  test("a URL that is not a string, or too long, is not a repository URL either", async () => {
    const { app } = api();
    for (const url of [123, `${EXPRESS_URL}/${"a".repeat(2048)}`]) {
      const response = await start(app, { url });
      assert.equal(response.statusCode, 400);
      assert.deepEqual(response.json(), { message: URL_REQUIRED });
    }
  });
});

describe("Requirement: A repository's unfinished scan is reused", () => {
  test("Scenario: Started again while unfinished", async () => {
    const { app } = api({ lockfiles: new FakeLockfileSource(() => new Promise(() => {})) });
    const first = await start(app);
    const again = await start(app);
    assert.deepEqual([first.statusCode, again.statusCode], [202, 200]);
    assert.equal(again.headers.location, first.headers.location);
    assert.deepEqual(again.json(), (await read(app, first.json().id)).json(), "the scan as it stands, as for a new one");
  });

  test("Scenario: Earlier scan ended", async () => {
    const { app, service } = api();
    const first = await start(app);
    await ended(service, first.json().id);
    const again = await start(app);
    assert.equal(again.statusCode, 202);
    assert.notEqual(again.json().id, first.json().id);
    assert.equal(again.headers.location, `/api/scans/${again.json().id}`);
  });
});

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("Scenario: Running", async () => {
    const { app, service } = api({ advisories: new FakeAdvisorySource(() => new Promise(() => {})) });
    const id = await startedId(app);
    await until(() => {
      const scan = service.get(id);
      return scan.kind === ScanKind.Running && scan.step === ScanStep.LookingUpAdvisories;
    });
    const response = await read(app, id);
    assert.equal(response.statusCode, 200);
    const body = response.json();
    assert.equal(body.status, ScanKind.Running);
    assert.equal(body.steps[body.stepIndex].label, "Looking up advisories");
    assert.ok(!("report" in body));
  });

  test("a completed scan returns its report", async () => {
    const { app, service } = api();
    const id = await startedId(app);
    await ended(service, id);
    const body = (await read(app, id)).json();
    assert.equal(body.status, ScanKind.Completed);
    assert.equal(body.report.verdict, "clean");
    assert.equal(body.report.headline, "No known issues in 0 packages checked");
  });

  test("Scenario: No npm lockfile", async () => {
    const { app, service } = api({ lockfiles: new FakeLockfileSource(noLockfile) });
    const id = await startedId(app);
    await ended(service, id);
    const body = (await read(app, id)).json();
    assert.equal(body.status, ScanKind.Failed);
    assert.match(body.reason, /^No package-lock\.json at the repository root\. Only npm's package-lock\.json is read/);
    assert.ok(!("report" in body));
  });
});

describe("Requirement: Every error answers with a message", () => {
  test("Scenario: Malformed scan id", async () => {
    const { app } = api();
    const unknown = await read(app, NO_SCAN_HAS_THIS_ID);
    const malformed = await read(app, "garbage");
    for (const response of [unknown, malformed]) {
      assert.equal(response.statusCode, 404);
      assert.deepEqual(response.json(), { message: "No scan has this id." });
    }
  });

  test("Scenario: Unknown route", async () => {
    const { app } = api();
    const response = await app.inject({ method: "GET", url: "/api/nothing-here" });
    assert.equal(response.statusCode, 404);
    assert.deepEqual(Object.keys(response.json()), ["message"]);
    assert.ok(!response.body.includes("nothing-here"));
  });

  test("a body Fastify cannot take keeps its 4xx status, with our message instead of Fastify's", async () => {
    const { app } = api();
    const tooLarge = await start(app, { url: "a".repeat(10_000) });
    const notJson = await app.inject({ method: "POST", url: "/api/scans", headers: { "content-type": "application/json" }, payload: "{bad" });
    const otherType = await app.inject({ method: "POST", url: "/api/scans", headers: { "content-type": "application/xml" }, payload: "<a/>" });
    assert.deepEqual([tooLarge.statusCode, notJson.statusCode, otherType.statusCode], [413, 400, 415]);
    for (const response of [tooLarge, notJson, otherType]) {
      assert.deepEqual(Object.keys(response.json()), ["message"]);
      assert.ok(!/content-type|Fastify|FST_/i.test(response.body), response.body);
    }
  });

  test("an unexpected error answers 500 with a generic message and is logged on the server", async () => {
    const { app, logger } = api({ scans: new BrokenScans() });
    const response = await start(app);
    assert.equal(response.statusCode, 500);
    assert.deepEqual(Object.keys(response.json()), ["message"]);
    assert.ok(!response.body.includes("secret"));
    assert.equal(logger.errors.length, 1);
  });
});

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

// What a listening server answered: its status and its JSON body.
type HostAnswer = { readonly status: number; readonly body: Readonly<Record<string, unknown>> };

// A GET to a listening server with the Host header given; {port} is the port it listens on.
async function withHost(host: string): Promise<HostAnswer> {
  const { app } = api();
  const { port } = new URL(await app.listen({ host: LISTEN_HOST, port: 0 }));
  try {
    return await new Promise((resolve, reject) => {
      const sent = request({ host: LISTEN_HOST, port, path: `/api/scans/${NO_SCAN_HAS_THIS_ID}`, headers: { host: host.replace("{port}", port) } }, (response) => {
        let text = "";
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () => resolve({ status: response.statusCode ?? 0, body: JSON.parse(text) }));
      });
      sent.on("error", reject);
      sent.end();
    });
  } finally {
    await app.close();
  }
}

describe("Requirement: Only this machine's own host names are answered", () => {
  test("Scenario: This machine", async () => {
    for (const host of ["127.0.0.1:{port}", "localhost:{port}", "[::1]:{port}", "LOCALHOST:{port}"]) {
      assert.deepEqual(await withHost(host), { status: 404, body: { message: "No scan has this id." } }, host);
    }
  });

  test("Scenario: Another host name, as DNS rebinding sends", async () => {
    for (const host of ["evil.example:{port}", "127.0.0.1.evil.example:{port}", "127.0.0.1:1", "localhost", "127.0.0.1"]) {
      const { status, body } = await withHost(host);
      assert.equal(status, 403, host);
      assert.deepEqual(Object.keys(body), ["message"]);
    }
  });
});
