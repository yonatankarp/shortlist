import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { ended, FIRST_ID, NO_SCAN_HAS_THIS_ID, type Setup, setup } from "../../../../test/application-support.ts";
import { EXAMPLE_ADDRESSES } from "../../../../test/domain-support.ts";
import { statesOf } from "../../../../test/http-support.ts";
import { type Api, builtPage, events, EXPRESS_URL, read, start, withHost } from "../../../../test/server-support.ts";
import type { RepoAddressScheme } from "../../../domain/repo-ref.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { type BuiltPage, readBuiltPage } from "./built-page.ts";
import { buildServer } from "./server.ts";

const URL_REQUIRED = 'A repository URL is required, at most 2,048 characters: send {"url": "https://github.com/owner/name"}.';

// Every part, on the one instance buildServer makes.
function api(given: Setup = {}, addresses: RepoAddressScheme = gitHubAddressScheme, page?: BuiltPage): Api {
  const wired = setup(given);
  return { ...wired, app: buildServer({ service: wired.service, logger: wired.logger, addresses, page }) };
}

describe("Requirement: A scan starts from a public GitHub repository URL", () => {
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

  test("a body without exactly a url is refused, and starts no scan", async () => {
    const { app, service } = api();
    for (const payload of [{}, { url: EXPRESS_URL, extra: true }, { repositoryUrl: EXPRESS_URL }]) {
      const response = await start(app, payload);
      assert.equal(response.statusCode, 400, JSON.stringify(payload));
      assert.deepEqual(response.json(), { message: URL_REQUIRED });
    }
    assert.throws(() => service.get(FIRST_ID), "no scan was started");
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

describe("Requirement: Every error answers with a message", () => {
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
});

describe("the server", () => {
  test("with no page, only the API is served", async () => {
    const { app } = api();
    for (const url of ["/", `/scans/${NO_SCAN_HAS_THIS_ID}`]) assert.equal((await app.inject({ method: "GET", url })).statusCode, 404, url);
    const started = await app.inject({ method: "POST", url: "/api/scans", payload: { url: "https://github.com/expressjs/express" } });
    assert.equal(started.statusCode, 202);
  });

  test("the host guard and the error answers cover the routes of every other part, and paths none of them has", async () => {
    const served = () => api({}, gitHubAddressScheme, readBuiltPage(builtPage())).app;
    const refused = { status: 403, body: { message: "This server answers only requests addressed to 127.0.0.1 or localhost." } };
    for (const path of ["/", "/assets/index-abc.js", `/api/scans/${NO_SCAN_HAS_THIS_ID}`, `/api/scans/${NO_SCAN_HAS_THIS_ID}/events`, "/nothing-here"]) {
      assert.deepEqual(await withHost(served(), "evil.example:{port}", path), refused, path);
    }
    const noScan = { status: 404, body: { message: "No scan has this id." } };
    assert.deepEqual(await withHost(served(), "localhost:{port}", `/api/scans/${NO_SCAN_HAS_THIS_ID}/events`), noScan);
    assert.deepEqual(await withHost(served(), "localhost:{port}", "/nothing-here"), { status: 404, body: { message: "Not found." } });
  });
});
