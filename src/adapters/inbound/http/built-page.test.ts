import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FastifyInstance } from "fastify";
import { NO_SCAN_HAS_THIS_ID, setup } from "../../../../test/application-support.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { type BuiltPage, readBuiltPage } from "./built-page.ts";
import { buildServer } from "./server.ts";

const INDEX = "<!doctype html><title>Shortlist</title>";
const SCRIPT = "console.log('page');";

// A build folder as `vite build` leaves it, in a temporary directory.
function builtPage(): string {
  const dir = mkdtempSync(join(tmpdir(), "built-page-"));
  mkdirSync(join(dir, "assets"));
  writeFileSync(join(dir, "index.html"), INDEX);
  writeFileSync(join(dir, "assets", "index-abc.js"), SCRIPT);
  return dir;
}

function server(page: BuiltPage | undefined): FastifyInstance {
  const { service, logger } = setup();
  return buildServer({ service, logger, page, addresses: gitHubAddressScheme });
}

describe("the built page", () => {
  test("is served at each of its own addresses, and its hashed assets are kept for good", async () => {
    const app = server(readBuiltPage(builtPage()));
    for (const url of ["/", `/scans/${NO_SCAN_HAS_THIS_ID}`]) {
      const page = await app.inject({ method: "GET", url });
      assert.equal(page.statusCode, 200, url);
      assert.equal(page.headers["content-type"], "text/html; charset=utf-8");
      assert.equal(page.body, INDEX);
      assert.equal(page.headers["content-security-policy"], "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", url);
      assert.equal(page.headers["cache-control"], "no-cache");
    }
    const script = await app.inject({ method: "GET", url: "/assets/index-abc.js" });
    assert.equal(script.statusCode, 200);
    assert.equal(script.headers["content-type"], "text/javascript; charset=utf-8");
    assert.equal(script.body, SCRIPT);
    assert.match(String(script.headers["cache-control"]), /immutable/);
  });

  test("cannot be changed once read", () => {
    const page = readBuiltPage(builtPage());
    assert.ok(page);
    assert.ok([...page.values()].every((file) => Object.isFrozen(file)), "every built file is frozen");
  });

  test("only its built files are served, at their exact paths", async () => {
    const app = server(readBuiltPage(builtPage()));
    for (const url of ["/assets/../package.json", "/assets/missing.js", "/assets/..%2f..%2fpackage.json", `/scans/${NO_SCAN_HAS_THIS_ID}/more`]) {
      const response = await app.inject({ method: "GET", url });
      assert.equal(response.statusCode, 404, url);
      assert.deepEqual(response.json(), { message: "Not found." });
    }
  });

  test("with no build, only the API is served", async () => {
    assert.equal(readBuiltPage(mkdtempSync(join(tmpdir(), "no-build-"))), undefined);
    assert.equal(readBuiltPage(join(tmpdir(), "no-such-folder-for-this-page")), undefined);
    const app = server(undefined);
    for (const url of ["/", `/scans/${NO_SCAN_HAS_THIS_ID}`]) assert.equal((await app.inject({ method: "GET", url })).statusCode, 404, url);
    const started = await app.inject({ method: "POST", url: "/api/scans", payload: { url: "https://github.com/expressjs/express" } });
    assert.equal(started.statusCode, 202);
  });
});
