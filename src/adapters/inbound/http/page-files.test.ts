import { describe, test } from "node:test";
import assert from "node:assert/strict";
import Fastify from "fastify";
import { NO_SCAN_HAS_THIS_ID } from "../../../../test/application-fakes.ts";
import { setup } from "../../../../test/application-support.ts";
import { type App, builtPage, INDEX, SCRIPT } from "../../../../test/server-support.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { type BuiltPage, readBuiltPage } from "./built-page.ts";
import { errorAnswers } from "./error-answers.ts";
import { pageFiles } from "./page-files.ts";

// The built page's files, with the error answers that word a path it does not have.
function server(page: BuiltPage | undefined): App {
  const { logger } = setup();
  const app = Fastify();
  errorAnswers(app, logger, gitHubAddressScheme);
  pageFiles(app, page);
  return app;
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

  test("only its built files are served, at their exact paths", async () => {
    const app = server(readBuiltPage(builtPage()));
    for (const url of ["/assets/../package.json", "/assets/missing.js", "/assets/..%2f..%2fpackage.json", `/scans/${NO_SCAN_HAS_THIS_ID}/more`]) {
      const response = await app.inject({ method: "GET", url });
      assert.equal(response.statusCode, 404, url);
      assert.deepEqual(response.json(), { message: "Not found." });
    }
  });
});
