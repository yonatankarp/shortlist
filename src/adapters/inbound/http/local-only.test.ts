import { describe, test } from "node:test";
import assert from "node:assert/strict";
import Fastify from "fastify";
import { setup } from "../../../../test/application-support.ts";
import { type App, withHost } from "../../../../test/server-support.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { errorAnswers } from "./error-answers.ts";
import { localOnly } from "./local-only.ts";
import { scanRoutes } from "./scan-routes.ts";
import { LISTEN_HOST } from "./server.ts";

// The host guard in front of the scan API, with the error answers that word what the API answers.
function guarded(listenHost: string = LISTEN_HOST): App {
  const { service, logger } = setup();
  const app = Fastify();
  errorAnswers(app, logger, gitHubAddressScheme);
  localOnly(app, listenHost);
  scanRoutes(app, service, gitHubAddressScheme);
  return app;
}

describe("Requirement: Only this machine's own host names are answered", () => {
  test("Scenario: This machine", async () => {
    for (const host of ["127.0.0.1:{port}", "localhost:{port}", "[::1]:{port}", "LOCALHOST:{port}"]) {
      assert.deepEqual(await withHost(guarded(), host), { status: 404, body: { message: "No scan has this id." } }, host);
    }
  });

  test("Scenario: Another host name, as DNS rebinding sends", async () => {
    for (const host of ["evil.example:{port}", "127.0.0.1.evil.example:{port}", "127.0.0.1:1", "localhost", "127.0.0.1"]) {
      const { status, body } = await withHost(guarded(), host);
      assert.equal(status, 403, host);
      assert.deepEqual(Object.keys(body), ["message"]);
    }
  });

  test("the host the guard is given is the one it answers, and the one its refusal names", async () => {
    const otherHost = "127.0.0.2";
    assert.deepEqual(await withHost(guarded(otherHost), `${otherHost}:{port}`), { status: 404, body: { message: "No scan has this id." } });
    const refused = { status: 403, body: { message: "This server answers only requests addressed to 127.0.0.2 or localhost." } };
    assert.deepEqual(await withHost(guarded(otherHost), "127.0.0.1:{port}"), refused);
  });
});
