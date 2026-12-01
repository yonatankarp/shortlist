import { describe, test } from "node:test";
import assert from "node:assert/strict";
import Fastify from "fastify";
import { ended, FakeAdvisorySource, FakeLockfileSource, type Setup, setup, until } from "../../../../test/application-support.ts";
import { type Api, read, start, startedId } from "../../../../test/server-support.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { NoLockfileFailure } from "../../../domain/failure.ts";
import { ScanKind, ScanStep } from "../../../domain/scan.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { errorAnswers } from "./error-answers.ts";
import { scanRoutes } from "./scan-routes.ts";

// The scan API over the wired use cases, with the error answers its refusals need.
function api(given: Setup = {}): Api {
  const wired = setup(given);
  const app = Fastify();
  errorAnswers(app, wired.logger, gitHubAddressScheme);
  scanRoutes(app, wired.service, gitHubAddressScheme);
  return { ...wired, app };
}

const noLockfile = () => Promise.reject(new ScanFailure(NoLockfileFailure.of()));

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
