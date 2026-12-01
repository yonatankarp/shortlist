import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { FakeScanRepository, NO_SCAN_HAS_THIS_ID } from "../../../../test/application-fakes.ts";
import { EXAMPLE_ADDRESSES } from "../../../../test/example-addresses.ts";
import { read, scanApi as api, start } from "../../../../test/server-support.ts";
import { errorBody } from "./error-answers.ts";

// A repository that cannot save, as a full disk would make it.
class BrokenScans extends FakeScanRepository {
  override save(): void {
    throw new Error("disk full at /var/secret");
  }
}

describe("an error body", () => {
  test("holds only its message, and cannot be changed", () => {
    const body = errorBody("Not found.");
    assert.deepEqual(body, { message: "Not found." });
    assert.ok(Object.isFrozen(body));
  });
});

describe("Requirement: A scan starts from a public GitHub repository URL", () => {
  test("the URL a refused body is asked for is in the form of the address scheme passed in", async () => {
    const { app } = api({}, EXAMPLE_ADDRESSES);
    const response = await start(app, {});
    assert.equal(response.statusCode, 400);
    assert.deepEqual(response.json(), { message: 'A repository URL is required, at most 2,048 characters: send {"url": "example.com/owner/name"}.' });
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

  test("an unexpected error answers 500 with a generic message and is logged on the server", async () => {
    const { app, logger } = api({ scans: new BrokenScans() });
    const response = await start(app);
    assert.equal(response.statusCode, 500);
    assert.deepEqual(Object.keys(response.json()), ["message"]);
    assert.ok(!response.body.includes("secret"));
    assert.equal(logger.errors.length, 1);
  });
});
