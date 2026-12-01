import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { builtPage } from "../../../../test/server-support.ts";
import { readBuiltPage } from "./built-page.ts";

describe("the built page", () => {
  test("cannot be changed once read", () => {
    const page = readBuiltPage(builtPage());
    assert.ok(page);
    assert.ok([...page.values()].every((file) => Object.isFrozen(file)), "every built file is frozen");
  });

  test("with no build, there is no page", () => {
    assert.equal(readBuiltPage(mkdtempSync(join(tmpdir(), "no-build-"))), undefined);
    assert.equal(readBuiltPage(join(tmpdir(), "no-such-folder-for-this-page")), undefined);
  });
});
