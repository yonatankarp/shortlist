import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../test/domain-support.ts";
import type { Dependency } from "./finding.ts";
import { LockfileContents } from "./lockfile.ts";

const dependency = (name: string, version: string, dev = false): Dependency =>
  ({ name, version: v(version), direct: true, dev, path: [], otherWays: 0, ways: [], wanted: [] });

describe("LockfileContents", () => {
  test("packages checked counts each name and version once", () => {
    const contents = LockfileContents.of({ dependencies: [dependency("ms", "2.1.3", true), dependency("ms", "2.1.3"), dependency("ms", "2.0.0")], skipped: [] });
    assert.equal(contents.packagesChecked, 2);
  });
});
