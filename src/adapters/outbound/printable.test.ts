import { test } from "node:test";
import assert from "node:assert/strict";
import { printable } from "./printable.ts";

test("control characters, line breaks and terminal escapes are removed before text reaches a log line", () => {
  assert.equal(printable("a\u001b[2Jb\nc\r\td\u0000e\u007f\u009bf\u2028g\u2029h"), "a[2Jbcdefgh");
  assert.equal(printable("@scope/name 1.0.0-rc.1 GHSA-xxxx-yyyy"), "@scope/name 1.0.0-rc.1 GHSA-xxxx-yyyy");
});
