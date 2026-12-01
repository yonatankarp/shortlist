import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { REFRESH_FIRST } from "../../test/summary-support.ts";
import { markedChanges } from "./marked-changes.ts";

describe("markedChanges", () => {
  test("each Fix first change that changes a package is marked in the report's order; a refresh, which changes no one package, is not", () => {
    const marked = markedChanges(REFRESH_FIRST);
    assert.deepEqual(marked.map(({ marker, name }) => [marker, name]), [["[1]", "marked"]]);
    assert.equal(marked[0]?.change, REFRESH_FIRST.changes[1]);
  });

  test("cannot be changed, nor its marked changes", () => {
    const marked = markedChanges(REFRESH_FIRST);
    assert.ok(Object.isFrozen(marked) && Object.isFrozen(marked[0]));
  });
});
