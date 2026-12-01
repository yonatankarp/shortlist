import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding, fixedIn, way } from "../../test/domain-support.ts";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { Releases } from "./change.ts";
import { markedChanges } from "./marked-changes.ts";
import { prioritize } from "./prioritize.ts";
import { Severity } from "./severity.ts";

describe("markedChanges", () => {
  test("each Fix first change that changes a package is marked in the report's order; a refresh, which changes no one package, is not", () => {
    const minimist = finding({ name: "minimist", version: "1.2.5", severity: Severity.Critical, direct: false, ways: [way("mkdirp@0.5.5 ^0.5.0", "minimist@1.2.5 ^1.2.5")], wanted: ["^1.2.5"], ranges: fixedIn("1.2.6") });
    const report = prioritize([minimist, finding({ name: "marked", version: "0.3.5", ranges: fixedIn("4.0.10") })], 10, [], npmVersionScheme, Releases.none());
    const marked = markedChanges(report);
    assert.deepEqual(marked.map(({ marker, name }) => [marker, name]), [["[1]", "marked"]]);
    assert.equal(marked[0]?.change, report.changes[1]);
  });

  test("cannot be changed, nor its marked changes", () => {
    const report = prioritize([finding({ name: "marked", version: "0.3.5", ranges: fixedIn("4.0.10") })], 10, [], npmVersionScheme, Releases.none());
    const marked = markedChanges(report);
    assert.ok(Object.isFrozen(marked) && Object.isFrozen(marked[0]));
  });
});
