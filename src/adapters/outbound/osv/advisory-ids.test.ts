import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { osvAdvisoryIds } from "./advisory-ids.ts";

describe("Requirement: Advisories come from OSV.dev", () => {
  test("an id is malicious when it starts with MAL-, and only then", () => {
    assert.deepEqual(["MAL-2025-46969", "GHSA-4x49-vf9v-38px", "CVE-2025-59144", "mal-2025-1"].map(osvAdvisoryIds.isMalicious), [true, false, false, false]);
  });

  test("the CVE aliases are the aliases that start with CVE-, in their order", () => {
    assert.deepEqual(osvAdvisoryIds.cveAliases(["GHSA-other-id", "CVE-2020-0001", "MAL-2025-1", "CVE-2021-0002"]), ["CVE-2020-0001", "CVE-2021-0002"]);
  });
});
