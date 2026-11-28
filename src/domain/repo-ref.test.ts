import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { InvalidRepoRef, RepoRef } from "./repo-ref.ts";

describe("Requirement: Owner and name are always safe to use in a URL path", () => {
  test("unsafe segments are rejected", () => {
    for (const unsafe of ["a/b", "a%2Fb", ".", "..", "has space", "a?b", "a#b", "x".repeat(101), ""]) {
      assert.throws(() => RepoRef.of(unsafe, "express"), InvalidRepoRef, `owner ${unsafe}`);
      assert.throws(() => RepoRef.of("expressjs", unsafe), InvalidRepoRef, `name ${unsafe}`);
    }
  });

  test("safe segments are kept as given", () => {
    const ref = RepoRef.of("-team-", "my.repo_name");
    assert.deepEqual({ owner: ref.owner, name: ref.name }, { owner: "-team-", name: "my.repo_name" });
  });
});
