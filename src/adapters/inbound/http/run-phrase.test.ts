import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { EXAMPLE_ADDRESSES } from "../../../../test/example-addresses.ts";
import {
  type AnyFailure,
  DataSource,
  LockfileVersionFailure,
  NoLockfileFailure,
  RateLimitedFailure,
  RepositoryNotFoundFailure,
  SourceUnavailableFailure,
  UnexpectedFailure,
} from "../../../domain/failure.ts";
import { RepoRef } from "../../../domain/repo-ref.ts";
import { STEPS } from "../../../domain/scan.ts";
import { gitHubAddressScheme } from "../github-address.ts";
import { failureReasons, STEP_LABEL } from "./run-phrase.ts";

const EXPRESS = RepoRef.of("expressjs", "express");
const reasonFor = (failure: AnyFailure) => failure.match(failureReasons(EXPRESS, gitHubAddressScheme));

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("each step has its label, in order", () => {
    assert.deepEqual(STEPS.map((step) => STEP_LABEL[step]), [
      "Reading package-lock.json",
      "Looking up advisories",
      "Checking known exploited",
      "Finding the right updates",
      "Ranking",
      "Writing the summary",
    ]);
  });

  test("Scenario: No npm lockfile", () => {
    assert.equal(reasonFor(NoLockfileFailure.of()), "No package-lock.json at the repository root. Only npm's package-lock.json is read: run npm install, commit package-lock.json and scan again.");
  });

  test("Scenario: Rate limited", () => {
    assert.equal(reasonFor(RateLimitedFailure.of()), "GitHub is rate-limiting requests. Setting GITHUB_TOKEN raises the limit; try again in an hour.");
  });

  test("a source that cannot be used is named, and the customer asked to try again", () => {
    const named = Object.values(DataSource).map((source) => reasonFor(SourceUnavailableFailure.of(source)));
    assert.deepEqual(named, [
      "GitHub is unavailable right now. Try again in a few minutes.",
      "OSV.dev is unavailable right now. Try again in a few minutes.",
      "The CISA KEV catalog is unavailable right now. Try again in a few minutes.",
    ]);
  });

  test("a repository not found is named, with what to check", () => {
    assert.equal(reasonFor(RepositoryNotFoundFailure.of()), "github.com/expressjs/express was not found. Check the URL; only public repositories can be scanned.");
  });

  test("a repository not found is named by the address scheme passed in", () => {
    const reason = RepositoryNotFoundFailure.of().match(failureReasons(EXPRESS, EXAMPLE_ADDRESSES));
    assert.equal(reason, "example.com/expressjs/express was not found. Check the URL; only public repositories can be scanned.");
  });

  test("a lockfile npm 7 did not write says how to regenerate it", () => {
    assert.equal(reasonFor(LockfileVersionFailure.of()), "package-lock.json must be lockfile version 2 or 3. Regenerate it with npm 7 or later (npm install --package-lock-only) and commit it.");
  });

  test("an unexpected failure gets the generic reason, with nothing of the error", () => {
    assert.equal(reasonFor(UnexpectedFailure.of()), "Something went wrong on our side. Scan again.");
  });

  test("the reasons cannot be changed", () => {
    assert.ok(Object.isFrozen(failureReasons(EXPRESS, gitHubAddressScheme)));
  });
});

describe("the wording tables", () => {
  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(STEP_LABEL));
  });
});
