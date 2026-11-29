import { describe, test } from "node:test";
import assert from "node:assert/strict";
import {
  type AnyFailure,
  DataSource,
  type FailureCases,
  FailureKind,
  LockfileVersionFailure,
  NoLockfileFailure,
  RateLimitedFailure,
  RepositoryNotFoundFailure,
  SourceUnavailableFailure,
  UnexpectedFailure,
} from "./failure.ts";

// Each case answers its kind, and the unavailable one the source it was given.
const NAMED: FailureCases<string> = {
  [FailureKind.RepositoryNotFound]: () => FailureKind.RepositoryNotFound,
  [FailureKind.NoLockfile]: () => FailureKind.NoLockfile,
  [FailureKind.LockfileVersion]: () => FailureKind.LockfileVersion,
  [FailureKind.RateLimited]: () => FailureKind.RateLimited,
  [FailureKind.SourceUnavailable]: (source) => `${FailureKind.SourceUnavailable}: ${source}`,
  [FailureKind.Unexpected]: () => FailureKind.Unexpected,
};

describe("Failure", () => {
  test("each failure picks its own case, and an unavailable source passes the source", () => {
    const failures: AnyFailure[] = [
      RepositoryNotFoundFailure.of(),
      NoLockfileFailure.of(),
      LockfileVersionFailure.of(),
      RateLimitedFailure.of(),
      SourceUnavailableFailure.of(DataSource.ExploitedCatalog),
      UnexpectedFailure.of(),
    ];
    assert.deepEqual(failures.map((failure) => failure.match(NAMED)), [
      "repository not found",
      "no lockfile",
      "lockfile version",
      "rate limited",
      "source unavailable: exploited catalog",
      "unexpected",
    ]);
    assert.ok(failures.every((failure) => Object.isFrozen(failure)));
  });
});
