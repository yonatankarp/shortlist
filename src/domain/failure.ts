// Why a scan stopped. Stable codes; the presenter words them.
export const FailureKind = {
  RepositoryNotFound: "repository not found",
  NoLockfile: "no lockfile",
  LockfileVersion: "lockfile version",
  RateLimited: "rate limited",
  SourceUnavailable: "source unavailable",
  Unexpected: "unexpected", // anything the customer cannot act on
} as const;
export type FailureKind = (typeof FailureKind)[keyof typeof FailureKind];

// The part a source plays in a scan. Stable codes; the presenter names the service behind each.
export const DataSource = {
  LockfileHost: "lockfile host",
  AdvisoryDatabase: "advisory database",
  ExploitedCatalog: "exploited catalog",
} as const;
export type DataSource = (typeof DataSource)[keyof typeof DataSource];

// One answer per kind of failure, so a caller that words failures does not compile until it words a new kind.
export type FailureCases<T> = {
  readonly [FailureKind.RepositoryNotFound]: () => T;
  readonly [FailureKind.NoLockfile]: () => T;
  readonly [FailureKind.LockfileVersion]: () => T;
  readonly [FailureKind.RateLimited]: () => T;
  readonly [FailureKind.SourceUnavailable]: (source: DataSource) => T;
  readonly [FailureKind.Unexpected]: () => T;
};

// Like a sealed class, as Change is: one final class per kind, AnyFailure is every one of them, and each kind picks
// its own case with what it holds. Immutable: each final class's `of` freezes it.
export abstract class Failure<K extends FailureKind = FailureKind> {
  readonly kind: K;

  protected constructor(kind: K) {
    this.kind = kind;
  }

  abstract match<T>(cases: FailureCases<T>): T;
}

export class RepositoryNotFoundFailure extends Failure<typeof FailureKind.RepositoryNotFound> {
  private constructor() {
    super(FailureKind.RepositoryNotFound);
  }

  static of(): RepositoryNotFoundFailure {
    return Object.freeze(new RepositoryNotFoundFailure());
  }

  match<T>(cases: FailureCases<T>): T {
    return cases[FailureKind.RepositoryNotFound]();
  }
}

export class NoLockfileFailure extends Failure<typeof FailureKind.NoLockfile> {
  private constructor() {
    super(FailureKind.NoLockfile);
  }

  static of(): NoLockfileFailure {
    return Object.freeze(new NoLockfileFailure());
  }

  match<T>(cases: FailureCases<T>): T {
    return cases[FailureKind.NoLockfile]();
  }
}

// A lockfile npm 7 or later did not write.
export class LockfileVersionFailure extends Failure<typeof FailureKind.LockfileVersion> {
  private constructor() {
    super(FailureKind.LockfileVersion);
  }

  static of(): LockfileVersionFailure {
    return Object.freeze(new LockfileVersionFailure());
  }

  match<T>(cases: FailureCases<T>): T {
    return cases[FailureKind.LockfileVersion]();
  }
}

// The lockfile host is limiting requests.
export class RateLimitedFailure extends Failure<typeof FailureKind.RateLimited> {
  private constructor() {
    super(FailureKind.RateLimited);
  }

  static of(): RateLimitedFailure {
    return Object.freeze(new RateLimitedFailure());
  }

  match<T>(cases: FailureCases<T>): T {
    return cases[FailureKind.RateLimited]();
  }
}

// A source could not be reached, timed out, or refused.
export class SourceUnavailableFailure extends Failure<typeof FailureKind.SourceUnavailable> {
  readonly source: DataSource;

  private constructor(source: DataSource) {
    super(FailureKind.SourceUnavailable);
    this.source = source;
  }

  static of(source: DataSource): SourceUnavailableFailure {
    return Object.freeze(new SourceUnavailableFailure(source));
  }

  match<T>(cases: FailureCases<T>): T {
    return cases[FailureKind.SourceUnavailable](this.source);
  }
}

export class UnexpectedFailure extends Failure<typeof FailureKind.Unexpected> {
  private constructor() {
    super(FailureKind.Unexpected);
  }

  static of(): UnexpectedFailure {
    return Object.freeze(new UnexpectedFailure());
  }

  match<T>(cases: FailureCases<T>): T {
    return cases[FailureKind.Unexpected]();
  }
}

// Every kind of failure.
export type AnyFailure =
  | RepositoryNotFoundFailure
  | NoLockfileFailure
  | LockfileVersionFailure
  | RateLimitedFailure
  | SourceUnavailableFailure
  | UnexpectedFailure;
