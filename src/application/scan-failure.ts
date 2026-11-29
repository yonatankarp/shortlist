import type { RepoRef } from "../domain/repo-ref.ts";
import { unreachable } from "../domain/unreachable.ts";

export const ScanFailureKind = {
  RepositoryNotFound: "repository not found",
  NoLockfile: "no lockfile",
  LockfileVersion: "lockfile version",
  RateLimited: "rate limited",
  SourceUnavailable: "source unavailable",
} as const;
export type ScanFailureKind = (typeof ScanFailureKind)[keyof typeof ScanFailureKind];

// Named as the start of a sentence.
export const DataSource = {
  GitHub: "GitHub",
  Osv: "OSV.dev",
  Kev: "The CISA KEV catalog",
} as const;
export type DataSource = (typeof DataSource)[keyof typeof DataSource];

type Failure =
  | { readonly kind: Exclude<ScanFailureKind, typeof ScanFailureKind.SourceUnavailable> }
  | { readonly kind: typeof ScanFailureKind.SourceUnavailable; readonly source: DataSource };

// Why a scan cannot go on, in terms the customer can act on. Adapters throw it with safe fields only: its
// message is the kind, never anything an upstream sent.
export class ScanFailure extends Error {
  readonly failure: Failure;

  constructor(failure: Failure) {
    super(failure.kind);
    this.name = "ScanFailure";
    this.failure = failure;
  }
}

const GENERIC_REASON = "Something went wrong on our side. Scan again.";

type ReasonContext = { readonly repo: RepoRef };

function textFor(failure: Failure, { repo }: ReasonContext): string {
  switch (failure.kind) {
    case ScanFailureKind.RepositoryNotFound: {
      const advice = "Check the URL; only public repositories can be scanned.";
      return `github.com/${repo.owner}/${repo.name} was not found. ${advice}`;
    }
    case ScanFailureKind.NoLockfile:
      return "No package-lock.json at the repository root. Only npm's package-lock.json is read: run npm install, commit package-lock.json and scan again.";
    case ScanFailureKind.LockfileVersion:
      return "package-lock.json must be lockfile version 2 or 3. Regenerate it with npm 7 or later (npm install --package-lock-only) and commit it.";
    case ScanFailureKind.RateLimited:
      return "GitHub is rate-limiting requests. Setting GITHUB_TOKEN raises the limit; try again in an hour.";
    case ScanFailureKind.SourceUnavailable:
      return `${failure.source} is unavailable right now. Try again in a few minutes.`;
    default:
      return unreachable(failure);
  }
}

// Every failure reason the customer can see, in one place. Anything but a ScanFailure gets the generic reason.
export function reasonFor(error: unknown, context: ReasonContext): string {
  return error instanceof ScanFailure ? textFor(error.failure, context) : GENERIC_REASON;
}
