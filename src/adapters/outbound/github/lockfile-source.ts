import type { LockfileSource } from "../../../application/ports.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { DataSource, NoLockfileFailure, RateLimitedFailure, RepositoryNotFoundFailure } from "../../../domain/failure.ts";
import type { LockfileContents } from "../../../domain/lockfile.ts";
import type { RepoRef } from "../../../domain/repo-ref.ts";
import { discard, type Fetch } from "../http.ts";
import { readText, send, unexpected } from "../http-send.ts";

export const GITHUB_TIMEOUT_MS = 10_000;

// Serves files up to 100 MB as they are; the default JSON form stops at 1 MB, which large lockfiles exceed.
const RAW = "application/vnd.github.raw+json";
const JSON_MEDIA = "application/vnd.github+json";
const NOT_FOUND = 404;
const FORBIDDEN = 403;
const TOO_MANY_REQUESTS = 429;

// The lockfile to read: its path from the repository's root, and how its text becomes LockfileContents.
export type LockfileFormat = { readonly path: string; readonly read: (text: string) => LockfileContents };

type GitHubLockfileSourceOptions = {
  readonly fetch: Fetch;
  // the server's one GITHUB_TOKEN, which only raises the rate limit; sent to GitHub only
  readonly token?: string | undefined;
  readonly timeoutMs: number;
  readonly format: LockfileFormat;
};

type RateLimitSign = (response: Response) => boolean;

// GitHub is limiting requests when an answer shows any of these: a 429, or a 403 with no requests left or with
// retry-after, which is its secondary rate limit.
const RATE_LIMITED: readonly RateLimitSign[] = [
  ({ status }) => status === TOO_MANY_REQUESTS,
  ({ status, headers }) => status === FORBIDDEN && headers.get("x-ratelimit-remaining") === "0",
  ({ status, headers }) => status === FORBIDDEN && headers.has("retry-after"),
];

const repositoryUrl = ({ owner, name }: RepoRef): string =>
  `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;

// Reads the lockfile from the default branch with one request. GitHub answers 404 alike for a missing file and a
// missing repository, so only after a 404 does it ask about the repository, to pick the reason.
export class GitHubLockfileSource implements LockfileSource {
  readonly #fetch: Fetch;
  readonly #token: string | undefined;
  readonly #timeoutMs: number;
  readonly #format: LockfileFormat;

  constructor({ fetch, token, timeoutMs, format }: GitHubLockfileSourceOptions) {
    this.#fetch = fetch;
    this.#token = token;
    this.#timeoutMs = timeoutMs;
    this.#format = format;
    Object.freeze(this);
  }

  async read(repo: RepoRef): Promise<LockfileContents> {
    const repository = repositoryUrl(repo);
    const lockfile = await this.#get(`${repository}/contents/${this.#format.path}`, RAW);
    if (lockfile.status === NOT_FOUND) throw await this.#whyMissing(lockfile, repository);
    return this.#format.read(await readText(lockfile, DataSource.LockfileHost));
  }

  async #whyMissing(lockfile: Response, repository: string): Promise<ScanFailure> {
    await discard(lockfile);
    const answer = await this.#get(repository, JSON_MEDIA);
    await discard(answer);
    return new ScanFailure(answer.status === NOT_FOUND ? RepositoryNotFoundFailure.of() : NoLockfileFailure.of());
  }

  // An answer that is ok or a 404, for the caller to read. Rate limiting is its failure; any other answer is
  // unexpected.
  async #get(url: string, accept: string): Promise<Response> {
    const response = await send(this.#fetch, url, {
      source: DataSource.LockfileHost,
      timeoutMs: this.#timeoutMs,
      headers: this.#headers(accept),
    });
    if (response.ok || response.status === NOT_FOUND) return response;
    if (RATE_LIMITED.some((shows) => shows(response))) {
      await discard(response);
      throw new ScanFailure(RateLimitedFailure.of());
    }
    throw await unexpected(response, DataSource.LockfileHost);
  }

  #headers(accept: string): Record<string, string> {
    return this.#token ? { accept, authorization: `Bearer ${this.#token}` } : { accept };
  }
}
