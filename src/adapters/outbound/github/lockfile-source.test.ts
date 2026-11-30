import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { dependency, lockfile } from "../../../../test/application-support.ts";
import { FakeFetch, json, type Route } from "../../../../test/http-support.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { DataSource, FailureKind } from "../../../domain/failure.ts";
import { RepoRef } from "../../../domain/repo-ref.ts";
import { GITHUB_TIMEOUT_MS, GitHubLockfileSource, type LockfileFormat } from "./lockfile-source.ts";

const REPO = RepoRef.of("acme", "shop");
const TOKEN = "test-token-not-real";

const API = "https://api.github.com/repos/acme/shop";
const CONTENTS = `${API}/contents/package-lock.json`;

// The adapter hands the body on as GitHub sent it; reading it is the format's job.
const LOCKFILE = "the lockfile, as GitHub serves it";
const PARSED = lockfile(dependency("ms", "2.1.3"));

const raw: Route = () => new Response(LOCKFILE, { status: 200, headers: { "content-type": "application/vnd.github.raw+json" } });
const found: Route = () => json({ full_name: "acme/shop", private: false });
const rateLimited: Route = () => json({ message: "API rate limit exceeded" }, 403, { "x-ratelimit-remaining": "0" });

function source(routes: Record<string, Route>, token?: string) {
  const fake = new FakeFetch(routes);
  const texts: string[] = [];
  const format: LockfileFormat = {
    path: "package-lock.json",
    read: (text) => {
      texts.push(text);
      return PARSED;
    },
  };
  return { fake, texts, lockfiles: new GitHubLockfileSource({ fetch: fake.fetch, token, timeoutMs: GITHUB_TIMEOUT_MS, format }) };
}

function read(lockfiles: GitHubLockfileSource) {
  return lockfiles.read(REPO);
}

function isFailure(kind: FailureKind, extra: Record<string, string> = {}) {
  return (error: unknown) =>
    error instanceof ScanFailure && error.failure.kind === kind && Object.entries(extra).every(([key, value]) => Object.getOwnPropertyDescriptor(error.failure, key)?.value === value);
}

describe("Requirement: The lockfile is read into dependencies", () => {
  test("package-lock.json is read from the default branch in one request, with the raw media type", async () => {
    const { fake, texts, lockfiles } = source({ [CONTENTS]: raw });
    assert.equal(await read(lockfiles), PARSED);
    assert.deepEqual(texts, [LOCKFILE], "the format reads the body as GitHub sent it");
    assert.equal(fake.sent.length, 1);
    assert.equal(fake.sent[0]?.url, CONTENTS, "no ref, so the default branch is read");
    assert.equal(fake.sent[0]?.headers.get("accept"), "application/vnd.github.raw+json");
    assert.equal(fake.sent[0]?.headers.get("authorization"), null);
  });
});

describe("Requirement: A scan's progress is shown in named steps", () => {
  test("Scenario: No npm lockfile", async () => {
    const { fake, lockfiles } = source({ [API]: found });
    await assert.rejects(read(lockfiles), isFailure(FailureKind.NoLockfile));
    assert.deepEqual(
      fake.sent.map(({ url }) => url),
      [CONTENTS, API],
      "only the repository is asked about after the 404",
    );
  });

  test("Scenario: Rate limited", async () => {
    const tooMany: Route = () => json({ message: "secondary rate limit" }, 429);
    const secondary: Route = () => json({ message: "You have exceeded a secondary rate limit" }, 403, { "retry-after": "60", "x-ratelimit-remaining": "4999" });
    for (const routes of [{ [CONTENTS]: rateLimited }, { [CONTENTS]: tooMany }, { [CONTENTS]: secondary }, { [API]: rateLimited }]) {
      await assert.rejects(read(source(routes).lockfiles), isFailure(FailureKind.RateLimited));
    }
  });
});

describe("GitHubLockfileSource", () => {
  test("the token is sent only to GitHub", async () => {
    const { fake, lockfiles } = source({ [API]: found }, TOKEN);
    await assert.rejects(read(lockfiles), isFailure(FailureKind.NoLockfile));
    assert.deepEqual(
      fake.sent.map(({ url }) => url),
      [CONTENTS, API],
    );
    for (const request of fake.sent) {
      assert.ok(request.url.startsWith("https://api.github.com/"));
      assert.equal(request.headers.get("authorization"), `Bearer ${TOKEN}`);
    }
  });

  test("a repository GitHub does not find is not found, with a token or without", async () => {
    for (const token of [undefined, TOKEN]) {
      const { fake, lockfiles } = source({}, token);
      await assert.rejects(read(lockfiles), isFailure(FailureKind.RepositoryNotFound));
      assert.deepEqual(
        fake.sent.map(({ url }) => url),
        [CONTENTS, API],
      );
    }
  });

  test("a 403 that is not rate limiting is an unexpected answer, not rate limiting", async () => {
    const forbidden: Route = () => json({ message: "Resource not accessible" }, 403, { "x-ratelimit-remaining": "4999" });
    await assert.rejects(read(source({ [CONTENTS]: forbidden }).lockfiles), (error) => !(error instanceof ScanFailure));
  });

  test("GitHub that cannot be reached or answers with a server error is unavailable", async () => {
    const unreachable: Route = () => Promise.reject(new TypeError("fetch failed"));
    const serverError: Route = () => new Response("oops", { status: 502 });
    for (const route of [unreachable, serverError]) {
      await assert.rejects(
        read(source({ [CONTENTS]: route }).lockfiles),
        isFailure(FailureKind.SourceUnavailable, { source: DataSource.LockfileHost }),
      );
    }
  });

  test("an error never repeats the upstream body or the token", async () => {
    const body = `Internal error for token ${TOKEN}\n    at Object.handler (/srv/app/server.js:12:5)`;
    const serverError: Route = () => new Response(body, { status: 500 });
    const badCredentials: Route = () => new Response(body, { status: 401 });
    for (const route of [serverError, badCredentials]) {
      const error = await read(source({ [CONTENTS]: route }, TOKEN).lockfiles).catch((caught: unknown) => caught);
      assert.ok(error instanceof Error);
      assert.doesNotMatch(error.message, new RegExp(TOKEN));
      assert.doesNotMatch(error.message, /at Object|server\.js/);
    }
  });
});
