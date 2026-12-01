import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { RecordingLogger } from "../../../../test/application-support.ts";
import { v } from "../../../../test/domain-support.ts";
import { FakeFetch, json, noAnswer, type Route } from "../../../../test/http-support.ts";
import type { ReleaseCache } from "../../../application/ports.ts";
import type { Release, Releases } from "../../../domain/change.ts";
import { NpmRegistry } from "./registry.ts";

const REGISTRY = "https://registry.npmjs.org";

// Abbreviated metadata as the registry sends it, cut to what the scan reads and a little it ignores.
const MONGODB = {
  name: "mongodb",
  modified: "2025-01-01T00:00:00.000Z",
  "dist-tags": { latest: "3.1.13" },
  versions: {
    "3.1.1": { name: "mongodb", version: "3.1.1", dependencies: { "mongodb-core": "3.1.0" }, dist: { tarball: "x" } },
    "3.1.13": {
      name: "mongodb",
      version: "3.1.13",
      dependencies: { "mongodb-core": "3.1.11", "safe-buffer": "^5.1.2" },
      optionalDependencies: { saslprep: "^1.0.0" },
      peerDependencies: { kerberos: "^1.0.0", odd: 7 },
      devDependencies: { mocha: "^5.0.0" },
    },
    "4.0.0-beta.1": { name: "mongodb", version: "4.0.0-beta.1" },
    "not-a-version": { name: "mongodb", version: "not-a-version" },
  },
};

// Keeps every name it is given: when an entry stops being fresh is each cache's own business, tested on that cache.
class KeepingCache implements ReleaseCache {
  readonly kept = new Map<string, readonly Release[]>();

  async fresh(name: string): Promise<readonly Release[] | undefined> {
    return this.kept.get(name);
  }

  async remember(name: string, releases: readonly Release[]): Promise<void> {
    this.kept.set(name, releases);
  }
}

type Options = { readonly timeoutMs?: number; readonly atOnce?: number };

// A registry with its fake fetch, the logger it writes to and the cache it was given.
type Harness = {
  readonly fake: FakeFetch;
  readonly logger: RecordingLogger;
  readonly cache: KeepingCache;
  readonly npm: NpmRegistry;
};

function registry(routes: Record<string, Route>, options: Options = {}): Harness {
  const fake = new FakeFetch(routes);
  const logger = new RecordingLogger();
  const cache = new KeepingCache();
  return { fake, logger, cache, npm: new NpmRegistry({ fetch: fake.fetch, logger, cache, ...options }) };
}

const versionsOf = (releases: Releases, name: string) => releases.listed(name)?.map(({ version }) => version.value);

describe("Requirement: Versions come from the npm registry", () => {
  test("each release is read with the ranges it depends on, from abbreviated metadata", async () => {
    const { fake, npm } = registry({ [`${REGISTRY}/mongodb`]: () => json(MONGODB) });
    assert.ok(Object.isFrozen(npm), "the registry source cannot be changed");
    const releases = await npm.releases(["mongodb"]);
    assert.deepEqual(versionsOf(releases, "mongodb"), ["3.1.1", "3.1.13", "4.0.0-beta.1"]);
    assert.deepEqual(releases.listed("mongodb")?.[1]?.dependencies, { "mongodb-core": "3.1.11", "safe-buffer": "^5.1.2", saslprep: "^1.0.0", kerberos: "^1.0.0" });
    assert.deepEqual(releases.listed("mongodb")?.[2]?.dependencies, {});
    assert.equal(fake.sent[0]?.headers.get("accept"), "application/vnd.npm.install-v1+json");
    assert.equal(fake.sent[0]?.method, "GET");
  });

  test("Scenario: Scoped name", async () => {
    const { fake, npm } = registry({ [`${REGISTRY}/@babel%2Ftraverse`]: () => json({ versions: { "7.23.2": {} } }) });
    assert.deepEqual(versionsOf(await npm.releases(["@babel/traverse"]), "@babel/traverse"), ["7.23.2"]);
    assert.deepEqual(
      fake.sent.map(({ url }) => url),
      [`${REGISTRY}/@babel%2Ftraverse`],
    );
  });

  test("a name with characters a URL cannot hold is encoded", async () => {
    const { fake, npm } = registry({});
    await npm.releases(["a b/../c"]);
    assert.deepEqual(
      fake.sent.map(({ url }) => url),
      [`${REGISTRY}/a%20b%2F..%2Fc`],
    );
  });

  test("Scenario: Cached", async () => {
    const { fake, cache, npm } = registry({ [`${REGISTRY}/mongodb`]: () => json(MONGODB) });
    const first = await npm.releases(["mongodb"]);
    assert.deepEqual(cache.kept.get("mongodb"), first.listed("mongodb"), "what the registry answered is remembered");
    assert.deepEqual(versionsOf(await npm.releases(["mongodb", "mongodb"]), "mongodb"), ["3.1.1", "3.1.13", "4.0.0-beta.1"]);
    assert.equal(fake.sent.length, 1);
  });

  test("a name the cache holds is read from it, with no request", async () => {
    const { fake, cache, npm } = registry({});
    cache.kept.set("ms", [{ version: v("2.1.3"), dependencies: {} }]);
    assert.deepEqual(versionsOf(await npm.releases(["ms"]), "ms"), ["2.1.3"]);
    assert.equal(fake.sent.length, 0);
  });

  test("a failed answer is not cached", async () => {
    let calls = 0;
    const { fake, cache, npm } = registry({ [`${REGISTRY}/mongodb`]: () => (++calls === 1 ? new Response("busy", { status: 503 }) : json(MONGODB)) });
    assert.equal((await npm.releases(["mongodb"])).has("mongodb"), false);
    assert.equal(cache.kept.has("mongodb"), false);
    const second = await npm.releases(["mongodb"]);
    assert.equal(second.has("mongodb"), true);
    assert.deepEqual(cache.kept.get("mongodb"), second.listed("mongodb"), "the answer that came is remembered");
    assert.equal(fake.sent.length, 2);
  });

  test("at most the configured number of requests are in flight", async () => {
    let open = 0;
    let most = 0;
    const route: Route = async () => {
      most = Math.max(most, ++open);
      await new Promise((resolve) => setTimeout(resolve, 5));
      open--;
      return json({ versions: { "1.0.0": {} } });
    };
    const names = Array.from({ length: 20 }, (_, index) => `pkg-${index}`);
    const { npm } = registry(Object.fromEntries(names.map((name) => [`${REGISTRY}/${name}`, route])), { atOnce: 3 });
    const releases = await npm.releases(names);
    assert.ok(names.every((name) => releases.has(name)));
    assert.equal(most, 3);
  });
});

describe("Requirement: The registry never fails a scan", () => {
  test("a name the registry does not answer for is left out and logged on one line, and the others are read", async () => {
    const failing: Record<string, Route> = {
      missing: () => new Response("Not Found", { status: 404 }),
      down: () => new Response("<html>oops</html>", { status: 502 }),
      refused: () => new Response("slow down", { status: 429 }),
      garbled: () => new Response("{ not json", { status: 200 }),
      shapeless: () => json({ versions: ["1.0.0"] }),
      unreachable: () => Promise.reject(new TypeError("fetch failed: secret-host")),
      slow: noAnswer,
    };
    const routes = Object.fromEntries(Object.entries(failing).map(([name, route]) => [`${REGISTRY}/${name}`, route]));
    const { npm, logger } = registry({ ...routes, [`${REGISTRY}/mongodb`]: () => json(MONGODB) }, { timeoutMs: 20 });
    const releases = await npm.releases([...Object.keys(failing), "mongodb"]);
    assert.deepEqual([...Object.keys(failing), "mongodb"].filter((name) => releases.has(name)), ["mongodb"]);
    assert.equal(logger.warnings.length, Object.keys(failing).length);
    for (const name of Object.keys(failing)) assert.ok(logger.warnings.some((line) => line.includes(` ${name}`)), name);
    for (const line of logger.warnings) {
      assert.doesNotMatch(line, /[\n\r]|oops|slow down|secret-host/, line);
    }
  });

  test("the log line says how the registry failed", async () => {
    const failing: Record<string, Route> = {
      missing: () => new Response("Not Found", { status: 404 }),
      garbled: () => new Response("{ not json", { status: 200 }),
      shapeless: () => json({ versions: ["1.0.0"] }),
      unreachable: () => Promise.reject(new TypeError("fetch failed")),
    };
    const routes = Object.fromEntries(Object.entries(failing).map(([name, route]) => [`${REGISTRY}/${name}`, route]));
    const { npm, logger } = registry(routes);
    await npm.releases(Object.keys(failing));
    const fallback = "so its updates fall back to the package's own.";
    assert.deepEqual([...logger.warnings].sort(), [
      `The npm registry answered HTTP 404 for missing, ${fallback}`,
      `The npm registry could not be reached for unreachable, ${fallback}`,
      `The npm registry sent an answer it could not read for garbled, ${fallback}`,
      `The npm registry sent an answer it could not read for shapeless, ${fallback}`,
    ]);
  });

  test("an answer whose body breaks off while it is read is logged as one it could not read", async () => {
    const broken = () => new Response(new ReadableStream({ start: (controller) => controller.error(new Error("reset")) }));
    const { npm, logger } = registry({ [`${REGISTRY}/broken`]: broken });
    assert.equal((await npm.releases(["broken"])).has("broken"), false);
    assert.deepEqual(logger.warnings, ["The npm registry sent an answer it could not read for broken, so its updates fall back to the package's own."]);
  });

  test("a name with control characters reaches the log without them", async () => {
    const { npm, logger } = registry({});
    await npm.releases(["evil\u001b[2K\nFAKE LINE"]);
    assert.equal(logger.warnings.length, 1);
    assert.doesNotMatch(logger.warnings[0] ?? "", /[\u0000-\u001f]/);
    assert.match(logger.warnings[0] ?? "", /evil\[2KFAKE LINE/);
  });
});
