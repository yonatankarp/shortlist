// One full scan through the HTTP API, with every real adapter and recorded answers from GitHub, OSV.dev, KEV and a
// model, so no request leaves the machine.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { gitHubAddressScheme } from "../src/adapters/inbound/github-address.ts";
import { buildServer } from "../src/adapters/inbound/http/server.ts";
import { GITHUB_TIMEOUT_MS, GitHubLockfileSource } from "../src/adapters/outbound/github/lockfile-source.ts";
import { InMemoryReleaseCache } from "../src/adapters/outbound/in-memory/release-cache.ts";
import { InMemoryScanRepository } from "../src/adapters/outbound/in-memory/scan-repository.ts";
import { KevCatalog } from "../src/adapters/outbound/kev/exploited-catalog.ts";
import { ChatCompletionsSummarizer } from "../src/adapters/outbound/llm/chat-completions.ts";
import { readSummaryPrompt } from "../src/adapters/outbound/llm/summary-prompt.ts";
import { PACKAGE_LOCK, readPackageLock } from "../src/adapters/outbound/npm/package-lock.ts";
import { NpmRegistry } from "../src/adapters/outbound/npm/registry.ts";
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { osvAdvisoryIds } from "../src/adapters/outbound/osv/advisory-ids.ts";
import { OsvAdvisorySource, type QueryBatch } from "../src/adapters/outbound/osv/advisory-source.ts";
import { uuidV7Ids } from "../src/adapters/outbound/system.ts";
import { ScanRunner } from "../src/application/scan-runner.ts";
import { ScanService } from "../src/application/scan-service.ts";
import { MAX_REGISTRY_NAMES } from "../src/domain/registry-names.ts";
import { SUMMARY_LIMITS } from "../src/domain/summary-check.ts";
import { RecordingLogger } from "./application-fakes.ts";
import { FakeFetch, json, type Route } from "./http-support.ts";
import { statesOf } from "./server-support.ts";

const LOCKFILE = {
  lockfileVersion: 3,
  packages: {
    "": { dependencies: { chalk: "5.6.1", express: "^4.18.2", ms: "^2.0.0", superagent: "^8.0.0" }, devDependencies: { eslint: "^4.0.0" } },
    "node_modules/chalk": { version: "5.6.1" },
    "node_modules/express": { version: "4.18.2", dependencies: { qs: "6.11.0" } },
    "node_modules/superagent": { version: "8.0.0", dependencies: { qs: "^6.11.0" } },
    "node_modules/qs": { version: "6.11.0" },
    "node_modules/ms": { version: "2.0.0" },
    "node_modules/eslint": { version: "4.18.1", dev: true },
    "node_modules/odd": { version: "github:user/repo" },
  },
};

// An advisory as OSV.dev publishes it, in the fields the scan reads.
type RecordedAdvisory = Readonly<Record<string, unknown>>;

const record = (id: string, name: string, events: readonly object[], severity?: string, aliases: readonly string[] = []): RecordedAdvisory => ({
  id,
  summary: `${name} advisory`,
  aliases,
  affected: [{ package: { ecosystem: "npm", name }, ranges: [{ type: "SEMVER", events }] }],
  ...(severity ? { database_specific: { severity } } : {}),
});

const RECORDS = {
  "MAL-2025-46969": { id: "MAL-2025-46969", summary: "Malicious code in chalk", affected: [{ package: { ecosystem: "npm", name: "chalk" }, versions: ["5.6.1"] }] },
  "GHSA-qs": record("GHSA-qs", "qs", [{ introduced: "0" }, { fixed: "6.11.1" }], "HIGH", ["CVE-2024-0001"]),
  "GHSA-ms": record("GHSA-ms", "ms", [{ introduced: "0" }, { fixed: "2.0.1" }], "MODERATE"),
  "GHSA-eslint": record("GHSA-eslint", "eslint", [{ introduced: "0" }, { fixed: "4.18.2" }], "CRITICAL"),
};

const IDS: Record<string, string[]> = { "chalk@5.6.1": ["MAL-2025-46969"], "qs@6.11.0": ["GHSA-qs"], "ms@2.0.0": ["GHSA-ms"], "eslint@4.18.1": ["GHSA-eslint"] };

const batch: Route = ({ body }) => {
  const { queries } = body as QueryBatch;
  return json({ results: queries.map((query) => ({ vulns: (IDS[`${query.package.name}@${query.version}`] ?? []).map((id) => ({ id })) })) });
};

const MODEL = "https://models.example.com/v1";

function routes(): Record<string, Route> {
  const all: Record<string, Route> = {
    "https://api.github.com/repos/acme/shop/contents/package-lock.json": () => new Response(JSON.stringify(LOCKFILE)),
    "https://api.osv.dev/v1/querybatch": batch,
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": () => json({ vulnerabilities: [{ cveID: "CVE-2024-0001" }] }),
    // A paragraph that would soften the malicious warning; the report has a malicious action, so the model is never asked.
    // express 4.18.3 is the first release that brings a fixed qs; superagent's range already allows one.
    "https://registry.npmjs.org/express": () => json({ versions: { "4.18.2": { dependencies: { qs: "6.11.0" } }, "4.18.3": { dependencies: { qs: "6.11.1" } } } }),
    "https://registry.npmjs.org/qs": () => json({ versions: { "6.11.0": {}, "6.11.1": {} } }),
    [`${MODEL}/chat/completions`]: () => json({ choices: [{ message: { content: JSON.stringify({ summary: "Nothing here is urgent." }) } }] }),
  };
  for (const [id, body] of Object.entries(RECORDS)) all[`https://api.osv.dev/v1/vulns/${id}`] = () => json(body);
  return all;
}

describe("a scan of a repository, end to end", () => {
  test("a malicious, an exploited indirect, a moderate runtime and a development-only critical package, and a version that cannot be checked", async () => {
    const fake = new FakeFetch(routes());
    const logger = new RecordingLogger();
    const scans = new InMemoryScanRepository({ logger });
    const runner = new ScanRunner({
      scans,
      lockfiles: new GitHubLockfileSource({
        fetch: fake.fetch,
        timeoutMs: GITHUB_TIMEOUT_MS,
        format: { path: PACKAGE_LOCK, read: (text) => readPackageLock(text, logger) },
      }),
      advisories: new OsvAdvisorySource({ fetch: fake.fetch, logger, ids: osvAdvisoryIds }),
      catalog: new KevCatalog({ fetch: fake.fetch }),
      registry: new NpmRegistry({ fetch: fake.fetch, logger, cache: new InMemoryReleaseCache() }),
      summarizer: new ChatCompletionsSummarizer({
        fetch: fake.fetch,
        baseUrl: MODEL,
        model: "test-model",
        apiKey: undefined,
        prompt: readSummaryPrompt(),
      }),
      scheme: npmVersionScheme,
      logger,
      maxRegistryNames: MAX_REGISTRY_NAMES,
      summaryLimits: SUMMARY_LIMITS,
    });
    const app = buildServer({ service: new ScanService({ scans, runner, ids: uuidV7Ids }), logger, addresses: gitHubAddressScheme });

    const started = await app.inject({ method: "POST", url: "/api/scans", payload: { url: "https://github.com/acme/shop" } });
    assert.equal(started.statusCode, 202);
    const stream = await app.inject({ method: "GET", url: `${started.headers.location}/events` });
    const last = statesOf(stream.body).at(-1);
    assert.equal(last?.status, "completed");
    const report = last?.report;
    assert.ok(report);

    assert.equal(report.verdict, "critical");
    assert.equal(report.headline, "Remove 1 malicious package, then make 2 updates");
    assert.equal(report.note, undefined, "the verdict is critical, so no critical advisory is counted as waiting");

    const chalk = report.start;
    assert.ok(chalk);
    assert.deepEqual(
      { title: chalk.title, risk: chalk.risk, path: chalk.packages[0]?.path, warning: /rotate their secrets/.test(chalk.warning ?? "") },
      { title: "Remove chalk 5.6.1", risk: "Malicious", path: "direct dependency", warning: true },
    );
    const qs = report.doNow.flatMap(({ title, risk, warning, packages }) =>
      packages.filter(({ name }) => name === "qs").map(({ from, to, path }) => ({ title, risk, warning, qs: `${from} → ${to}`, path })),
    );
    assert.deepEqual(qs, [
      { title: "Update express to 4.18.3", risk: "Exploited", warning: undefined, qs: "6.11.0 → 6.11.1", path: "via express → qs" },
      { title: "Refresh package-lock.json", risk: "Exploited", warning: undefined, qs: "6.11.0 → 6.11.1", path: "via superagent → qs" },
    ]);
    assert.deepEqual(
      report.waiting.map(({ title, risk }) => ({ title, risk })),
      [
        { title: "Update eslint to 4.18.2", risk: "Dev only" },
        { title: "Update ms to 2.0.1", risk: "Moderate" },
      ],
    );

    assert.deepEqual(
      [chalk, ...report.doNow].map(({ title, tag }) => `${title} · ${tag}`),
      ["Remove chalk 5.6.1 · Remove", "Update express to 4.18.3 · Drop-in", "Refresh package-lock.json · Drop-in"],
    );
    assert.deepEqual(report.thisWeek, []);
    assert.ok(fake.sent.some(({ url }) => url === "https://registry.npmjs.org/express"), "the registry is asked for what the lockfile cannot settle");

    assert.deepEqual(report.skipped, [{ kind: "Versions we can't read", items: [{ subject: "odd", reason: "version `github:user/repo` isn't a version number we can check" }] }]);
    assert.deepEqual(report.plan, {
      lines: [
        "Today: remove chalk and rotate CI secrets, since its install scripts may have run on build machines; update express to 4.18.3 and refresh package-lock.json, since qs is exploited in the wild.",
        "Quick wins: 2 updates are drop-in.",
      ],
      byModel: false,
    });
    assert.equal(fake.sent.filter(({ url }) => url.startsWith(MODEL)).length, 0, "a report with a malicious action gets the template, and the model is not asked");
    assert.ok(logger.warnings.some((warning) => warning.includes("odd")));
  });
});
