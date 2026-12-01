// The composition root: the only place where adapters are wired to the use cases.
import { join } from "node:path";
import { gitHubAddressScheme } from "./adapters/inbound/github-address.ts";
import { readBuiltPage } from "./adapters/inbound/http/built-page.ts";
import { buildServer, LISTEN_HOST } from "./adapters/inbound/http/server.ts";
import { GitHubLockfileSource } from "./adapters/outbound/github/lockfile-source.ts";
import { InMemoryReleaseCache } from "./adapters/outbound/in-memory/release-cache.ts";
import { InMemoryScanRepository } from "./adapters/outbound/in-memory/scan-repository.ts";
import { KevCatalog } from "./adapters/outbound/kev/exploited-catalog.ts";
import { ChatCompletionsSummarizer } from "./adapters/outbound/llm/chat-completions.ts";
import { readSummaryPrompt } from "./adapters/outbound/llm/summary-prompt.ts";
import { PACKAGE_LOCK, readPackageLock } from "./adapters/outbound/npm/package-lock.ts";
import { NpmRegistry } from "./adapters/outbound/npm/registry.ts";
import { npmVersionScheme } from "./adapters/outbound/npm/version-scheme.ts";
import { osvAdvisoryIds } from "./adapters/outbound/osv/advisory-ids.ts";
import { OsvAdvisorySource } from "./adapters/outbound/osv/advisory-source.ts";
import { uuidV7Ids } from "./adapters/outbound/system.ts";
import type { Logger, ScanRepository } from "./application/ports.ts";
import { ScanRunner } from "./application/scan-runner.ts";
import { ScanService } from "./application/scan-service.ts";
import { type Settings, settingsFrom } from "./config.ts";

const PAGE_DIR = join(import.meta.dirname, "..", "web", "dist");

function lockfileSourceOf({ token, limits }: Settings, logger: Logger): GitHubLockfileSource {
  return new GitHubLockfileSource({
    fetch,
    token,
    timeoutMs: limits.githubTimeoutMs,
    format: { path: PACKAGE_LOCK, read: (text) => readPackageLock(text, logger) },
  });
}

function advisorySourceOf({ limits }: Settings, logger: Logger): OsvAdvisorySource {
  return new OsvAdvisorySource({
    fetch,
    logger,
    ids: osvAdvisoryIds,
    timeoutMs: limits.osvTimeoutMs,
    detailsAtOnce: limits.osvDetailsAtOnce,
  });
}

function registryOf({ limits }: Settings, logger: Logger): NpmRegistry {
  return new NpmRegistry({
    fetch,
    logger,
    cache: new InMemoryReleaseCache({ maxAgeMs: limits.registryCacheMs, maxNames: limits.registryCacheNames }),
    timeoutMs: limits.registryTimeoutMs,
    atOnce: limits.registryAtOnce,
  });
}

// No model without LLM_MODEL: the plan keeps its own words. With one, the summary prompt is read here, once.
function summarizerOf({ model, limits, summaryLimits }: Settings): ChatCompletionsSummarizer | undefined {
  if (!model) return undefined;
  return new ChatCompletionsSummarizer({
    fetch,
    ...model,
    prompt: readSummaryPrompt(),
    timeoutMs: limits.llmTimeoutMs,
    limits: summaryLimits,
  });
}

function runnerOf(settings: Settings, scans: ScanRepository, logger: Logger): ScanRunner {
  return new ScanRunner({
    scans,
    lockfiles: lockfileSourceOf(settings, logger),
    advisories: advisorySourceOf(settings, logger),
    catalog: new KevCatalog({ fetch, timeoutMs: settings.limits.kevTimeoutMs }),
    registry: registryOf(settings, logger),
    summarizer: summarizerOf(settings),
    scheme: npmVersionScheme,
    logger,
    maxRegistryNames: settings.limits.maxRegistryNames,
    summaryLimits: settings.summaryLimits,
  });
}

const settings = settingsFrom(process.env);
const logger: Logger = console;
const scans = new InMemoryScanRepository({ logger });
const service = new ScanService({ scans, runner: runnerOf(settings, scans, logger), ids: uuidV7Ids });
const page = readBuiltPage(PAGE_DIR);
if (!page) logger.warn("The page is not built, so only the API is served. Run npm run build to serve it.");
const app = buildServer({ service, logger, addresses: gitHubAddressScheme, page });

console.log(`Shortlist listening on ${await app.listen({ host: LISTEN_HOST, port: settings.port })}`);
