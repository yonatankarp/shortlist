// The server's settings, read once from the environment by the composition root. Each limit defaults to its adapter's
// or the domain's named default. Product rules, such as how many changes Do now shows, are not here: they
// stay constants.
import { DEFAULT_PORT } from "./adapters/inbound/http/server.ts";
import { GITHUB_TIMEOUT_MS } from "./adapters/outbound/github/lockfile-source.ts";
import { KEV_TIMEOUT_MS } from "./adapters/outbound/kev/exploited-catalog.ts";
import { CHAT_TIMEOUT_MS } from "./adapters/outbound/llm/chat-completions.ts";
import { type ChatCompletionsConfig, chatCompletionsConfig } from "./adapters/outbound/llm/chat-completions-config.ts";
import { REGISTRY_CACHE_MS, REGISTRY_CACHE_NAMES } from "./adapters/outbound/in-memory/release-cache.ts";
import { REGISTRY_AT_ONCE, REGISTRY_TIMEOUT_MS } from "./adapters/outbound/npm/registry.ts";
import { DETAILS_AT_ONCE, OSV_TIMEOUT_MS } from "./adapters/outbound/osv/advisory-source.ts";
import { MAX_REGISTRY_NAMES } from "./domain/registry-names.ts";
import { SUMMARY_LIMITS } from "./domain/summary.ts";
import type { SummaryLimits } from "./domain/summary-check.ts";

// The longest any request to a source may take.
const MAX_TIMEOUT_MS = 120_000;
// The most requests to one source in flight at once.
const MAX_AT_ONCE = 50;
// The smallest limit: 0 would let nothing through.
const MIN_LIMIT = 1;
// The highest TCP port.
const MAX_PORT = 65_535;
// Port 0 takes any free one.
const ANY_FREE_PORT = 0;

export type Environment = Readonly<Record<string, string | undefined>>;

type Limit = { readonly variable: string; readonly fallback: number; readonly min?: number; readonly max?: number };

const LIMITS = {
  githubTimeoutMs: { variable: "GITHUB_TIMEOUT_MS", fallback: GITHUB_TIMEOUT_MS, max: MAX_TIMEOUT_MS },
  osvTimeoutMs: { variable: "OSV_TIMEOUT_MS", fallback: OSV_TIMEOUT_MS, max: MAX_TIMEOUT_MS },
  osvDetailsAtOnce: { variable: "OSV_DETAILS_AT_ONCE", fallback: DETAILS_AT_ONCE, max: MAX_AT_ONCE },
  kevTimeoutMs: { variable: "KEV_TIMEOUT_MS", fallback: KEV_TIMEOUT_MS, max: MAX_TIMEOUT_MS },
  registryTimeoutMs: { variable: "REGISTRY_TIMEOUT_MS", fallback: REGISTRY_TIMEOUT_MS, max: MAX_TIMEOUT_MS },
  registryAtOnce: { variable: "REGISTRY_AT_ONCE", fallback: REGISTRY_AT_ONCE, max: MAX_AT_ONCE },
  registryCacheMs: { variable: "REGISTRY_CACHE_MS", fallback: REGISTRY_CACHE_MS },
  registryCacheNames: { variable: "REGISTRY_CACHE_NAMES", fallback: REGISTRY_CACHE_NAMES },
  maxRegistryNames: { variable: "MAX_REGISTRY_NAMES", fallback: MAX_REGISTRY_NAMES },
  llmTimeoutMs: { variable: "LLM_TIMEOUT_MS", fallback: CHAT_TIMEOUT_MS, max: MAX_TIMEOUT_MS },
  summaryMaxLineLength: { variable: "SUMMARY_MAX_LINE_LENGTH", fallback: SUMMARY_LIMITS.maxLineLength },
  summaryMaxSentences: { variable: "SUMMARY_MAX_SENTENCES", fallback: SUMMARY_LIMITS.maxSentences },
} as const satisfies Record<string, Limit>;

const PORT: Limit = Object.freeze({ variable: "PORT", fallback: DEFAULT_PORT, min: ANY_FREE_PORT, max: MAX_PORT });

export type Limits = { readonly [name in keyof typeof LIMITS]: number };

const WHOLE_NUMBER = /^\d+$/; // Number() would also take 1e3, 0x10 and " 8 "

// One limit: its default when unset or empty, else a whole number from its minimum up to its maximum. The error
// names the variable and the rule, never the value.
function limitFrom(env: Environment, limit: Limit): number {
  const { variable, fallback, min = MIN_LIMIT, max = Number.MAX_SAFE_INTEGER } = limit;
  const raw = env[variable];
  if (!raw) return fallback;
  const value = WHOLE_NUMBER.test(raw) ? Number(raw) : Number.NaN;
  if (!(value >= min && value <= max)) throw new Error(`${variable} must be a whole number from ${min} to ${max}.`);
  return value;
}

// Every limit from the environment. Throws, so the server does not start, for a value that is not one. Each key is
// named, so the type checker sees every limit set, with no cast; a key missing or misspelled does not compile.
export function limitsFrom(env: Environment): Limits {
  const read = (limit: Limit): number => limitFrom(env, limit);
  return Object.freeze({
    githubTimeoutMs: read(LIMITS.githubTimeoutMs),
    osvTimeoutMs: read(LIMITS.osvTimeoutMs),
    osvDetailsAtOnce: read(LIMITS.osvDetailsAtOnce),
    kevTimeoutMs: read(LIMITS.kevTimeoutMs),
    registryTimeoutMs: read(LIMITS.registryTimeoutMs),
    registryAtOnce: read(LIMITS.registryAtOnce),
    registryCacheMs: read(LIMITS.registryCacheMs),
    registryCacheNames: read(LIMITS.registryCacheNames),
    maxRegistryNames: read(LIMITS.maxRegistryNames),
    llmTimeoutMs: read(LIMITS.llmTimeoutMs),
    summaryMaxLineLength: read(LIMITS.summaryMaxLineLength),
    summaryMaxSentences: read(LIMITS.summaryMaxSentences),
  });
}

type SettingsFields = {
  readonly limits: Limits;
  readonly model: ChatCompletionsConfig | undefined;
  readonly port: number;
  readonly token: string | undefined;
};

// The server's settings: its limits, the model (none without LLM_MODEL), its port, and the GitHub token, which only
// raises GitHub's rate limit.
export class Settings {
  readonly limits: Limits;
  readonly model: ChatCompletionsConfig | undefined;
  readonly port: number;
  readonly token: string | undefined;

  private constructor({ limits, model, port, token }: SettingsFields) {
    this.limits = limits;
    this.model = model;
    this.port = port;
    this.token = token;
  }

  static of(fields: SettingsFields): Settings {
    return Object.freeze(new Settings(fields));
  }

  get summaryLimits(): SummaryLimits {
    const { summaryMaxLineLength, summaryMaxSentences } = this.limits;
    return Object.freeze({ maxLineLength: summaryMaxLineLength, maxSentences: summaryMaxSentences });
  }
}

// Every setting, read here from the environment, once. Throws, so the server does not start, for a limit or port that
// is not a whole number in range, or a model setting chatCompletionsConfig refuses.
export function settingsFrom(env: Environment): Settings {
  return Settings.of({
    limits: limitsFrom(env),
    model: chatCompletionsConfig(env),
    port: limitFrom(env, PORT),
    token: env.GITHUB_TOKEN || undefined,
  });
}
