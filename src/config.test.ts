import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { type Limits, limitsFrom, settingsFrom } from "./config.ts";

// Each bounded variable, and the limit it sets.
type LimitVariables = Readonly<Record<string, keyof Limits>>;

const TIMEOUTS: LimitVariables = {
  GITHUB_TIMEOUT_MS: "githubTimeoutMs",
  OSV_TIMEOUT_MS: "osvTimeoutMs",
  KEV_TIMEOUT_MS: "kevTimeoutMs",
  REGISTRY_TIMEOUT_MS: "registryTimeoutMs",
  LLM_TIMEOUT_MS: "llmTimeoutMs",
};
const AT_ONCE: LimitVariables = { OSV_DETAILS_AT_ONCE: "osvDetailsAtOnce", REGISTRY_AT_ONCE: "registryAtOnce" };

describe("the server's limits come from the environment", () => {
  test("each limit is its adapter's default when unset or empty", () => {
    assert.deepEqual(limitsFrom({ REGISTRY_AT_ONCE: "" }), {
      githubTimeoutMs: 10_000,
      osvTimeoutMs: 10_000,
      osvDetailsAtOnce: 16,
      kevTimeoutMs: 30_000,
      registryTimeoutMs: 10_000,
      registryAtOnce: 8,
      registryCacheMs: 600_000,
      registryCacheNames: 2_000,
      maxRegistryNames: 150,
      llmTimeoutMs: 30_000,
      summaryMaxLineLength: 200,
      summaryMaxSentences: 2,
    });
  });

  test("a whole number overrides its default", () => {
    const limits = limitsFrom({ REGISTRY_AT_ONCE: "4", LLM_TIMEOUT_MS: "120000", MAX_REGISTRY_NAMES: "1", SUMMARY_MAX_SENTENCES: "3" });
    assert.equal(limits.registryAtOnce, 4);
    assert.equal(limits.llmTimeoutMs, 120_000);
    assert.equal(limits.maxRegistryNames, 1);
    assert.equal(limits.registryCacheNames, 2_000);
    assert.equal(limits.summaryMaxSentences, 3);
    assert.equal(limits.summaryMaxLineLength, 200);
  });

  test("anything but a whole number from 1 up is refused, naming the variable and not the value", () => {
    for (const bad of ["0", "-1", "1.5", "1e3", "0x10", " 8", "10_000", "eight", "99999999999999999999"]) {
      assert.throws(() => limitsFrom({ REGISTRY_CACHE_NAMES: bad }), { message: `REGISTRY_CACHE_NAMES must be a whole number from 1 to ${Number.MAX_SAFE_INTEGER}.` }, bad);
    }
  });

  test("every timeout has its maximum, and one past it is refused", () => {
    for (const [variable, limit] of Object.entries(TIMEOUTS)) {
      assert.equal(limitsFrom({ [variable]: "120000" })[limit], 120_000, variable);
      assert.throws(() => limitsFrom({ [variable]: "120001" }), { message: `${variable} must be a whole number from 1 to 120000.` }, variable);
    }
  });

  test("requests in flight at once are at most 50", () => {
    for (const [variable, limit] of Object.entries(AT_ONCE)) {
      assert.equal(limitsFrom({ [variable]: "50" })[limit], 50, variable);
      assert.throws(() => limitsFrom({ [variable]: "51" }), { message: `${variable} must be a whole number from 1 to 50.` }, variable);
    }
  });

  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(limitsFrom({})));
  });
});

describe("the server's settings come from the environment", () => {
  test("hold the limits and the model, and no model without LLM_MODEL", () => {
    const settings = settingsFrom({ LLM_MODEL: "test-model", OSV_TIMEOUT_MS: "500" });
    assert.equal(settings.limits.osvTimeoutMs, 500);
    assert.deepEqual(settings.model, { baseUrl: "http://127.0.0.1:11434/v1", model: "test-model", apiKey: undefined });
    assert.equal(settingsFrom({}).model, undefined);
    assert.ok(Object.isFrozen(settings));
  });

  test("a model setting the model adapter refuses stops the server from starting", () => {
    assert.throws(() => settingsFrom({ LLM_MODEL: "test-model", LLM_BASE_URL: "ftp://models.example.com" }), { message: "LLM_BASE_URL must be an http or https URL." });
  });

  test("the port is 3000 unless PORT gives one from 0 to 65535", () => {
    assert.equal(settingsFrom({}).port, 3000);
    assert.equal(settingsFrom({ PORT: "" }).port, 3000);
    assert.equal(settingsFrom({ PORT: "0" }).port, 0, "0 takes any free port");
    assert.equal(settingsFrom({ PORT: "65535" }).port, 65_535);
    for (const bad of ["65536", "-1", "80.5", "eight"]) {
      assert.throws(() => settingsFrom({ PORT: bad }), { message: "PORT must be a whole number from 0 to 65535." }, bad);
    }
  });

  test("the GitHub token is GITHUB_TOKEN, and none when unset or empty", () => {
    assert.equal(settingsFrom({ GITHUB_TOKEN: "test-token" }).token, "test-token");
    assert.equal(settingsFrom({ GITHUB_TOKEN: "" }).token, undefined);
    assert.equal(settingsFrom({}).token, undefined);
  });

  test("give the summary's limits from SUMMARY_MAX_LINE_LENGTH and SUMMARY_MAX_SENTENCES", () => {
    assert.deepEqual(settingsFrom({ SUMMARY_MAX_LINE_LENGTH: "120", SUMMARY_MAX_SENTENCES: "3" }).summaryLimits, { maxLineLength: 120, maxSentences: 3 });
    assert.deepEqual(settingsFrom({}).summaryLimits, { maxLineLength: 200, maxSentences: 2 });
  });
});
