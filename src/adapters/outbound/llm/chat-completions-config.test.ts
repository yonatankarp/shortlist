import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { chatCompletionsConfig } from "./chat-completions-config.ts";

const BASE_URL = "https://models.example.com/v1";

describe("chatCompletionsConfig", () => {
  test("no LLM_MODEL means no model", () => {
    assert.equal(chatCompletionsConfig({}), undefined);
    assert.equal(chatCompletionsConfig({ LLM_MODEL: "", LLM_API_KEY: "sk-secret" }), undefined);
  });

  test("the base URL defaults to a model server on this machine, with no key", () => {
    assert.deepEqual(chatCompletionsConfig({ LLM_MODEL: "test-model" }), { baseUrl: "http://127.0.0.1:11434/v1", model: "test-model", apiKey: undefined });
  });

  test("a trailing slash is dropped, and an empty key is no key", () => {
    assert.deepEqual(chatCompletionsConfig({ LLM_MODEL: "test-model", LLM_BASE_URL: `${BASE_URL}/`, LLM_API_KEY: "" }), { baseUrl: BASE_URL, model: "test-model", apiKey: undefined });
  });

  test("a key is refused over plain HTTP to another machine", () => {
    const withKey = (url: string) => () => chatCompletionsConfig({ LLM_MODEL: "test-model", LLM_BASE_URL: url, LLM_API_KEY: "sk-secret" });
    assert.throws(withKey("http://models.example.com/v1"), { message: "LLM_API_KEY would be sent over plain HTTP. Use an https LLM_BASE_URL, or a server on this machine." });
    assert.equal(withKey("https://models.example.com/v1")()?.apiKey, "sk-secret");
    for (const local of ["http://localhost:11434/v1", "http://127.0.0.1:11434/v1", "http://[::1]:11434/v1"]) assert.equal(withKey(local)()?.baseUrl, local);
  });

  test("a base URL that is not http or https is refused", () => {
    for (const url of ["ftp://models.example.com", "models"]) {
      assert.throws(() => chatCompletionsConfig({ LLM_MODEL: "test-model", LLM_BASE_URL: url, LLM_API_KEY: "sk-secret" }), { message: "LLM_BASE_URL must be an http or https URL." }, url);
    }
  });
});
