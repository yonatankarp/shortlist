import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NO_SCAN_HAS_THIS_ID } from "../test/application-support.ts";
import { LISTEN_HOST } from "./adapters/inbound/http/server.ts";
import type { Environment } from "./config.ts";

const MAIN = join(import.meta.dirname, "main.ts");
const LISTENING = /^Shortlist listening on (\S+)$/m;
// A server that has neither listened nor exited by then has hung, and the test fails instead of waiting.
const START_TIMEOUT_MS = 10_000;

// The server as a process of its own, with only the settings given: no .env, so no token or model is read. It runs
// outside the repository, so nothing it reads may depend on the working directory.
const serve = (env: Environment): ChildProcess =>
  spawn(process.execPath, [MAIN], { env, cwd: tmpdir(), stdio: ["ignore", "pipe", "pipe"] });

// A port no one listens on: one the system hands out, then frees.
async function freePort(): Promise<number> {
  const probe = createServer().listen(0, LISTEN_HOST);
  await once(probe, "listening");
  const address = probe.address();
  assert.ok(address !== null && typeof address === "object");
  probe.close();
  await once(probe, "close");
  return address.port;
}

// The address the server prints once it listens. Fails if the server exits first.
function addressOf(server: ChildProcess): Promise<string> {
  const { promise, resolve, reject } = Promise.withResolvers<string>();
  let printed = "";
  server.stdout?.on("data", (chunk) => {
    printed += chunk;
    const address = LISTENING.exec(printed)?.[1];
    if (address) resolve(address);
  });
  server.once("exit", (code) => reject(new Error(`the server exited with ${code} before it listened`)));
  return promise;
}

// Stops the server, and waits until it has exited.
async function stop(server: ChildProcess): Promise<void> {
  if (server.exitCode !== null || server.signalCode !== null) return;
  server.kill();
  await once(server, "exit");
}

// Everything the server wrote to stderr, once it has exited, and the code it exited with.
type Exit = { readonly code: number | null; readonly stderr: string };

// How the server exits. A server that listens instead is stopped, so the test fails rather than waits.
async function exitOf(server: ChildProcess): Promise<Exit> {
  let stderr = "";
  server.stderr?.on("data", (chunk) => (stderr += chunk));
  void addressOf(server).then(() => stop(server), () => undefined);
  const [code] = await once(server, "close");
  return { code, stderr };
}

describe("the composition root", () => {
  test("serves the API on 127.0.0.1, at the port PORT gives", { timeout: START_TIMEOUT_MS }, async (t) => {
    const port = await freePort();
    const server = serve({ PORT: String(port) });
    t.after(() => stop(server));
    const address = await addressOf(server);
    assert.equal(address, `http://${LISTEN_HOST}:${port}`);
    const response = await fetch(`${address}/api/scans/${NO_SCAN_HAS_THIS_ID}`);
    assert.equal(response.status, 404);
    assert.deepEqual(await response.json(), { message: "No scan has this id." });
  });

  test("reads a repository URL as a github.com address", { timeout: START_TIMEOUT_MS }, async (t) => {
    const port = await freePort();
    const server = serve({ PORT: String(port) });
    t.after(() => stop(server));
    const address = await addressOf(server);
    const body = JSON.stringify({ url: "https://example.com/acme/shop" });
    const response = await fetch(`${address}/api/scans`, { method: "POST", headers: { "content-type": "application/json" }, body });
    assert.equal(response.status, 400);
    assert.match((await response.json()).message, /^Only github\.com repositories can be scanned/);
  });

  test("with a model, reads the summary prompt beside its adapter and starts", { timeout: START_TIMEOUT_MS }, async (t) => {
    const port = await freePort();
    const server = serve({ PORT: String(port), LLM_MODEL: "test-model" });
    t.after(() => stop(server));
    assert.equal(await addressOf(server), `http://${LISTEN_HOST}:${port}`);
  });

  test("does not start with a setting out of range, and names the variable", { timeout: START_TIMEOUT_MS }, async (t) => {
    const server = serve({ PORT: "0", OSV_TIMEOUT_MS: "120001" });
    t.after(() => stop(server));
    const { code, stderr } = await exitOf(server);
    assert.equal(code, 1);
    assert.match(stderr, /OSV_TIMEOUT_MS must be a whole number from 1 to 120000\./);
  });
});
