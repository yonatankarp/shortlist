import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import { join } from "node:path";
import { NO_SCAN_HAS_THIS_ID } from "../test/application-support.ts";

const MAIN = join(import.meta.dirname, "main.ts");
const LISTENING = /^Shortlist listening on (http:\/\/127\.0\.0\.1:\d+)$/m;

type Environment = Readonly<Record<string, string>>;

// The server as a process of its own, with only the settings given: no .env, so no token or model is read.
const serve = (env: Environment): ChildProcess => spawn(process.execPath, [MAIN], { env, stdio: ["ignore", "pipe", "pipe"] });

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
  test("serves the API on 127.0.0.1, at the port PORT gives", async () => {
    const server = serve({ PORT: "0" });
    try {
      const address = await addressOf(server);
      const response = await fetch(`${address}/api/scans/${NO_SCAN_HAS_THIS_ID}`);
      assert.equal(response.status, 404);
      assert.deepEqual(await response.json(), { message: "No scan has this id." });
    } finally {
      await stop(server);
    }
  });

  test("does not start with a setting out of range, and names the variable", async () => {
    const { code, stderr } = await exitOf(serve({ PORT: "0", OSV_TIMEOUT_MS: "120001" }));
    assert.notEqual(code, 0);
    assert.match(stderr, /OSV_TIMEOUT_MS must be a whole number from 1 to 120000\./);
  });
});
