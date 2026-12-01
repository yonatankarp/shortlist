// Hand-written helpers for the HTTP server's tests: requests to the scan API, a built page in a temporary folder,
// and a request with the Host header chosen, sent to a listening server.
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FastifyInstance } from "fastify";
import { LISTEN_HOST } from "../src/adapters/inbound/http/server.ts";
import { type Harness, NO_SCAN_HAS_THIS_ID } from "./application-support.ts";

export const EXPRESS_URL = "https://github.com/expressjs/express";

// The routes over the wired use cases.
export type Api = Harness & { readonly app: App };
export type App = FastifyInstance;

export const start = (app: App, payload: object = { url: EXPRESS_URL }) => app.inject({ method: "POST", url: "/api/scans", payload });
export const read = (app: App, id: string) => app.inject({ method: "GET", url: `/api/scans/${id}` });
export const events = (app: App, id: string) => app.inject({ method: "GET", url: `/api/scans/${id}/events` });

export async function startedId(app: App): Promise<string> {
  return (await start(app)).json().id;
}

export const INDEX = "<!doctype html><title>Shortlist</title>";
export const SCRIPT = "console.log('page');";

// A build folder as `vite build` leaves it, in a temporary directory.
export function builtPage(): string {
  const dir = mkdtempSync(join(tmpdir(), "built-page-"));
  mkdirSync(join(dir, "assets"));
  writeFileSync(join(dir, "index.html"), INDEX);
  writeFileSync(join(dir, "assets", "index-abc.js"), SCRIPT);
  return dir;
}

// What a listening server answered: its status and its JSON body.
export type HostAnswer = { readonly status: number; readonly body: Readonly<Record<string, unknown>> };

// A GET of path to app, listening, with the Host header given; {port} is the port it listens on. The app is closed
// once it has answered.
export async function withHost(app: App, host: string, path = `/api/scans/${NO_SCAN_HAS_THIS_ID}`): Promise<HostAnswer> {
  const { port } = new URL(await app.listen({ host: LISTEN_HOST, port: 0 }));
  try {
    return await new Promise((resolve, reject) => {
      const sent = request({ host: LISTEN_HOST, port, path, headers: { host: host.replace("{port}", port) } }, (response) => {
        let text = "";
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () => {
          try {
            resolve({ status: response.statusCode ?? 0, body: JSON.parse(text) });
          } catch (error) {
            reject(error); // not JSON, as a page file is: the test fails instead of waiting
          }
        });
      });
      sent.on("error", reject);
      sent.end();
    });
  } finally {
    await app.close();
  }
}
