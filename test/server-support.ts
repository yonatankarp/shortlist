// Hand-written helpers for the HTTP server's tests: the scan API on a bare instance and requests to it, a reader for
// the event stream it sends, a built page in a temporary folder, and a request with the Host header chosen, sent to a
// listening server.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Fastify, { type FastifyInstance } from "fastify";
import { gitHubAddressScheme } from "../src/adapters/inbound/github-address.ts";
import { errorAnswers } from "../src/adapters/inbound/http/error-answers.ts";
import type { ScanView } from "../src/adapters/inbound/http/present.ts";
import { scanRoutes } from "../src/adapters/inbound/http/scan-routes.ts";
import { LISTEN_HOST } from "../src/adapters/inbound/http/server.ts";
import type { RepoAddressScheme } from "../src/domain/repo-ref.ts";
import { NO_SCAN_HAS_THIS_ID } from "./application-fakes.ts";
import { type Harness, type Setup, setup } from "./application-support.ts";

export const EXPRESS_URL = "https://github.com/expressjs/express";

// The routes over the wired use cases.
export type Api = Harness & { readonly app: App };
export type App = FastifyInstance;

// The scan API over the wired use cases, on a bare instance, with the error answers its refusals need. A test
// installs any other part on app.
export function scanApi(given: Setup = {}, addresses: RepoAddressScheme = gitHubAddressScheme): Api {
  const wired = setup(given);
  const app = Fastify();
  errorAnswers(app, wired.logger, addresses);
  scanRoutes(app, wired.service, addresses);
  return { ...wired, app };
}

export const start = (app: App, payload: object = { url: EXPRESS_URL }) => app.inject({ method: "POST", url: "/api/scans", payload });
export const read = (app: App, id: string) => app.inject({ method: "GET", url: `/api/scans/${id}` });
export const events = (app: App, id: string) => app.inject({ method: "GET", url: `/api/scans/${id}/events` });

export async function startedId(app: App): Promise<string> {
  return (await start(app)).json().id;
}

const DATA_FIELD = "data: "; // how a server-sent event's data line starts
const EVENT_END = "\n\n"; // a blank line ends each event

// The states an event stream sent, in order.
export const statesOf = (body: string): ScanView[] =>
  body
    .split(EVENT_END)
    .filter(Boolean)
    .map((event) => {
      assert.ok(event.startsWith(DATA_FIELD), event);
      return JSON.parse(event.slice(DATA_FIELD.length)) as ScanView;
    });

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
