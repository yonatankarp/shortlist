// Hand-written HTTP helpers for adapter tests: a fetch that answers from recorded or handwritten responses, never
// the network, and a reader for the event stream the server sends.
import assert from "node:assert/strict";
import type { ScanView } from "../src/adapters/inbound/http/present.ts";

export type SentRequest = { readonly url: string; readonly method: string; readonly headers: Headers; readonly body: unknown; readonly signal: AbortSignal | undefined };

export type Route = (request: SentRequest) => Response | Promise<Response>;

export class FakeFetch {
  readonly sent: SentRequest[] = [];
  readonly #routes: Readonly<Record<string, Route>>;

  // Any URL without a route answers 404, as GitHub does for a file that is not there.
  constructor(routes: Record<string, Route>) {
    this.#routes = routes;
  }

  readonly fetch = (async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = String(input);
    const request: SentRequest = {
      url,
      method: init.method ?? "GET",
      headers: new Headers(init.headers),
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
      signal: init.signal ?? undefined,
    };
    this.sent.push(request);
    init.signal?.throwIfAborted();
    const route = this.#routes[url];
    return route ? route(request) : new Response("Not Found", { status: 404 });
  }) as typeof fetch;
}

export const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

// Never answers, but gives up when the request's signal aborts, as fetch does.
export const noAnswer: Route = ({ signal }) =>
  new Promise((_resolve, reject) => signal?.addEventListener("abort", () => reject(signal.reason), { once: true }));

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
