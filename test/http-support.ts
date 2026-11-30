// Hand-written HTTP helpers for adapter tests: a fetch that answers from recorded or handwritten responses, never
// the network.

export type SentRequest = { readonly url: string; readonly method: string; readonly headers: Headers; readonly body: unknown; readonly signal: AbortSignal | undefined };

export type Route = (request: SentRequest) => Response | Promise<Response>;

// The body of an OSV.dev querybatch request, as a fake reads it: one query per package version.
type BatchQuery = { readonly package: { readonly name: string; readonly ecosystem: string }; readonly version: string; readonly page_token?: string };
export type QueryBatch = { readonly queries: readonly BatchQuery[] };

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
