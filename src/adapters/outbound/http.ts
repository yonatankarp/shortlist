import { ScanFailure } from "../../application/scan-failure.ts";
import { type DataSource, SourceUnavailableFailure } from "../../domain/failure.ts";
import { parseJson } from "./json.ts";

export type Fetch = typeof fetch;

export type SendOptions = {
  readonly source: DataSource;
  readonly timeoutMs: number;
  readonly method?: string;
  readonly headers?: Record<string, string>;
  readonly body?: unknown; // sent as JSON
};

// From this status up, the source failed, not the request.
const SERVER_ERROR = 500;

// Also what a body of the wrong shape means.
export const unavailable = (source: DataSource) => new ScanFailure(SourceUnavailableFailure.of(source));

// The request fetch sends: JSON when there is a body, and given up after the timeout.
function initOf({ timeoutMs, method = "GET", headers = {}, body }: SendOptions): RequestInit {
  const signal = AbortSignal.timeout(timeoutMs);
  if (body === undefined) return { method, headers, signal };
  return { method, headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify(body), signal };
}

// Sends one request within the timeout. A network error, a timeout or a 5xx is the source being
// unavailable; every other answer is returned for the caller to read. The body is read within the same timeout.
// The upstream error is never wrapped, so nothing it says can reach a reason.
export async function send(fetchFn: Fetch, url: string, options: SendOptions): Promise<Response> {
  const response = await fetchFn(url, initOf(options)).catch(() => {
    throw unavailable(options.source);
  });
  if (response.status >= SERVER_ERROR) {
    await discard(response);
    throw unavailable(options.source);
  }
  return response;
}

// Its body is never read into an error, so an upstream message cannot reach a reason or a log.
export async function unexpected(response: Response, source: DataSource): Promise<Error> {
  await discard(response);
  return new Error(`${source} answered HTTP ${response.status}.`);
}

export async function discard(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}

export async function readText(response: Response, source: DataSource): Promise<string> {
  try {
    return await response.text();
  } catch {
    throw unavailable(source);
  }
}

// One JSON request that must succeed.
export async function getJson(fetchFn: Fetch, url: string, options: SendOptions): Promise<unknown> {
  return readJson(await send(fetchFn, url, options), options.source);
}

// An answer that is not ok (a 429 or any other refusal) or a body that is not JSON is the source being unavailable.
export async function readJson(response: Response, source: DataSource): Promise<unknown> {
  if (!response.ok) {
    await discard(response);
    throw unavailable(source);
  }
  const value = parseJson(await readText(response, source));
  if (value === undefined) throw unavailable(source);
  return value;
}
