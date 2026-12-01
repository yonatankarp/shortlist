import { ScanFailure } from "../../application/scan-failure.ts";
import { type DataSource, SourceUnavailableFailure } from "../../domain/failure.ts";
import { discard, type Fetch, initOf, type RequestOptions } from "./http.ts";
import { parseJson } from "./json.ts";

// A request to a source whose failure fails the scan.
export type SendOptions = RequestOptions & { readonly source: DataSource };

// From this status up, the source failed, not the request.
const SERVER_ERROR = 500;

// Also what a body of the wrong shape means.
export const unavailable = (source: DataSource) => new ScanFailure(SourceUnavailableFailure.of(source));

// Sends one request within the timeout. A network error, a timeout or a 5xx is the source being
// unavailable; every other answer is returned for the caller to read. The body is read within the same timeout.
// The upstream error is never wrapped, so nothing it says can reach a reason.
export async function send(fetchFn: Fetch, url: string, options: SendOptions): Promise<Response> {
  const response = await fetchFn(url, initOf(options, AbortSignal.timeout(options.timeoutMs))).catch(() => {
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
