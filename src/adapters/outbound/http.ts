export type Fetch = typeof fetch;

// One request: given up after the timeout.
export type RequestOptions = {
  readonly timeoutMs: number;
  readonly method?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown; // sent as JSON
};

// The request fetch sends: JSON when there is a body, and given up when `signal` aborts.
export function initOf({ method = "GET", headers = {}, body }: RequestOptions, signal: AbortSignal): RequestInit {
  if (body === undefined) return { method, headers, signal };
  return { method, headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify(body), signal };
}

// Drops an answer's body unread, so the connection is freed and nothing upstream wrote is kept.
export async function discard(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}
