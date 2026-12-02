import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { completed, failed, queued, running, scanId } from "../../test/page-fixtures.ts";
import { httpScanApi } from "./api.ts";

type Sent = { readonly path: string; readonly method: string; readonly type: string | null; readonly body: unknown };

// A hand-written fetch: records each request and answers with the response given, never the network.
let sent: Sent[] = [];
let answer: () => Response;
const realFetch = globalThis.fetch;

// A hand-written EventSource: the test plays the server's part.
class FakeEventSource {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSED = 2;
  static last: FakeEventSource | undefined;
  readonly url: string;
  readyState = FakeEventSource.CONNECTING;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(url: string) {
    this.url = url;
    FakeEventSource.last = this;
  }

  close() {
    this.readyState = FakeEventSource.CLOSED;
  }

  send(data: unknown) {
    this.readyState = FakeEventSource.OPEN;
    this.onmessage?.(new MessageEvent("message", { data: JSON.stringify(data) }));
  }

  fail(readyState: number) {
    this.readyState = readyState;
    this.onerror?.();
  }
}
const realEventSource = globalThis.EventSource;

beforeEach(() => {
  sent = [];
  answer = () => Response.json(queued(), { status: 202 });
  globalThis.fetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    sent.push({ path: String(input), method: init.method ?? "GET", type: new Headers(init.headers).get("content-type"), body });
    return answer();
  }) as typeof fetch;
  globalThis.EventSource = FakeEventSource as unknown as typeof EventSource;
});
afterEach(() => {
  globalThis.fetch = realFetch;
  globalThis.EventSource = realEventSource;
});

// A stream the test follows: the states it passed on, how often the scan was gone, the fake stream, and the way to stop.
type Watching = { readonly scans: string[]; readonly gone: () => number; readonly source: FakeEventSource; readonly stop: () => void };

function watch(id: string): Watching {
  const scans: string[] = [];
  let gone = 0;
  const stop = httpScanApi.watch(id, (scan) => scans.push(`${scan.status} ${scan.stepIndex ?? "-"}`), () => gone++);
  const source = FakeEventSource.last;
  if (!source) throw new Error("no stream was opened");
  return { scans, gone: () => gone, source, stop };
}

describe("the page calls the API under /api", () => {
  test("start posts the url", async () => {
    const started = await httpScanApi.start("github.com/expressjs/express");
    expect(started.status).toBe("queued");
    expect(sent).toEqual([{ path: "/api/scans", method: "POST", type: "application/json", body: { url: "github.com/expressjs/express" } }]);
  });

  test("a refusal carries the API's message", async () => {
    answer = () => Response.json({ message: "Only github.com repositories can be scanned." }, { status: 400 });
    await expect(httpScanApi.start("example.com/a/b")).rejects.toThrow("Only github.com repositories can be scanned.");
  });

  test("a server that cannot be reached says so", async () => {
    globalThis.fetch = (() => Promise.reject(new TypeError("Failed to fetch"))) as typeof fetch;
    await expect(httpScanApi.start("github.com/a/b")).rejects.toThrow("Couldn't reach the server. Try again.");
  });
});

describe("Requirement: The page follows the scan's stream", () => {
  test("it opens the scan's events and passes on each state", () => {
    const id = scanId();
    const { scans, source } = watch(id);
    expect(source.url).toBe(`/api/scans/${id}/events`);
    source.send(running(0, { id }));
    source.send(running(1, { id }));
    expect(scans).toEqual(["running 0", "running 1"]);
    expect(source.readyState).toBe(FakeEventSource.OPEN);
  });

  test("Scenario: Stream ends", () => {
    for (const ended of [completed([]), failed("GitHub is unavailable right now. Try again in a few minutes.")]) {
      const { scans, source } = watch(ended.id);
      source.send(ended);
      expect(scans).toEqual([`${ended.status} ${ended.stepIndex ?? "-"}`]);
      expect(source.readyState).toBe(FakeEventSource.CLOSED);
    }
  });

  test("Scenario: Unknown scan", () => {
    const { gone, source } = watch(scanId());
    source.fail(FakeEventSource.CLOSED);
    expect(gone()).toBe(1);
  });

  test("a stream that is reconnecting is not an unknown scan yet", () => {
    const reconnecting = watch(scanId());
    reconnecting.source.send(running(2));
    reconnecting.source.fail(FakeEventSource.CONNECTING);
    expect(reconnecting.scans).toEqual(["running 2"]);
    expect(reconnecting.gone()).toBe(0);
  });

  test("a stream that closes after a running state, before the scan ended, is a scan that is gone", () => {
    const dropped = watch(scanId());
    dropped.source.send(running(2));
    dropped.source.fail(FakeEventSource.CLOSED);
    expect(dropped.gone()).toBe(1);
  });

  test("stopping closes the stream", () => {
    const { source, stop } = watch(scanId());
    stop();
    expect(source.readyState).toBe(FakeEventSource.CLOSED);
  });
});
