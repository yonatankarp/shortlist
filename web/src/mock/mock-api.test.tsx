import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { ScanApi } from "../api.ts";
import { openAt, scanOf, scenario, statusStep } from "../test-support.ts";
import { TICK } from "./fake-api.ts";
import { mockApi } from "./mock-api.ts";
import { FIRST } from "./scenario-catalog.ts";

// The API at an address: the scenarios its starts played, and the scans its stream sent as "status step" lines.
type Called = { readonly played: string[]; readonly seen: string[]; readonly api: ScanApi };

function apiAt(address: string): Called {
  openAt(address);
  const played: string[] = [];
  return { played, seen: [], api: mockApi((name) => played.push(name)) };
}

function watched(called: Called): void {
  called.api.watch(
    "any",
    (scan) => called.seen.push(statusStep(scan)),
    () => called.seen.push("gone"),
  );
}

// Whether a promise has settled once everything already queued has run.
async function settled(promise: Promise<unknown>): Promise<boolean> {
  let done = false;
  void promise.then(
    () => (done = true),
    () => (done = true),
  );
  await vi.runAllTimersAsync();
  return done;
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  vi.useRealTimers();
  openAt();
});

describe("the API mock mode gives the page", () => {
  test("a start plays the scenario the address names, and never answers, since the page starts over on the scan", async () => {
    const { played, api } = apiAt("/?mock=no-lockfile");
    expect(await settled(api.start("github.com/example-org/shop"))).toBe(false);
    expect(played).toEqual(["no-lockfile"]);
  });

  test("with no scenario named, a start plays the first", async () => {
    const { played, api } = apiAt("/?mock");
    await settled(api.start("github.com/example-org/shop"));
    expect(played).toEqual([FIRST]);
  });

  test("a refused start rejects with the server's message, and plays nothing", async () => {
    const { played, api } = apiAt("/?mock=start-refused");
    await expect(api.start("example.com/example-org/shop")).rejects.toThrow(scenario("start-refused").refused);
    expect(played).toEqual([]);
  });

  test("the stream holds the state the address names", () => {
    const called = apiAt(`/scans/${scanOf("typical-repo").id}?mock=typical-repo&speed=1&at=3`);
    watched(called);
    vi.runAllTimers();
    expect(called.seen).toEqual(["running 2"]);
  });

  test("with no state named, the stream plays at the address's pace", () => {
    const called = apiAt(`/scans/${scanOf("typical-repo").id}?mock=typical-repo&speed=2`);
    watched(called);
    vi.advanceTimersByTime(TICK / 2);
    expect(called.seen).toEqual(["queued -", "running 0"]);
  });
});
