import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { scenario, statusStep } from "../test-support.ts";
import { scenarioApi, TICK } from "./fake-api.ts";
import { DEFAULT_SPEED } from "./mock-address.ts";

// What a watcher saw, as "status step" lines and "gone", and the way to stop it.
type Watched = { readonly seen: string[]; readonly stop: () => void };

function watch(name: string, speed = DEFAULT_SPEED, held?: number): Watched {
  const seen: string[] = [];
  const stop = scenarioApi(scenario(name), speed, held).watch(
    "any",
    (scan) => seen.push(statusStep(scan)),
    () => seen.push("gone"),
  );
  return { seen, stop };
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("the fake API plays a scenario back", () => {
  test("start answers the first state, and the stream sends it at once, then one state a tick", async () => {
    const first = scenario("typical-repo").states[0];
    expect(await scenarioApi(scenario("typical-repo"), DEFAULT_SPEED).start("anything")).toEqual(first && "scan" in first && first.scan);

    const { seen } = watch("typical-repo");
    expect(seen).toEqual(["queued -"]);
    vi.advanceTimersByTime(TICK);
    expect(seen).toEqual(["queued -", "running 0"]);
    vi.advanceTimersByTime(TICK * 5);
    expect(seen).toEqual(["queued -", "running 0", "running 1", "running 2", "running 3", "running 4", "running 5"]);
    vi.advanceTimersByTime(TICK);
    expect(seen.at(-1)).toBe("completed 5");
  });

  test("speed sets the pace", () => {
    const { seen } = watch("typical-repo", 2);
    vi.advanceTimersByTime(TICK / 2);
    expect(seen).toEqual(["queued -", "running 0"]);
  });

  test("the slow last step keeps the scan writing its summary", () => {
    const { seen } = watch("slow-summary");
    vi.advanceTimersByTime(TICK * 7);
    expect(seen.at(-1)).toBe("running 5");
    vi.advanceTimersByTime(TICK * 20);
    expect(seen.at(-1)).toBe("completed 5");
  });

  test("a failure ends the stream failed", () => {
    const { seen } = watch("no-lockfile");
    vi.runAllTimers();
    expect(seen.at(-1)).toBe("failed 0");
  });

  test("a scan gone mid-stream calls onGone and never ends", () => {
    const { seen } = watch("gone-mid-stream");
    vi.runAllTimers();
    expect(seen.at(-1)).toBe("gone");
    expect(seen.some((line) => line.startsWith("completed") || line.startsWith("failed"))).toBe(false);
  });

  test("a refused start rejects with the server's message", async () => {
    const refused = scenario("start-refused").refused;
    expect(refused).toBeTruthy();
    await expect(scenarioApi(scenario("start-refused"), DEFAULT_SPEED).start("anything")).rejects.toThrow(refused);
  });

  test("held at a state, the stream sends that state alone and nothing more", () => {
    const { seen } = watch("typical-repo", 1, 3);
    vi.runAllTimers();
    expect(seen).toEqual(["running 2"]);
  });

  test("held at the end of a lost scan, the stream sends the last state it had, then gone", () => {
    const { seen } = watch("gone-mid-stream", 1, scenario("gone-mid-stream").states.length - 1);
    vi.runAllTimers();
    expect(seen).toEqual(["running 2", "gone"]);
  });

  test("stop sends nothing more", () => {
    const { seen, stop } = watch("typical-repo");
    stop();
    vi.runAllTimers();
    expect(seen).toEqual(["queued -"]);
  });
});
