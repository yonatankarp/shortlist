import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import { completed, failed, finding, OSV_DOWN, queued, running, scanId } from "../../test/page-fixtures.ts";
import type { ScanApi } from "./api.ts";
import { App, BEAT } from "./App.tsx";
import { marks, steps, submitUrl } from "./test-support.ts";

const NO_LOCKFILE = "No package-lock.json at the repository root. Only npm's package-lock.json is read: run npm install, commit package-lock.json and scan again.";

type Watcher = { readonly id: string; readonly onScan: (scan: ScanView) => void; readonly onGone: () => void; closed: boolean };

// A hand-written ScanApi: the test sends the states a stream would, to the newest watcher.
class FakeScanApi implements ScanApi {
  readonly started: string[] = [];
  readonly watchers: Watcher[] = [];
  readonly #start: (url: string) => Promise<ScanView>;

  constructor(start: (url: string) => Promise<ScanView> = () => Promise.reject(new Error("start was not expected"))) {
    this.#start = start;
  }

  start = (url: string): Promise<ScanView> => {
    this.started.push(url);
    return this.#start(url);
  };

  watch = (id: string, onScan: (scan: ScanView) => void, onGone: () => void): (() => void) => {
    const watcher: Watcher = { id, onScan, onGone, closed: false };
    this.watchers.push(watcher);
    return () => {
      watcher.closed = true;
    };
  };

  #open(): Watcher {
    const watcher = this.watchers.findLast(({ closed }) => !closed);
    if (!watcher) throw new Error("the page follows no stream");
    return watcher;
  }

  send(scan: ScanView): void {
    act(() => this.#open().onScan(scan));
  }

  gone(): void {
    act(() => this.#open().onGone());
  }
}

const openAt = (id?: string, search = "") => history.replaceState(null, "", `${id ? `/scans/${id}` : "/"}${search}`);
const show = (api: ScanApi) => render(<App api={api} />);
const stepsShown = () => steps().map((item) => item.textContent);

beforeEach(() => openAt());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("Requirement: The start page", () => {
  test("Scenario: Scan started", async () => {
    const started = queued({ name: "express" });
    const api = new FakeScanApi(async () => started);
    show(api);
    submitUrl("github.com/expressjs/express");
    expect(await screen.findByRole("heading", { name: "Scanning express" })).toBeTruthy();
    expect(api.started).toEqual(["github.com/expressjs/express"]);
    expect(location.pathname).toBe(`/scans/${started.id}`);
    // The heading shows on render; the stream is opened by an effect after it, so wait for that too.
    await waitFor(() => expect(api.watchers.at(-1)?.id).toBe(started.id));
  });

  test("Scenario: URL rejected", async () => {
    const message = "Only github.com repositories can be scanned. Paste the repository's URL, for example https://github.com/expressjs/express.";
    show(new FakeScanApi(() => Promise.reject(new Error(message))));
    submitUrl("example.com/a/b");
    expect((await screen.findByRole("alert")).textContent).toBe(message);
    expect(screen.getByRole("heading", { name: "Which dependency updates come first?" })).toBeTruthy();
    expect(location.pathname).toBe("/");
  });

  test("the start page has no New scan button and no example links", () => {
    show(new FakeScanApi());
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Which dependency updates come first?");
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
  });

  test("Scenario: Back and forward", async () => {
    const started = queued({ name: "express" });
    const api = new FakeScanApi(async () => started);
    show(api);
    submitUrl("github.com/expressjs/express");
    expect(await screen.findByRole("heading", { name: "Scanning express" })).toBeTruthy();
    act(() => history.back());
    expect(await screen.findByRole("heading", { name: "Which dependency updates come first?" })).toBeTruthy();
    act(() => history.forward());
    await waitFor(() => expect(api.watchers.filter(({ closed }) => !closed)).toHaveLength(1));
    api.send(running(1, { id: started.id, name: "express" }));
    expect(screen.getByRole("heading", { name: "Scanning express" })).toBeTruthy();
    expect(location.pathname).toBe(`/scans/${started.id}`);
  });

  test("mock mode's query stays on every address the page moves to, so a reload stays in the scenario", async () => {
    openAt(undefined, "?mock=typical-repo&speed=4");
    const started = queued({ name: "express" });
    show(new FakeScanApi(async () => started));
    submitUrl("github.com/expressjs/express");
    await screen.findByRole("heading", { name: "Scanning express" });
    expect(`${location.pathname}${location.search}`).toBe(`/scans/${started.id}?mock=typical-repo&speed=4`);
    fireEvent.click(screen.getByRole("button", { name: "New scan" }));
    expect(`${location.pathname}${location.search}`).toBe("/?mock=typical-repo&speed=4");
  });

  test("other query parameters are not carried over", async () => {
    openAt(undefined, "?utm=x");
    const started = queued();
    show(new FakeScanApi(async () => started));
    submitUrl("github.com/example-org/shop");
    await screen.findByRole("heading", { name: "Scanning shop" });
    expect(location.search).toBe("");
  });
});

describe("Requirement: The run screen", () => {
  test("Scenario: Queued", () => {
    const id = scanId();
    openAt(id);
    const api = new FakeScanApi();
    show(api);
    api.send(queued({ id }));
    expect(screen.getByRole("status").textContent).toBe("Waiting to start");
    expect(stepsShown().every((step) => step?.endsWith(", not started"))).toBe(true);
    expect(marks()).toEqual(["todo", "todo", "todo", "todo", "todo", "todo"]);
  });

  test("the current step moves as states arrive, and the status says so", () => {
    const id = scanId();
    openAt(id);
    const api = new FakeScanApi();
    show(api);
    api.send(running(0, { id }));
    expect(screen.getByRole("listitem", { current: "step" }).textContent).toBe("Reading package-lock.json, current");
    api.send(running(4, { id }));
    expect(screen.getByRole("listitem", { current: "step" }).textContent).toBe("Ranking, current");
    expect(screen.getByRole("status").textContent).toBe("Step 5 of 6");
  });
});

describe("Requirement: A plain, calm page", () => {
  test("Scenario: Running scan", () => {
    const id = scanId();
    openAt(id);
    const api = new FakeScanApi();
    show(api);
    api.send(running(2, { id }));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Scanning shop");
    expect(screen.getByRole("status").textContent).toBe("Step 3 of 6");
    expect(stepsShown()).toEqual([
      "Reading package-lock.json, done",
      "Looking up advisories, done",
      "Checking known exploited, current",
      "Finding the right updates, not started",
      "Ranking, not started",
      "Writing the summary, not started",
    ]);
    expect(marks()).toEqual(["done", "done", "now", "todo", "todo", "todo"]);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("Requirement: The end of a run", () => {
  test("Scenario: Scan finishes", () => {
    vi.useFakeTimers();
    const id = scanId();
    openAt(id);
    const api = new FakeScanApi();
    show(api);
    api.send(running(4, { id }));
    api.send(completed([finding({ name: "lodash" })], { id }));
    // A short beat that shows the scan is done, then the review on its own.
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Scan complete");
    expect(stepsShown().every((step) => step?.endsWith(", done"))).toBe(true);
    expect(marks()).toEqual(["done", "done", "done", "done", "done", "done"]);
    expect(screen.getByRole("button", { name: "Show what to fix first" })).toBeTruthy();
    act(() => vi.advanceTimersByTime(BEAT));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Make 1 update");
    expect(screen.queryByRole("list", { name: "Steps" })).toBeNull();
  });

  test("Show what to fix first opens the review at once", () => {
    const id = scanId();
    openAt(id);
    const api = new FakeScanApi();
    show(api);
    api.send(running(4, { id }));
    api.send(completed([finding({ name: "lodash" })], { id }));
    fireEvent.click(screen.getByRole("button", { name: "Show what to fix first" }));
    expect(screen.getByRole("heading", { name: "Start here" })).toBeTruthy();
  });

  test("Scenario: Failed scan", async () => {
    const lost = failed(OSV_DOWN, { stepIndex: 1 });
    openAt(lost.id);
    const again = queued();
    const api = new FakeScanApi(async () => again);
    show(api);
    api.send(lost);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("The scan didn't finish");
    expect(screen.getByRole("alert").textContent).toBe(OSV_DOWN);
    expect(screen.getByText("Stopped at step 2 of 6")).toBeTruthy();
    expect(stepsShown()).toEqual([
      "Reading package-lock.json, done",
      "Looking up advisories, failed",
      "Checking known exploited, not started",
      "Finding the right updates, not started",
      "Ranking, not started",
      "Writing the summary, not started",
    ]);
    expect(marks()).toEqual(["done", "fail", "todo", "todo", "todo", "todo"]);
    // Scan again scans the same repository.
    fireEvent.click(screen.getByRole("button", { name: "Scan again" }));
    expect(await screen.findByRole("heading", { name: "Scanning shop" })).toBeTruthy();
    expect(api.started).toEqual(["github.com/example-org/shop"]);
    expect(location.pathname).toBe(`/scans/${again.id}`);
  });

  test("a scan that fails while queued marks no step failed", () => {
    const lost = failed(NO_LOCKFILE, { stepIndex: null });
    openAt(lost.id);
    const api = new FakeScanApi();
    show(api);
    api.send(lost);
    expect(screen.getByRole("alert").textContent).toBe(NO_LOCKFILE);
    expect(marks()).toEqual(["todo", "todo", "todo", "todo", "todo", "todo"]);
    expect(screen.queryByText(/Stopped at/)).toBeNull();
  });

  test("Scan again that cannot start says why and stays", async () => {
    const lost = failed(OSV_DOWN, { stepIndex: 1 });
    openAt(lost.id);
    const api = new FakeScanApi(() => Promise.reject(new Error("Couldn't reach the server. Try again.")));
    show(api);
    api.send(lost);
    fireEvent.click(screen.getByRole("button", { name: "Scan again" }));
    // Announced: the reason above is an alert already, and this message arrives after it.
    await waitFor(() => expect(screen.getAllByRole("alert").map((alert) => alert.textContent)).toEqual([OSV_DOWN, "Couldn't reach the server. Try again."]));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("The scan didn't finish");
  });

  test("New scan in the bar goes back to the start page", () => {
    const lost = failed(NO_LOCKFILE);
    openAt(lost.id);
    const api = new FakeScanApi();
    show(api);
    api.send(lost);
    fireEvent.click(screen.getByRole("button", { name: "New scan" }));
    expect(screen.getByRole("heading", { name: "Which dependency updates come first?" })).toBeTruthy();
    expect(location.pathname).toBe("/");
  });
});

describe("Requirement: The page follows the scan's stream", () => {
  test("Scenario: Stream ends", () => {
    const id = scanId();
    openAt(id);
    const api = new FakeScanApi();
    show(api);
    // Opened after it finished: straight to the review, with no beat.
    api.send(completed([finding({ name: "lodash" })], { id }));
    expect(screen.getByRole("heading", { name: "Start here" })).toBeTruthy();
    expect(screen.queryByText("Scan complete")).toBeNull();
  });

  test("Scenario: Unknown scan", () => {
    openAt(scanId());
    const api = new FakeScanApi();
    show(api);
    api.gone();
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("We couldn't find this scan");
    expect(screen.getByRole("alert").textContent).toBe("Scans are kept until the server restarts.");
    // Nothing is known about it, so there is nothing to scan again: the bar's New scan is the way back.
    expect(screen.queryByRole("button", { name: "Scan again" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "New scan" }));
    expect(location.pathname).toBe("/");
  });

  test("Scenario: Scan lost while running", async () => {
    const lost = running(2);
    openAt(lost.id);
    const again = queued();
    const api = new FakeScanApi(async () => again);
    show(api);
    api.send(lost);
    api.gone();
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("We couldn't find this scan");
    expect(screen.getByRole("alert").textContent).toBe("Scans are kept until the server restarts.");
    expect(marks()).toEqual(["done", "done", "fail", "todo", "todo", "todo"]);
    fireEvent.click(screen.getByRole("button", { name: "Scan again" }));
    expect(await screen.findByRole("heading", { name: "Scanning shop" })).toBeTruthy();
    expect(api.started).toEqual(["github.com/example-org/shop"]);
  });
});
