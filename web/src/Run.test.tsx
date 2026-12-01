import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import { completed, failed, finding, OSV_DOWN, queued, running } from "../../test/page-fixtures.ts";
import type { ScanApi } from "./api.ts";
import { Run, RunKind } from "./Run.tsx";
import { FakeScanApi, marks, steps } from "./test-support.ts";

afterEach(cleanup);

const refused = (): Promise<ScanView> => Promise.reject(new Error("Couldn't reach the server. Try again."));

type Shown = { readonly kind: RunKind; readonly scan: ScanView | undefined; readonly api?: ScanApi; readonly onStarted?: (scan: ScanView) => void };

const show = ({ kind, scan, api = new FakeScanApi(refused), onStarted = () => {} }: Shown) => render(<Run kind={kind} scan={scan} api={api} onStarted={onStarted} />);
const title = () => screen.getByRole("heading", { level: 1 }).textContent;
// The meter's parts, one per step.
const meter = () => [...(document.querySelector(".meter")?.children ?? [])].map((part) => part.className);

describe("a run in progress", () => {
  test("names the repository, counts the step it is at, and marks the steps", () => {
    show({ kind: RunKind.Progress, scan: running(2) });
    expect(title()).toBe("Scanning shop");
    expect(screen.getByText("example-org/shop")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Step 3 of 6");
    expect(marks()).toEqual(["done", "done", "now", "todo", "todo", "todo"]);
    expect(screen.getByRole("listitem", { current: "step" }).textContent).toBe("Checking known exploited, current");
    expect(meter()).toEqual(["on", "on", "half", "", "", ""]);
    expect(screen.getByText("The review opens here when it's ready.")).toBeTruthy();
    expect(document.querySelector(".seal")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  test("a queued scan waits to start, with no step begun", () => {
    show({ kind: RunKind.Progress, scan: queued() });
    expect(screen.getByRole("status").textContent).toBe("Waiting to start");
    expect(marks()).toEqual(["todo", "todo", "todo", "todo", "todo", "todo"]);
    expect(steps().every((step) => step.textContent?.endsWith(", not started"))).toBe(true);
  });
});

describe("a finished run", () => {
  test("shows a check, every step done, and no count", () => {
    show({ kind: RunKind.Finished, scan: completed([finding({ name: "lodash" })]) });
    expect(title()).toBe("Scan complete");
    expect(document.querySelector(".seal.ok")).toBeTruthy();
    expect(marks()).toEqual(["done", "done", "done", "done", "done", "done"]);
    expect(document.querySelector(".meter.ok")).toBeTruthy();
    expect(document.querySelector(".count")).toBeNull();
    expect(screen.queryByText("The review opens here when it's ready.")).toBeNull();
  });

  test("Show what to fix first shows only with somewhere to go, and goes there", () => {
    const scan = completed([finding({ name: "lodash" })]);
    show({ kind: RunKind.Finished, scan });
    expect(screen.queryByRole("button", { name: "Show what to fix first" })).toBeNull();
    cleanup();
    let revealed = 0;
    render(<Run kind={RunKind.Finished} scan={scan} api={new FakeScanApi(refused)} onStarted={() => {}} onReveal={() => revealed++} />);
    fireEvent.click(screen.getByRole("button", { name: "Show what to fix first" }));
    expect(revealed).toBe(1);
  });
});

describe("a failed run", () => {
  test("says why, where it stopped, and marks that step failed", () => {
    show({ kind: RunKind.Failed, scan: failed(OSV_DOWN, { stepIndex: 1 }) });
    expect(title()).toBe("The scan didn't finish");
    expect(document.querySelector(".seal.fail")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toBe(OSV_DOWN);
    expect(screen.getByText("Stopped at step 2 of 6")).toBeTruthy();
    expect(marks()).toEqual(["done", "fail", "todo", "todo", "todo", "todo"]);
    expect(meter()).toEqual(["on", "bad", "", "", "", ""]);
  });

  test("a scan that failed while queued marks no step failed and says nothing about where", () => {
    show({ kind: RunKind.Failed, scan: failed(OSV_DOWN, { stepIndex: null }) });
    expect(marks()).toEqual(["todo", "todo", "todo", "todo", "todo", "todo"]);
    expect(screen.queryByText(/Stopped at/)).toBeNull();
  });

  test("Scan again scans the same repository and hands the new scan on", async () => {
    const again = queued();
    const urls: string[] = [];
    const handed: ScanView[] = [];
    const api = new FakeScanApi(async (url) => {
      urls.push(url);
      return again;
    });
    show({ kind: RunKind.Failed, scan: failed(OSV_DOWN, { stepIndex: 1 }), api, onStarted: (scan) => handed.push(scan) });
    fireEvent.click(screen.getByRole("button", { name: "Scan again" }));
    await waitFor(() => expect(handed).toEqual([again]));
    expect(urls).toEqual(["github.com/example-org/shop"]);
  });

  test("Scan again that cannot start says why, after the reason", async () => {
    show({ kind: RunKind.Failed, scan: failed(OSV_DOWN, { stepIndex: 1 }) });
    fireEvent.click(screen.getByRole("button", { name: "Scan again" }));
    await waitFor(() => expect(screen.getAllByRole("alert").map((alert) => alert.textContent)).toEqual([OSV_DOWN, "Couldn't reach the server. Try again."]));
    expect(title()).toBe("The scan didn't finish");
  });
});

describe("a lost run", () => {
  test("a scan the page never saw has no repository, no steps, and nothing to scan again", () => {
    show({ kind: RunKind.Gone, scan: undefined });
    expect(title()).toBe("We couldn't find this scan");
    expect(screen.getByRole("alert").textContent).toBe("Scans are kept until the server restarts.");
    expect(screen.queryByRole("list", { name: "Steps" })).toBeNull();
    expect(document.querySelector(".eyebrow")).toBeNull();
    expect(screen.queryByRole("button", { name: "Scan again" })).toBeNull();
  });

  test("a scan lost while it ran marks the step it was at failed", () => {
    show({ kind: RunKind.Gone, scan: running(2) });
    expect(marks()).toEqual(["done", "done", "fail", "todo", "todo", "todo"]);
    expect(screen.getByText("Stopped at step 3 of 6")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Scan again" })).toBeTruthy();
  });
});
