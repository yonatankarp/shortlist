import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { completed, failed, finding, OSV_DOWN, queued, running } from "../../test/page-fixtures.ts";
import { Screen } from "./Screen.tsx";
import { FakeScanApi } from "./test-support.ts";
import type { Followed } from "./use-followed.ts";

afterEach(cleanup);

const heading = (followed: Followed | undefined): string | null => {
  render(<Screen followed={followed} api={new FakeScanApi()} onStarted={() => {}} onReveal={() => {}} />);
  return screen.getByRole("heading", { level: 1 }).textContent;
};

describe("Screen", () => {
  test("with no scan followed, the start page", () => {
    expect(heading(undefined)).toBe("Which dependency updates come first?");
  });

  test("a scan the server lost, before anything else", () => {
    const scan = running(2);
    expect(heading({ id: scan.id, scan, gone: true })).toBe("We couldn't find this scan");
  });

  test("before any state arrives, loading", () => {
    render(<Screen followed={{ id: "019a" }} api={new FakeScanApi()} onStarted={() => {}} onReveal={() => {}} />);
    expect(screen.getByText("Loading…")).toBeTruthy();
    expect(screen.queryByRole("heading")).toBeNull();
  });

  test("a scan the page watched finish shows complete; once revealed, or opened finished, the review", () => {
    const done = completed([finding({ name: "lodash" })]);
    expect(heading({ id: done.id, scan: done, watched: true })).toBe("Scan complete");
    cleanup();
    expect(heading({ id: done.id, scan: done, watched: true, revealed: true })).toBe("Make 1 update");
    cleanup();
    expect(heading({ id: done.id, scan: done })).toBe("Make 1 update");
  });

  test("a queued, running or failed scan shows its run", () => {
    for (const scan of [queued(), running(1), failed(OSV_DOWN)]) {
      render(<Screen followed={{ id: scan.id, scan }} api={new FakeScanApi()} onStarted={() => {}} onReveal={() => {}} />);
      expect(screen.getByRole("list", { name: "Steps" })).toBeTruthy();
      cleanup();
    }
  });
});
