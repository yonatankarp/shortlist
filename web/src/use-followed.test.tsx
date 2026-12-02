import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { completed, finding, queued, running, scanId } from "../../test/page-fixtures.ts";
import { FakeScanApi, openAt } from "./test-support.ts";
import { BEAT, isFinishing, useFollowed } from "./use-followed.ts";

beforeEach(() => openAt("/"));
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("useFollowed", () => {
  test("follows the scan in the address, with each state its stream sends, and the scan being gone", () => {
    const id = scanId();
    openAt(`/scans/${id}`);
    const api = new FakeScanApi();
    const { result } = renderHook(() => useFollowed(api));
    expect(result.current.followed).toEqual({ id });
    api.send(running(1, { id }));
    expect(result.current.followed?.scan?.stepIndex).toBe(1);
    expect(result.current.followed?.watched).toBe(true);
    api.gone();
    expect(result.current.followed?.gone).toBe(true);
  });

  test("on the start page it follows nothing; a started scan is followed at its address, and New scan goes back", () => {
    const api = new FakeScanApi();
    const { result } = renderHook(() => useFollowed(api));
    expect(result.current.followed).toBeUndefined();
    const started = queued();
    act(() => result.current.follow(started));
    expect(result.current.followed).toEqual({ id: started.id, scan: started, watched: true });
    expect(location.pathname).toBe(`/scans/${started.id}`);
    act(() => result.current.newScan());
    expect([result.current.followed, location.pathname]).toEqual([undefined, "/"]);
  });

  test("back and forward follow the scan in the address they lead to", () => {
    const api = new FakeScanApi();
    const { result } = renderHook(() => useFollowed(api));
    const started = queued();
    act(() => result.current.follow(started));
    expect(result.current.followed?.id).toBe(started.id);
    const goneTo = (path: string) =>
      act(() => {
        openAt(path);
        dispatchEvent(new PopStateEvent("popstate"));
      });
    goneTo("/");
    expect(result.current.followed).toBeUndefined();
    goneTo(`/scans/${started.id}`);
    expect(result.current.followed).toEqual({ id: started.id });
  });

  test("a scan watched to the end shows complete for a beat, then the review", () => {
    vi.useFakeTimers();
    const id = scanId();
    openAt(`/scans/${id}`);
    const api = new FakeScanApi();
    const { result } = renderHook(() => useFollowed(api));
    api.send(running(4, { id }));
    api.send(completed([finding({ name: "lodash" })], { id }));
    expect(result.current.followed?.revealed).toBeUndefined();
    act(() => vi.advanceTimersByTime(BEAT));
    expect(result.current.followed?.revealed).toBe(true);
  });
});

describe("isFinishing", () => {
  test("only a completed scan the page watched finish, and not yet revealed, is finishing", () => {
    const done = completed([finding({ name: "lodash" })]);
    expect(isFinishing({ id: done.id, scan: done, watched: true })).toBe(true);
    expect(isFinishing({ id: done.id, scan: done })).toBe(false);
    expect(isFinishing({ id: done.id, scan: done, watched: true, revealed: true })).toBe(false);
    expect(isFinishing({ id: done.id, scan: running(4), watched: true })).toBe(false);
  });
});
