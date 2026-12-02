import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { address, openAt, scanOf } from "../test-support.ts";
import { AtEnd, AtPlay } from "./scenario-place.ts";
import { useRemount } from "./use-remount.ts";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  openAt();
});

describe("remounting the page from mock mode's address", () => {
  test("a link to a scenario is written over as mock mode writes it", () => {
    openAt("/?mock=no-lockfile&at=end");
    renderHook(useRemount);
    expect(address()).toBe(`/scans/${scanOf("no-lockfile").id}?mock=no-lockfile&speed=1&at=end`);
  });

  test("an address with no scenario is left as it is", () => {
    openAt("/?mock");
    renderHook(useRemount);
    expect(address()).toBe("/?mock");
  });

  test("going to a view writes its address in place and starts the page over", () => {
    const replace = vi.spyOn(history, "replaceState");
    const { result } = renderHook(useRemount);
    const before = result.current.run;
    act(() => result.current.go({ name: "typical-repo", speed: 2, at: AtEnd.of() }));
    expect(address()).toBe(`/scans/${scanOf("typical-repo").id}?mock=typical-repo&speed=2&at=end`);
    expect(replace).toHaveBeenCalledOnce();
    expect(result.current.run).toBe(before + 1);
  });

  test("going to a view as a new entry pushes its address", () => {
    const push = vi.spyOn(history, "pushState");
    const { result } = renderHook(useRemount);
    act(() => result.current.go({ name: "typical-repo", speed: 1, at: AtPlay.of() }, "pushState"));
    expect(push).toHaveBeenCalledOnce();
    expect(address()).toBe(`/scans/${scanOf("typical-repo").id}?mock=typical-repo&speed=1`);
  });

  test("back or forward starts the page over", () => {
    const { result } = renderHook(useRemount);
    const before = result.current.run;
    act(() => {
      dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(result.current.run).toBe(before + 1);
  });
});
