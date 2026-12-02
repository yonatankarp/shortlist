import { cleanup, renderHook } from "@testing-library/react";
import { createRef } from "react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { useRoomBelow } from "./use-room-below.ts";

// A ResizeObserver that reports the size once, as it starts observing.
class FitsAtOnce {
  readonly #fit: () => void;

  constructor(fit: () => void) {
    this.#fit = fit;
  }

  observe(): void {
    this.#fit();
  }

  disconnect(): void {}
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  document.body.replaceChildren();
});

describe("room below the page for the toolbar", () => {
  test("the page gets room below for the toolbar, and gives it back when the toolbar goes", () => {
    vi.stubGlobal("ResizeObserver", FitsAtOnce);
    const bar = { current: document.body.appendChild(document.createElement("aside")) };
    renderHook(() => useRoomBelow(bar));
    expect(document.body.style.paddingBottom).toMatch(/^\d+px$/);
    expect(Number.parseInt(document.body.style.paddingBottom)).toBeGreaterThan(0);
    cleanup();
    expect(document.body.style.paddingBottom).toBe("");
  });

  test("with no toolbar shown yet, the page is left as it is", () => {
    vi.stubGlobal("ResizeObserver", FitsAtOnce);
    renderHook(() => useRoomBelow(createRef<HTMLElement>()));
    expect(document.body.style.paddingBottom).toBe("");
  });
});
