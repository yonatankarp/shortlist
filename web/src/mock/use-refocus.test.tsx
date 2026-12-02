import { cleanup, fireEvent, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { useRefocus } from "./use-refocus.ts";

// A button a choice was made from, and a heading a new screen focuses.
type Page = { readonly button: HTMLButtonElement; readonly heading: HTMLHeadingElement };

function page(): Page {
  const button = document.body.appendChild(document.createElement("button"));
  const heading = document.body.appendChild(document.createElement("h1"));
  heading.tabIndex = -1;
  return { button, heading };
}

afterEach(() => {
  cleanup();
  document.body.replaceChildren();
});

describe("the focus after a toolbar choice", () => {
  test("goes back to the element the choice was made from when a new screen focuses its heading", () => {
    const { result } = renderHook(useRefocus);
    const { button, heading } = page();
    result.current.current = button;
    heading.focus();
    expect(document.activeElement).toBe(button);
  });

  test("stays on the heading once a key or a click came after the choice", () => {
    const { result } = renderHook(useRefocus);
    const { button, heading } = page();
    for (const after of [() => fireEvent.keyDown(document.body), () => fireEvent.pointerDown(document.body)]) {
      result.current.current = button;
      after();
      heading.focus();
      expect(document.activeElement).toBe(heading);
      expect(result.current.current).toBeNull();
      button.focus();
    }
  });

  test("stays on the heading with no choice made", () => {
    renderHook(useRefocus);
    const { heading } = page();
    heading.focus();
    expect(document.activeElement).toBe(heading);
  });
});
