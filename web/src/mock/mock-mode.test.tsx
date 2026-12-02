import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { address, choose, heading, headlineOf, jump, openAt, scanOf, scenario, submitUrl, toolbar } from "../test-support.ts";
import { BEAT } from "../use-followed.ts";
import { TICK } from "./fake-api.ts";
import { MockMode } from "./mock-mode.tsx";
import { FIRST } from "./scenario-catalog.ts";

// Mock mode opened at an address, as a link or a reload would.
const showAt = (address: string): void => {
  openAt(address);
  render(<MockMode />);
};
const count = () => screen.getByRole("status").textContent;
const wait = (ms: number) => act(() => vi.advanceTimersByTime(ms));

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  vi.useRealTimers();
  cleanup();
  openAt();
});

describe("the dev-only mock toolbar drives the real page", () => {
  test("with ?mock and no scenario, it shows the start page with the toolbar open", () => {
    showAt("/?mock");
    expect(heading()).toBe("Which dependency updates come first?");
    expect(toolbar().getByRole("button", { name: "Mock · dev" }).getAttribute("aria-expanded")).toBe("true");
  });

  test("choosing a scenario plays it on the scan page, with no URL typed and no Scan pressed", () => {
    showAt("/?mock");
    choose("typical-repo");
    expect(address()).toBe(`/scans/${scanOf("typical-repo").id}?mock=typical-repo&speed=1`);
    expect(count()).toBe("Waiting to start");
    wait(TICK);
    expect(count()).toBe("Step 1 of 6");
    wait(TICK * 6);
    expect(heading()).toBe("Scan complete");
    wait(BEAT);
    expect(heading()).toBe(headlineOf("typical-repo"));
  });

  test("typing a URL and pressing Scan plays the chosen scenario, or the first one when none is chosen", async () => {
    showAt("/?mock=no-lockfile");
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    await act(async () => {});
    expect(location.pathname).toBe(`/scans/${scanOf("no-lockfile").id}`);
    wait(TICK * 2);
    expect(heading()).toBe("The scan didn't finish");
    cleanup();

    showAt("/?mock");
    submitUrl("github.com/expressjs/express");
    await act(async () => {});
    expect(address()).toBe(`/scans/${scanOf(FIRST).id}?mock=${FIRST}&speed=1`);
  });

  test("jump to End shows the final state at once: the review without the finished beat, failed, gone, or refused", async () => {
    showAt("/?mock=typical-repo");
    jump("End");
    expect(heading()).toBe(headlineOf("typical-repo"));
    expect(screen.queryByText("Scan complete")).toBeNull();
    expect(location.search).toBe("?mock=typical-repo&speed=1&at=end");

    choose("no-lockfile");
    jump("End");
    expect(heading()).toBe("The scan didn't finish");
    expect(screen.getByText(/^No package-lock\.json at the repository root\./)).toBeTruthy();

    choose("gone-mid-stream");
    jump("End");
    expect(heading()).toBe("We couldn't find this scan");
    expect(screen.getByRole("list", { name: "Steps" })).toBeTruthy();

    choose("start-refused");
    await act(async () => {});
    expect(heading()).toBe("Which dependency updates come first?");
    expect(screen.getByRole("alert").textContent).toBe(scenario("start-refused").refused);
  });

  test("jumping to a step shows that step and holds it there", () => {
    showAt("/?mock=typical-repo");
    jump("Step 3 · running");
    expect(count()).toBe("Step 3 of 6");
    expect(location.search).toBe("?mock=typical-repo&speed=1&at=3");
    wait(TICK * 20);
    expect(count()).toBe("Step 3 of 6");

    jump("Waiting · queued");
    expect(count()).toBe("Waiting to start");
    jump("Start");
    expect(address()).toBe("/?mock=typical-repo&speed=1");
    expect(heading()).toBe("Which dependency updates come first?");
  });

  test("the URL carries the screen, so a reload or a link lands on exactly it", () => {
    showAt("/?mock=typical-repo&speed=2");
    jump("Step 4 · running");
    const shown = address();
    cleanup();
    showAt(shown);
    expect(count()).toBe("Step 4 of 6");
    expect(address()).toBe(shown);
    cleanup();

    showAt("/?mock=no-lockfile&speed=2&at=end");
    expect(heading()).toBe("The scan didn't finish");
    expect(address()).toBe(`/scans/${scanOf("no-lockfile").id}?mock=no-lockfile&speed=2&at=end`);
    cleanup();

    showAt("/?mock=typical-repo&at=end");
    expect(heading()).toBe(headlineOf("typical-repo"));
    expect(screen.queryByText("Scan complete")).toBeNull();
  });

  test("speed sets the pace of the next play, and stays in the URL", () => {
    showAt("/?mock");
    fireEvent.click(toolbar().getByRole("radio", { name: "4×" }));
    choose("typical-repo");
    expect(location.search).toBe("?mock=typical-repo&speed=4");
    wait(TICK / 4);
    expect(count()).toBe("Step 1 of 6");

    fireEvent.click(toolbar().getByRole("radio", { name: "2×" }));
    expect(location.search).toBe("?mock=typical-repo&speed=2");
    expect(count()).toBe("Waiting to start");
    wait(TICK / 2);
    expect(count()).toBe("Step 1 of 6");
  });

  test("Replay plays the scenario again from the start", () => {
    showAt("/?mock=typical-repo&at=end");
    fireEvent.click(toolbar().getByRole("button", { name: "Replay" }));
    expect(location.search).toBe("?mock=typical-repo&speed=1");
    expect(count()).toBe("Waiting to start");
    wait(TICK);
    expect(count()).toBe("Step 1 of 6");
  });

  test("a choice made from the keyboard keeps the focus in the toolbar, though each new screen focuses its heading", () => {
    showAt("/?mock=typical-repo");
    toolbar().getByLabelText("Jump to").focus();
    jump("Step 3 · running");
    expect(document.activeElement).toBe(toolbar().getByLabelText("Jump to"));
  });
});
