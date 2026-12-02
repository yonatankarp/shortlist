import { cleanup, fireEvent, render, within } from "@testing-library/react";
import { createRef, type RefObject } from "react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { choose, jump, scenario, toolbar } from "../test-support.ts";
import type { View } from "./mock-address.ts";
import { NAMES } from "./scenario-catalog.ts";
import { AtEnd, AtPlay, AtStart, AtStep } from "./scenario-place.ts";
import { Toolbar } from "./Toolbar.tsx";

// The toolbar alone over a view: the views its choices go to, and the element it sets for the focus to go back to.
type Shown = { readonly chosen: View[]; readonly refocus: RefObject<HTMLElement | null> };

function shown(view: View): Shown {
  const chosen: View[] = [];
  const refocus = createRef<HTMLElement>();
  render(<Toolbar view={view} go={(next) => chosen.push(next)} refocus={refocus} />);
  return { chosen, refocus };
}

const NONE_CHOSEN: View = { name: undefined, speed: 1, at: AtStart.of() };
const TYPICAL_AT_END: View = { name: "typical-repo", speed: 1, at: AtEnd.of() };

// The scenarios each group of the picker offers, by name.
const offeredIn = (group: string): (string | null)[] =>
  within(toolbar().getByRole("group", { name: group }))
    .getAllByRole("option")
    .map((option) => option.getAttribute("value"));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("the mock toolbar", () => {
  test("the scenario picker offers every scenario, grouped under Finished, Failed and Other", () => {
    shown(NONE_CHOSEN);
    const picker = toolbar().getByLabelText("Scenario");
    const groups = within(picker).getAllByRole("group").map((group) => group.getAttribute("label"));
    expect(groups).toEqual(["Finished", "Failed", "Other"]);
    const offered = within(picker)
      .getAllByRole("option")
      .map((option) => option.getAttribute("value"))
      .filter(Boolean);
    expect(offered.sort()).toEqual([...NAMES].sort());
  });

  test("a scenario's group is that of its last scan: a review is finished, a reason failed, and anything else other", () => {
    shown(NONE_CHOSEN);
    expect(offeredIn("Finished")).toContain("typical-repo");
    expect(offeredIn("Failed")).toContain("no-lockfile");
    expect(offeredIn("Other")).toEqual(expect.arrayContaining(["gone-mid-stream", "start-refused"]));
    expect(toolbar().getByRole("option", { name: scenario("typical-repo").about })).toBeTruthy();
  });

  test("choosing a scenario plays it, at the pace already set", () => {
    const { chosen } = shown({ ...NONE_CHOSEN, speed: 2 });
    choose("no-lockfile");
    expect(chosen).toEqual([{ name: "no-lockfile", speed: 2, at: AtPlay.of() }]);
  });

  test("a speed keeps the scenario and the place", () => {
    const { chosen } = shown(TYPICAL_AT_END);
    fireEvent.click(toolbar().getByRole("radio", { name: "4×" }));
    expect(chosen).toEqual([{ ...TYPICAL_AT_END, speed: 4 }]);
  });

  test("jumping goes to the start, a step or the end, each step named by the count the page shows", () => {
    const { chosen } = shown(TYPICAL_AT_END);
    jump("Start");
    jump("Waiting · queued");
    jump("Step 3 · running");
    jump("End");
    expect(chosen.map(({ at }) => at)).toEqual([AtStart.of(), AtStep.of(0), AtStep.of(3), AtEnd.of()]);
  });

  test("Replay plays the scenario again; with no scenario chosen, Replay and Jump to are off", () => {
    const { chosen } = shown(TYPICAL_AT_END);
    fireEvent.click(toolbar().getByRole("button", { name: "Replay" }));
    expect(chosen).toEqual([{ ...TYPICAL_AT_END, at: AtPlay.of() }]);
    cleanup();

    shown(NONE_CHOSEN);
    expect(toolbar().getByRole("button", { name: "Replay" }).hasAttribute("disabled")).toBe(true);
    expect(toolbar().getByLabelText("Jump to").hasAttribute("disabled")).toBe(true);
    expect(toolbar().getByLabelText("Scenario").hasAttribute("disabled")).toBe(false);
  });

  test("a choice sets the element it was made from for the focus to go back to", () => {
    const { refocus } = shown(TYPICAL_AT_END);
    const select = toolbar().getByLabelText("Jump to");
    select.focus();
    jump("End");
    expect(refocus.current).toBe(select);
  });

  test("Off leaves mock mode for the real API", () => {
    const assign = vi.spyOn(location, "assign").mockImplementation(() => {});
    try {
      shown(TYPICAL_AT_END);
      fireEvent.click(toolbar().getByRole("button", { name: "Off" }));
      expect(assign).toHaveBeenCalledWith("/");
    } finally {
      assign.mockRestore();
    }
  });

  test("it collapses to a pill and opens again", () => {
    shown(TYPICAL_AT_END);
    const toggle = toolbar().getByRole("button", { name: "Mock · dev" });
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(toolbar().queryByLabelText("Scenario")).toBeNull();
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(toolbar().getByLabelText("Scenario")).toBeTruthy();
  });

  test("on a phone it opens only to pick the first scenario", () => {
    vi.stubGlobal("matchMedia", () => ({ matches: true }));
    shown(TYPICAL_AT_END);
    expect(toolbar().getByRole("button", { name: "Mock · dev" }).getAttribute("aria-expanded")).toBe("false");
    cleanup();

    shown(NONE_CHOSEN);
    expect(toolbar().getByRole("button", { name: "Mock · dev" }).getAttribute("aria-expanded")).toBe("true");
    expect(toolbar().getByLabelText("Scenario")).toBeTruthy();
  });
});
