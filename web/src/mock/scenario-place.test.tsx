import { describe, expect, test } from "vitest";
import { scenario } from "../test-support.ts";
import { AtEnd, AtKind, AtPlay, AtStart, AtStep, QUEUED, stepsOf } from "./scenario-place.ts";

describe("where the page is in a scenario", () => {
  test("the steps are each state before the last, by the count the page shows, from the queued one", () => {
    const steps = stepsOf(scenario("typical-repo"));
    expect(steps.map(({ count }) => count)).toEqual([QUEUED, 1, 2, 3, 4, 5, 6]);
    expect(steps.map(({ index }) => index)).toEqual([0, 1, 2, 3, 4, 5, 6]);
    expect(steps[0]?.status).toBe("queued");
    expect(steps[3]?.status).toBe("running");
    expect(stepsOf(scenario("gone-mid-stream")).map(({ count }) => count)).toEqual([QUEUED, 1, 2, 3]);
  });

  test("the end holds the last state, a step the state that shows it, and the start and play hold none", () => {
    const typical = scenario("typical-repo");
    expect(AtEnd.of().heldIn(typical)).toBe(typical.states.length - 1);
    expect(AtStep.of(3).heldIn(typical)).toBe(3);
    expect(AtStep.of(99).heldIn(typical)).toBeUndefined();
    expect(AtStart.of().heldIn(typical)).toBeUndefined();
    expect(AtPlay.of().heldIn(typical)).toBeUndefined();
  });

  test("only the end of a refused start sends the start page's form", () => {
    expect(AtEnd.of().sendsForm(scenario("start-refused"))).toBe(true);
    expect(AtEnd.of().sendsForm(scenario("typical-repo"))).toBe(false);
    expect(AtStart.of().sendsForm(scenario("start-refused"))).toBe(false);
  });

  test("every place is frozen, and written as its kind or its step count", () => {
    const places = [AtStart.of(), AtPlay.of(), AtEnd.of(), AtStep.of(3)];
    for (const at of places) expect(Object.isFrozen(at)).toBe(true);
    expect(places.map(({ kind }) => kind)).toEqual([AtKind.Start, AtKind.Play, AtKind.End, AtKind.Step]);
    expect(places.map(({ text }) => text)).toEqual(["start", "play", "end", "3"]);
  });

  test("play shows a refused start's end, and every other place shows itself", () => {
    const refused = scenario("start-refused");
    const typical = scenario("typical-repo");
    expect(AtPlay.of().shownIn(refused)).toEqual(AtEnd.of());
    expect(AtPlay.of().shownIn(typical)).toEqual(AtPlay.of());
    expect(AtStep.of(3).shownIn(refused)).toEqual(AtStep.of(3));
  });

  test("only the start is on the start page, and only the end and a step are named in the address", () => {
    const places = [AtStart.of(), AtPlay.of(), AtEnd.of(), AtStep.of(3)];
    expect(places.map(({ onScanPage }) => onScanPage)).toEqual([false, true, true, true]);
    expect(places.map(({ named }) => named)).toEqual([false, false, true, true]);
  });
});
