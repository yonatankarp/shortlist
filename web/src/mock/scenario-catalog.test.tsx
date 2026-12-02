import { describe, expect, test } from "vitest";
import { scenario } from "../test-support.ts";
import { FIRST, isRefused, NAMES, SCENARIOS, scenarioOf } from "./scenario-catalog.ts";

describe("the recorded scenarios", () => {
  test("a scenario is found by its name, the first when none is named, and an empty one for a name there is none of", () => {
    expect(NAMES).toEqual(Object.keys(SCENARIOS));
    expect(FIRST).toBe(NAMES[0]);
    expect(scenarioOf("no-lockfile")).toBe(scenario("no-lockfile"));
    expect(scenarioOf()).toBe(scenario(FIRST));
    expect(scenarioOf("nothing-by-this-name")).toEqual({ about: "", states: [] });
    expect(Object.isFrozen(scenarioOf("nothing-by-this-name"))).toBe(true);
    expect(Object.isFrozen(NAMES)).toBe(true);
  });

  test("only a start the server refused is refused", () => {
    expect(isRefused(scenario("start-refused"))).toBe(true);
    expect(isRefused(scenario("no-lockfile"))).toBe(false);
    expect(isRefused(undefined)).toBe(false);
  });
});
