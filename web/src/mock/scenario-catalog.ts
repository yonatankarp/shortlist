import type { Scenario } from "./scenario.ts";
import scenarios from "./scenarios.json";

// Development only: the recorded scenarios, by name, and how to look one up.

// The JSON's own types are wider than ScanView; a test fails when the file is not what the generator writes.
export const SCENARIOS = scenarios as unknown as Readonly<Record<string, Scenario>>;

export const NAMES: readonly string[] = Object.freeze(Object.keys(SCENARIOS));
export const FIRST = NAMES[0] ?? "";
const NONE: Scenario = Object.freeze({ about: "", states: Object.freeze([]) });

// The scenario by its name, the first one when none is named, and an empty one for a name there is none of.
export const scenarioOf = (name = FIRST): Scenario => SCENARIOS[name] ?? NONE;

// A refused start has no scan, only the server's message.
export const isRefused = (scenario: Scenario | undefined): boolean => scenario?.refused !== undefined;
