import { isRefused, SCENARIOS } from "./scenario-catalog.ts";
import type { Scenario } from "./scenario.ts";
import { type AnyAt, type At, AtEnd, AtPlay, AtStart, AtStep, stepsOf } from "./scenario-place.ts";

// Development only: the address is mock mode's whole state, ?mock=<name>&speed=<n>&at=<step|end>, so a link or a
// reload lands on the same screen. `at` holds a state; without it a scan address plays the scenario from the start.

export const SCAN_PATH = "/scans/";

// The pace when the address names none: the recorded one.
export const DEFAULT_SPEED = 1;

// What the address holds: the scenario's name, none for a name there is no scenario of, the pace and the place.
export type View = { readonly name: string | undefined; readonly speed: number; readonly at: At };

// A rule for the place an address's `at` holds in a scenario: that place when the rule applies, or else undefined.
type AtRule = (scenario: Scenario, text: string | null) => AnyAt | undefined;

const ENDS: readonly AnyAt[] = Object.freeze([AtStart.of(), AtEnd.of()]);

// `at` names the start or the end.
const named: AtRule = (_scenario, text) => ENDS.find((at) => at.text === text);

// A refused start has no scan to play: only its start page, before and after the refusal.
const refused: AtRule = (scenario) => (isRefused(scenario) ? AtStart.of() : undefined);

// `at` names a step the scenario has.
const step: AtRule = (scenario, text) => {
  const found = stepsOf(scenario).find(({ count }) => String(count) === text);
  return found && AtStep.of(found.count);
};

// A scan address with no place named plays the scenario.
const played: AtRule = () => (location.pathname.startsWith(SCAN_PATH) ? AtPlay.of() : undefined);

// In order, the first that applies wins; when none does, the address is at the start.
const AT_RULES: readonly AtRule[] = Object.freeze([named, refused, step, played]);

// The place an address's `at` holds in the scenario.
export function atIn(scenario: Scenario, text: string | null): AnyAt {
  for (const rule of AT_RULES) {
    const at = rule(scenario, text);
    if (at) return at;
  }
  return AtStart.of();
}

// The view the address holds.
export function read(): View {
  const params = new URLSearchParams(location.search);
  const name = params.get("mock") ?? "";
  const scenario = SCENARIOS[name];
  const speed = Number(params.get("speed"));
  const at = scenario ? atIn(scenario, params.get("at")) : AtStart.of();
  return { name: scenario ? name : undefined, speed: speed > 0 ? speed : DEFAULT_SPEED, at };
}

// The address that holds the view.
export function addressOf({ name, speed, at }: View): string {
  const scenario = SCENARIOS[name ?? ""];
  const shown = scenario ? at.shownIn(scenario) : at;
  const params = new URLSearchParams({ mock: name ?? "", speed: String(speed) });
  if (shown.named) params.set("at", shown.text);
  return `${pathOf(scenario, shown)}?${params}`;
}

// The address of the scenario's scan, except at the start, which is the start page.
function pathOf(scenario: Scenario | undefined, shown: At): string {
  const first = scenario?.states[0];
  return shown.onScanPage && first && "scan" in first ? `${SCAN_PATH}${encodeURIComponent(first.scan.id)}` : "/";
}
