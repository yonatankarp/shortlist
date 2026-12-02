import type { ScanView } from "../../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "../api.ts";
import type { Played, Scenario } from "./scenario.ts";

// Development only: a ScanApi that plays one recorded scenario back.

export const TICK = 700; // milliseconds per tick at speed 1

// Plays the scenario for any id. Each watch keeps its own timer, so stopping one, as StrictMode does, stops only it.
// Held at a state's index, the stream sends that state alone and stays there; a held `gone` sends the last scan first.
export function scenarioApi({ refused, states }: Scenario, speed: number, held?: number): ScanApi {
  return {
    async start() {
      const first = states[0];
      if (refused !== undefined || !first || !("scan" in first)) throw new Error(refused);
      return first.scan;
    },

    watch(_id, onScan, onGone) {
      return held === undefined ? play(states, speed, onScan, onGone) : hold(states, held, onScan, onGone);
    },
  };
}

type OnScan = (scan: ScanView) => void;

// Sends the state at `held` alone, a `gone` after the last scan before it, and stays there.
function hold(states: readonly Played[], held: number, onScan: OnScan, onGone: () => void): () => void {
  const last = states.slice(0, held + 1).findLast((each) => "scan" in each);
  if (last && "scan" in last) onScan(last.scan);
  if (states[held] && "gone" in states[held]) onGone();
  return () => {};
}

// The stream sends the scan as it is now at once, then every change, each after its ticks.
function play(states: readonly Played[], speed: number, onScan: OnScan, onGone: () => void): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const playFrom = (index: number) => {
    const next = states[index];
    if (!next) return;
    timer = setTimeout(() => {
      if ("scan" in next) onScan(next.scan);
      else onGone();
      playFrom(index + 1);
    }, (next.after * TICK) / speed);
  };
  const now = states[0];
  if (now && "scan" in now) onScan(now.scan);
  playFrom(1);
  return () => clearTimeout(timer);
}
