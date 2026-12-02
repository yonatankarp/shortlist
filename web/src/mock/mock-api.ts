import type { ScanApi } from "../api.ts";
import { scenarioApi } from "./fake-api.ts";
import { read } from "./mock-address.ts";
import { FIRST, scenarioOf } from "./scenario-catalog.ts";

// Development only: the API mock mode gives the page. The address picks the scenario, its pace and the state it
// holds, and is read at every call: the page changes it unannounced, on New scan and on back or forward.
export function mockApi(play: (name: string) => void): ScanApi {
  return {
    async start(url) {
      const { name = FIRST, speed } = read();
      await scenarioApi(scenarioOf(name), speed).start(url); // rejects with the message of a refused start
      play(name);
      return new Promise(() => {}); // the page is remounted over the scan, so this one never follows it
    },
    watch(id, onScan, onGone) {
      const { name, speed, at } = read();
      const scenario = scenarioOf(name);
      return scenarioApi(scenario, speed, at.heldIn(scenario)).watch(id, onScan, onGone);
    },
  };
}
