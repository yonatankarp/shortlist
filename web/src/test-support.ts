// Queries and fakes the page tests share. Not a test file itself, and only tests import it, so the build never holds it.
import { act, type BoundFunctions, fireEvent, type queries, screen, within } from "@testing-library/react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "./api.ts";
import { SCENARIOS } from "./mock/scenario-catalog.ts";
import type { Scenario } from "./mock/scenario.ts";

// The proportion bar's parts, in order.
export const barParts = (): HTMLElement[] => [...screen.getByRole("img").children] as HTMLElement[];

// The legend's items as they read.
export const legend = (): (string | null)[] => [...(document.querySelector(".legend")?.children ?? [])].map((item) => item.textContent);

// Opens the page at an address, as a fresh load does: no new entry in its history.
export const openAt = (path = "/"): void => history.replaceState(null, "", path);

// Types a repository URL on the start page and presses Scan.
export function submitUrl(url: string): void {
  fireEvent.change(screen.getByLabelText("GitHub repository URL"), { target: { value: url } });
  fireEvent.click(screen.getByRole("button", { name: "Scan" }));
}

// The run's steps, and each one's mark: done (a check), now (the spinner), fail (an X) or todo (an empty circle).
export const steps = (): HTMLElement[] => within(screen.getByRole("list", { name: "Steps" })).getAllByRole("listitem");
export const marks = (): (string | undefined)[] => steps().map((item) => [...(item.querySelector(".mark")?.classList ?? [])].find((name) => name !== "mark"));

// One stream the page follows, and whether the page stopped it.
type Watcher = { readonly id: string; readonly onScan: (scan: ScanView) => void; readonly onGone: () => void; closed: boolean };

// A hand-written ScanApi: the test sends the states a stream would, to the newest watcher.
export class FakeScanApi implements ScanApi {
  readonly started: string[] = [];
  readonly watchers: Watcher[] = [];
  readonly #start: (url: string) => Promise<ScanView>;

  constructor(start: (url: string) => Promise<ScanView> = () => Promise.reject(new Error("start was not expected"))) {
    this.#start = start;
  }

  start = (url: string): Promise<ScanView> => {
    this.started.push(url);
    return this.#start(url);
  };

  watch = (id: string, onScan: (scan: ScanView) => void, onGone: () => void): (() => void) => {
    const watcher: Watcher = { id, onScan, onGone, closed: false };
    this.watchers.push(watcher);
    return () => {
      watcher.closed = true;
    };
  };

  #open(): Watcher {
    const watcher = this.watchers.findLast(({ closed }) => !closed);
    if (!watcher) throw new Error("the page follows no stream");
    return watcher;
  }

  send(scan: ScanView): void {
    act(() => this.#open().onScan(scan));
  }

  gone(): void {
    act(() => this.#open().onGone());
  }
}

// A scan as a watcher's line: its status and its step, "-" before the first.
export const statusStep = (scan: ScanView): string => `${scan.status} ${scan.stepIndex ?? "-"}`;

// The page's main heading as it reads.
export const heading = (): string | null => screen.getByRole("heading", { level: 1 }).textContent;

// The page's address: its path and query.
export const address = (): string => `${location.pathname}${location.search}`;

// Mock mode's scenario by its name; a name there is none of is a mistake in the test.
export function scenario(name: string): Scenario {
  const found = SCENARIOS[name];
  if (!found) throw new Error(`no scenario ${name}`);
  return found;
}

// The scan a scenario starts.
export function scanOf(name: string): ScanView {
  const first = scenario(name).states[0];
  if (!first || !("scan" in first)) throw new Error(`${name} has no scan`);
  return first.scan;
}

// The review's headline at a scenario's end, if it ends with one.
export function headlineOf(name: string): string | undefined {
  const last = scenario(name).states.at(-1);
  return last && "scan" in last ? last.scan.report?.headline : undefined;
}

// The mock toolbar, and the choices made in it.
export const toolbar = (): BoundFunctions<typeof queries> => within(screen.getByRole("complementary", { name: "Mock · dev" }));
export const choose = (name: string): void => {
  fireEvent.change(toolbar().getByLabelText("Scenario"), { target: { value: name } });
};
export function jump(label: string): void {
  const select = toolbar().getByLabelText("Jump to");
  fireEvent.change(select, { target: { value: within(select).getByRole("option", { name: label }).getAttribute("value") } });
}
