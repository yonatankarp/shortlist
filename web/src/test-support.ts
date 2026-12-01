// Queries and fakes the page tests share. Not a test file itself, and only tests import it, so the build never holds it.
import { act, fireEvent, screen, within } from "@testing-library/react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "./api.ts";

// The proportion bar's parts, in order.
export const barParts = (): HTMLElement[] => [...screen.getByRole("img").children] as HTMLElement[];

// The legend's items as they read.
export const legend = (): (string | null)[] => [...(document.querySelector(".legend")?.children ?? [])].map((item) => item.textContent);

// Opens the page at an address, as a fresh load does: no new entry in its history.
export const openAt = (path = "/"): void => history.replaceState(null, "", path);

// A ScanApi that answers each start as told and follows no stream.
export const startingWith = (start: (url: string) => Promise<ScanView>): ScanApi => ({ start, watch: () => () => {} });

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
