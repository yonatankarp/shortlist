// Queries and fakes the page tests share. Not a test file itself, and only tests import it, so the build never holds it.
import { fireEvent, screen, within } from "@testing-library/react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "./api.ts";

// The proportion bar's parts, in order.
export const barParts = (): HTMLElement[] => [...screen.getByRole("img").children] as HTMLElement[];

// The legend's items as they read.
export const legend = (): (string | null)[] => [...(document.querySelector(".legend")?.children ?? [])].map((item) => item.textContent);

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
