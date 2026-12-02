import { act, cleanup, render } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { openAt } from "../test-support.ts";
import { DEFAULT_SPEED } from "./mock-address.ts";
import { MockMode } from "./mock-mode.tsx";
import { SCENARIOS } from "./scenario-catalog.ts";
import { AtEnd, AtStart, stepsOf } from "./scenario-place.ts";

// Pins every screen mock mode can show, its folds and details all open, by a hash of the page's markup without the
// toolbar: the start page, each step held and the end of every scenario. A changed hash means a screen's markup
// changed; open that address with `npm run dev` to see how.

afterEach(() => {
  cleanup();
  openAt();
});

// How deep disclosures sit inside one another, at most.
const NESTING = 5;

// Opens every closed disclosure on the page, then the ones that opened inside them.
async function openAll(): Promise<void> {
  for (let round = 0; round < NESTING; round++) {
    const closed = [...document.querySelectorAll<HTMLButtonElement>("main button[aria-expanded='false'], section button[aria-expanded='false']")];
    if (closed.length === 0) return;
    await act(async () => closed.forEach((button) => button.click()));
  }
}

const HASH_BYTES = 8; // of the digest, enough to tell screens apart
const HEX_DIGITS = 2; // per byte

const TOOLBAR = ".mockbar";

// The page's markup without the mock toolbar over it, so a scenario added to its picker leaves every screen alone.
function pageMarkup(): string {
  const page = document.body.cloneNode(true) as HTMLElement;
  page.querySelector(TOOLBAR)?.remove();
  return page.innerHTML;
}

// The address's screen, with the ids React makes per render left out.
async function screenAt(address: string): Promise<string> {
  openAt(address);
  render(<MockMode />);
  await act(async () => {});
  await openAll();
  const html = pageMarkup().replace(/«[^»]*»|:r[0-9a-z]+:/g, "id");
  cleanup();
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(html)));
  return Array.from(digest.slice(0, HASH_BYTES), (byte) => byte.toString(16).padStart(HEX_DIGITS, "0")).join("");
}

const addresses = Object.entries(SCENARIOS).flatMap(([name, scenario]) => {
  const steps = stepsOf(scenario).map(({ count }) => count);
  return [AtStart.of().text, ...new Set(steps), AtEnd.of().text].map((at) => `/?mock=${name}&speed=${DEFAULT_SPEED}&at=${at}`);
});

test("every screen mock mode shows keeps its markup", async () => {
  const hashes: Record<string, string> = {};
  for (const address of addresses) hashes[address] = await screenAt(address);
  expect(hashes).toMatchSnapshot();
});
