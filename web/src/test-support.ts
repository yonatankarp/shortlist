// Queries and fakes the page tests share. Not a test file itself, and only tests import it, so the build never holds it.
import { screen } from "@testing-library/react";

// The proportion bar's parts, in order.
export const barParts = (): HTMLElement[] => [...screen.getByRole("img").children] as HTMLElement[];

// The legend's items as they read.
export const legend = (): (string | null)[] => [...(document.querySelector(".legend")?.children ?? [])].map((item) => item.textContent);
