import { screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { openAt } from "../test-support.ts";

// The page's entry from mock mode's side: main.test.tsx covers the page without ?mock.

beforeEach(() => {
  vi.resetModules();
  openAt();
});

describe("the page's entry in development", () => {
  test("with ?mock, it shows the page under mock mode, with its toolbar, in index.html's #root", async () => {
    document.body.innerHTML = `<div id="root"></div>`;
    openAt("/?mock");
    await import("../main.tsx");
    const bar = await screen.findByRole("complementary", { name: "Mock · dev" });
    expect(bar.closest("#root")).toBeTruthy();
    expect(within(bar).getByLabelText("Scenario")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Which dependency updates come first?" })).toBeTruthy();
  });
});
