import { screen } from "@testing-library/react";
import { beforeEach, describe, expect, test, vi } from "vitest";

beforeEach(() => {
  vi.resetModules();
  history.replaceState(null, "", "/");
});

describe("the page's entry", () => {
  test("shows the app in index.html's #root", async () => {
    document.body.innerHTML = `<div id="root"></div>`;
    await import("./main.tsx");
    const heading = await screen.findByRole("heading", { name: "Which dependency updates come first?" });
    expect(heading.closest("#root")).toBeTruthy();
  });

  test("a page without #root says so", async () => {
    document.body.innerHTML = "";
    await expect(import("./main.tsx")).rejects.toThrow("index.html has no #root element.");
  });
});
