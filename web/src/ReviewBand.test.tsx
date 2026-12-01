import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import { completed, finding, fixedIn, moderate, PACKAGES_CHECKED, refreshable, Severity, skip, SkippedKind, urgent } from "../../test/page-fixtures.ts";
import { ReviewBand } from "./ReviewBand.tsx";
import { barParts, legend } from "./test-support.ts";
import { MIN_PART_WIDTH } from "./bar.ts";

afterEach(cleanup);

// The band of a completed scan's review.
function show(scan: ScanView) {
  if (!scan.report) throw new Error("a completed scan has a report");
  return render(<ReviewBand scan={scan} report={scan.report} />);
}

const heading = () => screen.getByRole("heading", { level: 1 }).textContent;
const LODASH = finding({ name: "lodash", version: "4.17.15", id: "GHSA-lodash", ranges: fixedIn("4.17.21") });

describe("the review's band", () => {
  test("names the repository, and its heading is the presenter's headline, focused", () => {
    show(completed(urgent(2)));
    expect(screen.getByText("example-org/shop").className).toBe("eyebrow");
    const title = screen.getByRole("heading", { level: 1 });
    expect(title.textContent).toBe("Make 2 updates");
    expect(document.activeElement).toBe(title);
    expect(document.querySelector("section.band")?.getAttribute("data-verdict")).toBe("critical");
  });

  test("the context's parts each wrap whole, joined by a dot", () => {
    show(completed(urgent(2)));
    const context = document.querySelector(".context") as HTMLElement;
    expect([...context.querySelectorAll("span")].map((part) => part.textContent)).toEqual(["2 vulnerable packages", "2 of the updates are drop-in"]);
    expect(context.textContent).toBe("2 vulnerable packages · 2 of the updates are drop-in");
  });

  test("the note says what can wait, without a click, and is left out when nothing critical waits", () => {
    show(completed([finding({ name: "a" }), finding({ name: "dev", id: "C", severity: Severity.Critical, dev: true })]));
    expect(document.querySelector(".note")?.textContent).toBe("1 critical advisory can wait because it is only used in development.");
    cleanup();
    show(completed(urgent(1)));
    expect(heading()).toBe("Make 1 update");
    expect(document.querySelector(".note")).toBeNull();
  });

  test("a command in the plan is shown as code", () => {
    show(completed(["minimist", "ini"].map((name) => refreshable(name))));
    fireEvent.click(screen.getByRole("button", { name: "Plan" }));
    const today = screen.getAllByRole("listitem").find((line) => line.textContent?.startsWith("Today:"));
    expect(today?.querySelector("code")?.textContent).toBe("npm update");
  });
});

describe("Requirement: The review page", () => {
  test("Scenario: Plan behind a disclosure", () => {
    const scan = completed(urgent(1));
    show(scan);
    const plan = screen.getByRole("button", { name: "Plan" });
    expect(screen.queryByRole("listitem")).toBeNull();
    fireEvent.click(plan);
    expect(plan.getAttribute("aria-expanded")).toBe("true");
    const lines = within(plan.nextElementSibling as HTMLElement).getAllByRole("listitem");
    expect(lines.map((line) => line.textContent)).toEqual(scan.report?.plan.lines);
    fireEvent.click(plan);
    expect(screen.queryByRole("listitem")).toBeNull();
  });
});

describe("Requirement: A model may reword the plan", () => {
  test("Scenario: AI-written badge", () => {
    const shown = "Today: update lodash to 4.17.21, which closes GHSA-lodash.";
    show(completed([LODASH], { modelLines: ["Today: update [1] to 4.17.21, which closes GHSA-lodash."] }));
    // On the closed disclosure, before the plan is shown.
    const plan = screen.getByRole("button", { name: "Plan AI-written" });
    expect(plan.querySelector(".badge")?.textContent).toBe("AI-written");
    expect(screen.queryByText(shown)).toBeNull();
    fireEvent.click(plan);
    expect(screen.getByText(shown)).toBeTruthy();
  });

  test("Scenario: No model configured", () => {
    show(completed([LODASH]));
    expect(screen.getByRole("button", { name: "Plan" })).toBeTruthy();
    expect(screen.queryByText("AI-written")).toBeNull();
  });
});

describe("Requirement: The proportion bar", () => {
  test("Scenario: Segments sized by count", () => {
    show(completed([...urgent(3), moderate("ms")], { skipped: [skip(SkippedKind.Git, "from-git")] }));
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("3 urgent updates, 1 can wait, 1 skipped");
    expect(barParts().map((part) => [part.dataset.part, part.style.flexGrow])).toEqual([
      ["urgent", "3"],
      ["can-wait", "1"],
      ["skipped", "1"],
    ]);
    // So one skipped item still shows beside hundreds of the others.
    for (const part of barParts()) expect(part.style.minWidth).toBe(MIN_PART_WIDTH);
    expect(legend()).toEqual(["3 urgent updates", "1 can wait", "1 skipped"]);
  });

  test("Scenario: Updates, not packages", () => {
    const fsevents = refreshable("fsevents", { id: "MAL-2023-1", malicious: true, severity: Severity.Unrated });
    const waiting = ["ini", "kind-of"].map((name) => refreshable(name, { severity: Severity.Moderate }));
    show(completed([fsevents, ...urgent(1), ...waiting]));
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("1 remove, 1 urgent update, 1 can wait");
    expect(barParts().map((part) => part.dataset.part)).toEqual(["remove", "urgent", "can-wait"]);
    expect(legend()).toEqual(["1 remove", "1 urgent update", "1 can wait"]);
  });

  test("Scenario: A part with nothing in it", () => {
    show(completed(urgent(2), { skipped: [skip(SkippedKind.Git, "from-git")] }));
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("2 urgent updates, 1 skipped");
    expect(barParts().map((part) => part.dataset.part)).toEqual(["urgent", "skipped"]);
    expect(legend()).toEqual(["2 urgent updates", "1 skipped"]);
  });

  test("with nothing urgent, the bar holds only what can wait", () => {
    show(completed([moderate("ms")]));
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("1 can wait");
    expect(legend()).toEqual(["1 can wait"]);
  });

  test("Scenario: No bar on a clean scan", () => {
    show(completed([], { skipped: [skip(SkippedKind.Git, "from-git")] }));
    expect(heading()).toBe(`No known issues in ${PACKAGES_CHECKED} packages checked`);
    expect(screen.queryByRole("img")).toBeNull();
    expect(document.querySelector(".legend")).toBeNull();
  });
});
