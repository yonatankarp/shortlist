import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { StartPreview } from "./StartPreview.tsx";
import css from "./styles.css?raw";

afterEach(cleanup);

const frame = () => document.querySelector(".preview [aria-hidden='true']") as HTMLElement;

describe("Requirement: The start page", () => {
  test("Scenario: Example review", () => {
    render(<StartPreview />);
    const sentence = screen.getByText("Example result for OWASP/NodeGoat: remove 1 malicious package, then make 19 updates.");
    expect(sentence.classList.contains("sr-only")).toBe(true);
    expect(frame().textContent).toContain("Remove 1 malicious package, then make 19 updates");
    expect(frame().textContent).toContain("OWASP/NodeGoat");
    // Decorative: screen readers hear the sentence instead, and nothing in it takes focus.
    expect(frame().querySelectorAll("a, button, input, select, textarea, summary, [tabindex]")).toHaveLength(0);
  });

  test("Scenario: Example review under reduced motion", () => {
    const reduced = [...css.matchAll(/@media \(prefers-reduced-motion: reduce\) \{([\s\S]*?)\n\}/g)].map(([, rules]) => rules).join("\n");
    expect(reduced).toMatch(/\.preview \*[^{]*\{[^}]*animation: none/);
  });
});

describe("the example's plan", () => {
  test("Do now shows three rows with their tags, then the folded rows", () => {
    render(<StartPreview />);
    const rows = [...frame().querySelectorAll(".a-do .mrow")];
    expect(rows.map((row) => row.querySelector(".t")?.textContent)).toEqual(["Update underscore to 1.13.8", "Update mongodb to 3.1.13", "Replace swig 1.4.2"]);
    expect(rows.map((row) => row.querySelector(".tag")?.textContent)).toEqual(["Drop-in", "May need code changesCode changes", "No fix yet"]);
    expect([...frame().querySelectorAll(".mfold .mrow")].map((row) => row.textContent)).toEqual(["6 more to do now›", "This week · 6›", "60 can wait›", "1 skipped›"]);
  });
});
