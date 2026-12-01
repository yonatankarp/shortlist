import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { CHECK, CROSS, Disclosure, Icon, Seal, Title, WARN, Warn } from "./ui.tsx";

afterEach(cleanup);

const pathOf = (container: HTMLElement) => container.querySelector("path")?.getAttribute("d");

describe("a screen's title", () => {
  test("takes focus when it appears, so a screen reader announces where the customer is", () => {
    render(<Title id="run-title">Scan complete</Title>);
    const heading = screen.getByRole("heading", { level: 1, name: "Scan complete" });
    expect(heading.id).toBe("run-title");
    expect(document.activeElement).toBe(heading);
    // Focusable by script only, never by Tab.
    expect(heading.getAttribute("tabindex")).toBe("-1");
  });
});

describe("a disclosure", () => {
  test("renders its content only while open, and its button says whether it is", () => {
    render(
      <Disclosure className="row" label="Details">
        <p>inside</p>
      </Disclosure>,
    );
    const button = screen.getByRole("button", { name: "Details" });
    expect(button.className).toBe("row");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(button.getAttribute("aria-controls")).toBeNull();
    expect(screen.queryByText("inside")).toBeNull();
    fireEvent.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText("inside").parentElement?.id).toBe(button.getAttribute("aria-controls"));
    fireEvent.click(button);
    expect(screen.queryByText("inside")).toBeNull();
  });

  test("ends its label with a chevron screen readers skip", () => {
    render(
      <Disclosure className="details" label="Details">
        <p>inside</p>
      </Disclosure>,
    );
    const chevron = screen.getByRole("button").lastElementChild as SVGElement;
    expect(chevron.getAttribute("class")).toBe("icon chev");
    expect(chevron.getAttribute("aria-hidden")).toBe("true");
  });
});

describe("icons", () => {
  test("an icon draws its path and is hidden from screen readers", () => {
    const { container } = render(<Icon d={CHECK} />);
    const svg = container.querySelector("svg") as SVGElement;
    expect(svg.getAttribute("class")).toBe("icon");
    expect(svg.getAttribute("aria-hidden")).toBe("true");
    expect(pathOf(container)).toBe(CHECK);
  });

  test("the warning sign is an icon of its own", () => {
    const { container } = render(<Warn />);
    expect(container.querySelector("svg.icon")).toBeTruthy();
    expect(pathOf(container)).toBe(WARN);
  });

  test("a seal is a check when the scan finished and an X when it did not", () => {
    const { container, rerender } = render(<Seal ok />);
    expect(container.querySelector(".seal.ok")?.getAttribute("aria-hidden")).toBe("true");
    expect(pathOf(container)).toBe(CHECK);
    rerender(<Seal ok={false} />);
    expect(container.querySelector(".seal.fail")).toBeTruthy();
    expect(pathOf(container)).toBe(CROSS);
  });
});
