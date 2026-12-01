import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import type { ChangeView } from "../../src/adapters/inbound/http/present.ts";
import { AffectedRange, critical, type Finding, finding, fixedIn, maliciousPackage, reviewed, way } from "../../test/page-fixtures.ts";
import { ChangeRows, Commands, Packages } from "./Changes.tsx";

afterEach(cleanup);

// The first change of a review: Start here.
function firstChange(findings: readonly Finding[]): ChangeView {
  const { start } = reviewed(findings);
  if (!start) throw new Error("the review has no change to start with");
  return start;
}

describe("commands", () => {
  test("the parts between backticks are code, and the rest stays text", () => {
    const { container } = render(
      <p>
        <Commands text="Run `npm update`, then `npm test`." />
      </p>,
    );
    expect([...container.querySelectorAll("code")].map((code) => code.textContent)).toEqual(["npm update", "npm test"]);
    expect(container.textContent).toBe("Run npm update, then npm test.");
  });
});

describe("change rows", () => {
  test("one folded row per change: its risk, title, what it fixes and both forms of its difficulty", () => {
    const { doNow } = reviewed(["alpha", "bravo", "charlie"].map(critical));
    render(<ChangeRows changes={doNow} />);
    const rows = screen.getAllByRole("button");
    expect(rows.map((row) => row.querySelector(".t")?.textContent)).toEqual(["Update bravo to 1.0.1", "Update charlie to 1.0.1"]);
    const row = rows[0] as HTMLElement;
    expect(row.getAttribute("aria-expanded")).toBe("false");
    expect(row.querySelector(".risk .dot.critical")).toBeTruthy();
    expect(row.querySelector(".risk")?.textContent).toBe("Critical");
    expect(row.querySelector(".tag")?.getAttribute("data-difficulty")).toBe("drop-in");
    // Screen readers hear the long form; the short one is for a phone.
    expect(row.querySelector(".tag .short")?.getAttribute("aria-hidden")).toBe("true");
  });

  test("a row opens to its change's Details, its warning first", () => {
    const { doNow } = reviewed([maliciousPackage("chalk"), maliciousPackage("evil")]);
    render(<ChangeRows changes={doNow} />);
    expect(screen.queryByText(/rotate their secrets/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Remove evil 5\.6\.1/ }));
    expect(document.querySelector(".more .warning")?.textContent).toMatch(/rotate their secrets/);
    expect(screen.getByText("Malicious code in evil")).toBeTruthy();
  });
});

describe("a change's Details", () => {
  test("each package with its versions, how it came in, and its advisories in plain words and their own", () => {
    const bson = finding({ name: "bson", version: "1.0.9", id: "GHSA-bson", summary: "Deserialization of Untrusted Data in bson", cweIds: ["CWE-502"], direct: false, ways: [way("mongodb@2.2.36 ^2.2.0", "bson@1.0.9 ~1.0.4")], wanted: ["~1.0.4"], ranges: fixedIn("1.0.10") });
    render(<Packages change={firstChange([bson])} />);
    const pkg = document.querySelector(".pkg") as HTMLElement;
    expect(pkg.querySelector(".pn")?.textContent).toBe("bson 1.0.9 → 1.0.10");
    expect(pkg.querySelector(".via")?.textContent).toBe("via mongodb → bson");
    const advisory = within(pkg).getByText("GHSA-bson").closest("li") as HTMLElement;
    expect(within(advisory).getByText("Crafted data can run attackers' code when your app loads it").className).toBe("plain");
    expect(within(advisory).getByText("Deserialization of Untrusted Data in bson")).toBeTruthy();
  });

  test("a direct package says so", () => {
    render(<Packages change={firstChange([critical("alpha")])} />);
    expect(document.querySelector(".via")?.textContent).toBe("direct dependency");
  });

  test("a package with no way in has no via line", () => {
    render(<Packages change={firstChange([finding({ name: "orphan", direct: false })])} />);
    expect(document.querySelector(".pn")?.textContent).toBe("orphan 1.0.0 → 99.0.0");
    expect(document.querySelector(".via")).toBeNull();
  });

  test("a package with no fixed version shows only its version, and says so beside its advisory", () => {
    render(<Packages change={firstChange([finding({ name: "swig", version: "1.4.2", id: "GHSA-swig", ranges: [AffectedRange.of({})] })])} />);
    expect(document.querySelector(".pn")?.textContent).toBe("swig 1.4.2");
    expect(document.querySelector(".nofix")?.textContent).toBe("no fix yet");
  });

  test("the warning shows in Details only when asked for: Start here shows its own", () => {
    const change = firstChange([maliciousPackage("chalk")]);
    render(<Packages change={change} />);
    expect(document.querySelector(".warning")).toBeNull();
    cleanup();
    render(<Packages change={change} warning />);
    expect(document.querySelector(".warning")?.textContent).toBe(change.warning);
  });
});
