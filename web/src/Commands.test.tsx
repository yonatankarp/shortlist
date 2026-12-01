import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { Commands } from "./Commands.tsx";

afterEach(cleanup);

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
