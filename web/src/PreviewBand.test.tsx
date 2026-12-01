import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { PreviewBand } from "./PreviewBand.tsx";
import { MIN_PART_WIDTH } from "./ui.tsx";

afterEach(cleanup);

describe("the example's band", () => {
  test("names the example's repository under its headline", () => {
    render(<PreviewBand />);
    expect(document.querySelector(".mtop")?.textContent).toBe("Remove 1 malicious package, then make 19 updatesOWASP/NodeGoat");
    expect(screen.getByText("OWASP/NodeGoat").className).toBe("repo");
  });

  test("its bar is sized by the example's counts, each part in its own step of the build, and its legend counts them", () => {
    render(<PreviewBand />);
    const parts = [...(document.querySelector(".track")?.children ?? [])] as HTMLElement[];
    expect(parts.map((part) => [part.className, part.dataset.part, part.style.flexGrow])).toEqual([
      ["g1", "remove", "1"],
      ["g2", "urgent", "19"],
      ["g3", "can-wait", "60"],
      ["g4", "skipped", "1"],
    ]);
    for (const part of parts) expect(part.style.minWidth).toBe(MIN_PART_WIDTH);
    const legend = [...(document.querySelector(".legend")?.children ?? [])];
    expect(legend.map((item) => [item.className, item.textContent])).toEqual([
      ["l1", "1 remove"],
      ["l2", "19 urgent updates"],
      ["l3", "60 can wait"],
      ["l4", "1 skipped"],
    ]);
  });
});
