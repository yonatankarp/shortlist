import { describe, expect, test } from "vitest";
import { MIN_PART_WIDTH, partStyle } from "./bar.ts";

describe("partStyle", () => {
  test("a part grows by its count, and is never narrower than the least width, an empty one included", () => {
    expect(MIN_PART_WIDTH).toBe("4px");
    expect(partStyle(3)).toEqual({ flexGrow: 3, minWidth: "4px" });
    expect(partStyle(0)).toEqual({ flexGrow: 0, minWidth: "4px" });
  });
});
