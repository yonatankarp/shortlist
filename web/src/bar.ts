import type { CSSProperties } from "react";

// The least width of a part of a proportion bar, so one skipped item still shows beside hundreds of the others.
export const MIN_PART_WIDTH = "4px";

// A part of a proportion bar: as wide as its share of the counts, and never narrower than MIN_PART_WIDTH.
export const partStyle = (count: number): CSSProperties => ({ flexGrow: count, minWidth: MIN_PART_WIDTH });
