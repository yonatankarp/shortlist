import { afterEach, describe, expect, test } from "vitest";
import { openAt, scanOf, scenario } from "../test-support.ts";
import { addressOf, atIn, read, type View } from "./mock-address.ts";
import { AtEnd, AtPlay, AtStart, AtStep } from "./scenario-place.ts";

// The view the address holds, read as the page opened at it.
function readAt(address: string): View {
  openAt(address);
  return read();
}

const typicalScan = (): string => `/scans/${scanOf("typical-repo").id}`;

afterEach(() => openAt());

describe("mock mode's address", () => {
  test("with no scenario, or one there is none of, the address is at the start, at speed 1", () => {
    expect(readAt("/?mock")).toEqual({ name: undefined, speed: 1, at: AtStart.of() });
    expect(readAt("/scans/x?mock=nothing-by-this-name&at=end")).toEqual({ name: undefined, speed: 1, at: AtStart.of() });
  });

  test("a speed that is not a positive number reads as 1", () => {
    for (const speed of ["0", "-2", "fast", ""]) expect(readAt(`/?mock=typical-repo&speed=${speed}`).speed).toBe(1);
    expect(readAt("/?mock=typical-repo&speed=4").speed).toBe(4);
  });

  test("a scan address with no place named plays the scenario; any other address is at its start", () => {
    expect(readAt(`${typicalScan()}?mock=typical-repo`).at).toEqual(AtPlay.of());
    expect(readAt("/?mock=typical-repo").at).toEqual(AtStart.of());
  });

  test("at names the start, the end, or a step the scenario has; a step it lacks reads as none named", () => {
    expect(readAt(`${typicalScan()}?mock=typical-repo&at=start`).at).toEqual(AtStart.of());
    expect(readAt("/?mock=typical-repo&at=end").at).toEqual(AtEnd.of());
    expect(readAt("/?mock=typical-repo&at=3").at).toEqual(AtStep.of(3));
    expect(readAt("/?mock=typical-repo&at=99").at).toEqual(AtStart.of());
    expect(readAt(`${typicalScan()}?mock=typical-repo&at=99`).at).toEqual(AtPlay.of());
  });

  test("a refused start holds only its start page: a step or a scan address reads as the start, and play is written as the end", () => {
    const refused = scenario("start-refused");
    expect(atIn(refused, "3")).toEqual(AtStart.of());
    expect(readAt("/scans/x?mock=start-refused").at).toEqual(AtStart.of());
    expect(atIn(refused, "end")).toEqual(AtEnd.of());
    expect(addressOf({ name: "start-refused", speed: 1, at: AtPlay.of() })).toBe("/?mock=start-refused&speed=1&at=end");
  });

  test("the address is the scan's except at the start, and names the place only at the end or a step", () => {
    const typical = (at: View["at"]): string => addressOf({ name: "typical-repo", speed: 2, at });
    expect(typical(AtStart.of())).toBe("/?mock=typical-repo&speed=2");
    expect(typical(AtPlay.of())).toBe(`${typicalScan()}?mock=typical-repo&speed=2`);
    expect(typical(AtEnd.of())).toBe(`${typicalScan()}?mock=typical-repo&speed=2&at=end`);
    expect(typical(AtStep.of(3))).toBe(`${typicalScan()}?mock=typical-repo&speed=2&at=3`);
    expect(addressOf({ name: undefined, speed: 1, at: AtStart.of() })).toBe("/?mock=&speed=1");
  });

  test("an address written for a view reads back as that view", () => {
    for (const at of [AtStart.of(), AtPlay.of(), AtEnd.of(), AtStep.of(4)]) {
      const view: View = { name: "typical-repo", speed: 2, at };
      expect(readAt(addressOf(view))).toEqual(view);
    }
  });
});
