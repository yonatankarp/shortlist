import { afterEach, describe, expect, test } from "vitest";
import { address, goToScan, goToStart, scanIdInUrl } from "./routes.ts";

const openAt = (path: string) => history.replaceState(null, "", path);

afterEach(() => openAt("/"));

describe("scanIdInUrl", () => {
  test("the id in /scans/<id>, still encoded; none for any other address", () => {
    openAt("/scans/019a%2F");
    expect(scanIdInUrl()).toBe("019a%2F");
    for (const path of ["/", "/scans/", "/scans/a/b", "/other/a"]) {
      openAt(path);
      expect(scanIdInUrl(), path).toBeUndefined();
    }
  });
});

describe("address", () => {
  test("keeps mock mode's query parameters, and no other", () => {
    openAt("/?mock=bulky&speed=4&utm_source=mail");
    expect(address("/scans/a")).toBe("/scans/a?mock=bulky&speed=4");
    openAt("/?utm_source=mail");
    expect(address("/scans/a")).toBe("/scans/a");
  });
});

describe("going to a page", () => {
  test("a scan's address holds its id, encoded, and the start page is /, each a new entry in the history", () => {
    const entries = history.length;
    openAt("/?mock=bulky");
    goToScan("a/b");
    expect(location.pathname + location.search).toBe("/scans/a%2Fb?mock=bulky");
    goToStart();
    expect(location.pathname + location.search).toBe("/?mock=bulky");
    expect(history.length).toBe(entries + 2);
  });
});
