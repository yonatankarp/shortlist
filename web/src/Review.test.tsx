import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import { AffectedRange, completed, critical, finding, fixedIn, maliciousPackage, moderate, nested, PACKAGES_CHECKED, refreshable, registry, Severity, skip, SkippedKind, urgent, way } from "../../test/page-fixtures.ts";
import { Review } from "./Review.tsx";
import { legend } from "./test-support.ts";

afterEach(cleanup);

// Two to fix first and one that can wait.
const TWO_AND_ONE = [
  finding({ name: "lodash", version: "4.17.15", id: "GHSA-lodash", ranges: fixedIn("4.17.21") }),
  finding({ name: "minimist", version: "0.0.8", id: "GHSA-minimist", summary: "Prototype Pollution in minimist", severity: Severity.Critical, ranges: fixedIn("1.2.6") }),
  finding({ name: "ms", version: "2.0.0", id: "GHSA-ms", summary: "Inefficient regular expression in ms", severity: Severity.Moderate, ranges: fixedIn("2.0.1") }),
];

const region = (name: string | RegExp) => screen.getByRole("heading", { name }).closest("section") as HTMLElement;
const button = (name: string | RegExp, inside: HTMLElement = document.body) => within(inside).getByRole("button", { name });
const rowTitles = (list: HTMLElement) => within(list).getAllByRole("button").map((row) => row.querySelector(".t")?.textContent);

describe("Requirement: The review page", () => {
  test("Scenario: Completed review", () => {
    render(<Review scan={completed(TWO_AND_ONE)} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Make 2 updates");
    expect(screen.getByText("example-org/shop")).toBeTruthy();
    expect(legend()).toEqual(["2 urgent updates", "1 can wait"]);
    // Each part of the context line wraps as a whole, so a phone never breaks "drop-in" at its hyphen.
    const context = document.querySelector(".context") as HTMLElement;
    expect(context.textContent).toBe("2 vulnerable packages · 1 of the updates is drop-in");
    expect([...context.querySelectorAll("span")].map((part) => part.textContent)).toEqual(["2 vulnerable packages", "1 of the updates is drop-in"]);
    // Before any click: the band, Start here, Do now and the folded rows, and nothing inside them.
    expect(region("Start here")).toBeTruthy();
    expect(region(/^Do now · 1/)).toBeTruthy();
    expect(document.querySelector(".plan")).toBeNull();
    expect(screen.queryByText("GHSA-minimist")).toBeNull();
    expect(screen.queryByText(/^Update ms /)).toBeNull();
    for (const disclosure of screen.getAllByRole("button")) expect(disclosure.getAttribute("aria-expanded")).toBe("false");
  });
});

// bson comes in through mongodb → mongodb-core, and only mongodb 3.1.3 brings a fixed one; mongodb itself needs 3.1.13.
const BSON = finding({
  name: "bson",
  version: "1.0.9",
  id: "GHSA-bson",
  summary: "Deserialization of Untrusted Data in bson",
  cweIds: ["CWE-502"],
  severity: Severity.Critical,
  direct: false,
  ways: [way("mongodb@2.2.36 ^2.2.0", "mongodb-core@2.1.20 2.1.20", "bson@1.0.9 ~1.0.4")],
  wanted: ["~1.0.4"],
  ranges: fixedIn("1.1.4"),
});
const MONGODB = finding({ name: "mongodb", version: "2.2.36", id: "GHSA-mongodb", summary: "Denial of Service in mongodb", ranges: fixedIn("3.1.13") });
const RELEASES = registry({
  mongodb: { "2.2.36": { "mongodb-core": "2.1.20" }, "3.1.3": { "mongodb-core": "3.1.2" } },
  "mongodb-core": { "2.1.20": { bson: "~1.0.4" }, "3.1.2": { bson: "^1.1.0" } },
  bson: { "1.0.9": {}, "1.1.4": {} },
});

describe("Requirement: Start here and Do now", () => {
  test("Scenario: Start here", () => {
    render(<Review scan={completed(TWO_AND_ONE)} />);
    const start = region("Start here");
    expect(within(start).getByRole("heading", { level: 3 }).textContent).toBe("Update minimist to 1.2.6");
    expect(within(start).getByText("May need code changes")).toBeTruthy();
    // The npm command is code, in a sentence from the presenter.
    expect(within(start).getByText("npm install minimist@1.2.6").tagName).toBe("CODE");
    const details = button("Details", start);
    expect(within(start).queryByText("Prototype Pollution in minimist")).toBeNull();
    fireEvent.click(details);
    expect(details.getAttribute("aria-expanded")).toBe("true");
    expect(within(start).getByText("GHSA-minimist")).toBeTruthy();
    expect(within(start).getByText("Prototype Pollution in minimist")).toBeTruthy();
    expect(within(start).getByText("direct dependency")).toBeTruthy();
  });

  test("a malicious package comes first, fixed by the same refresh as two others", () => {
    const fsevents = refreshable("fsevents", { id: "MAL-2023-1", summary: "Malicious code in fsevents", malicious: true, severity: Severity.Unrated });
    render(<Review scan={completed([fsevents, refreshable("minimist"), refreshable("set-value")])} />);
    const start = region("Start here");
    expect(within(start).getByRole("heading", { level: 3 }).textContent).toBe("Remove fsevents 1.2.9");
    expect(within(start).getByText("Remove")).toBeTruthy();
    expect(within(start).getByText("npm update").tagName).toBe("CODE");
    expect(within(start).getByText("The same refresh fixes 2 more urgent packages.")).toBeTruthy();
    // The warning shows without a click; the advisories wait for Details.
    expect(within(start).getByText(/rotate their secrets/)).toBeTruthy();
    expect(within(start).queryByText("Malicious code in fsevents")).toBeNull();
    fireEvent.click(button("Details", start));
    expect(within(start).getByText("via nodemon → fsevents")).toBeTruthy();
    expect(within(start).getByText("Malicious code in fsevents")).toBeTruthy();
  });

  test("no Do now and no more row when only one update is urgent", () => {
    render(<Review scan={completed([TWO_AND_ONE[1]!, TWO_AND_ONE[2]!])} />);
    expect(screen.queryByRole("heading", { name: /^Do now/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /to do now/ })).toBeNull();
    expect(button("1 can wait")).toBeTruthy();
  });
});

describe("Requirement: A change's row", () => {
  test("Scenario: Do now overflows", () => {
    render(<Review scan={completed(urgent(7).concat(["hotel", "india", "juliet"].map(critical)))} />);
    expect(within(region("Start here")).getByRole("heading", { level: 3 }).textContent).toBe("Update alpha to 1.0.1");
    const doNow = region(/^Do now · 9/);
    expect(within(doNow).getByText("9 drop-in")).toBeTruthy();
    expect(rowTitles(doNow)).toEqual(["bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"].map((name) => `Update ${name} to 1.0.1`));
    expect(screen.queryByText("Update india to 1.0.1")).toBeNull();
    const more = button("2 more to do now");
    fireEvent.click(more);
    expect(more.getAttribute("aria-expanded")).toBe("true");
    expect(rowTitles(more.closest("li") as HTMLElement).slice(1)).toEqual(["Update india to 1.0.1", "Update juliet to 1.0.1"]);
  });

  test("Scenario: Parent upgrade row", () => {
    render(<Review scan={completed([maliciousPackage("chalk", "MAL-2025-46969"), BSON, MONGODB], { releases: RELEASES })} />);
    const row = button(/Update mongodb to 3\.1\.13/, region(/^Do now/));
    // The risk is a word as well as a dot; on a phone the word is clipped, and screen readers still hear it.
    expect(row.textContent).toBe("CriticalUpdate mongodb to 3.1.13fixes bson · 2 issuesMay need code changesCode changes");
    expect(row.querySelector(".dot.critical")).toBeTruthy();
    expect(row.querySelector("[aria-hidden=true]")?.textContent).toBe("Code changes");
  });

  test("a malicious change in a row warns in its Details", () => {
    render(<Review scan={completed([maliciousPackage("chalk", "MAL-2025-1"), maliciousPackage("evil", "MAL-2025-2")])} />);
    const row = button(/Remove evil 5\.6\.1/);
    expect(screen.getAllByText(/rotate their secrets/)).toHaveLength(1);
    fireEvent.click(row);
    expect(within(row.closest("li") as HTMLElement).getByText(/rotate their secrets/)).toBeTruthy();
  });

  test("a package with no fixed version says so beside its advisory", () => {
    render(<Review scan={completed([...urgent(1), finding({ name: "swig", version: "1.4.2", id: "GHSA-swig", summary: "Code injection in swig", ranges: [AffectedRange.of({})] })])} />);
    fireEvent.click(button(/^This week/));
    const row = button(/Replace swig 1\.4\.2/);
    expect(row.textContent).toContain("No fix yet");
    fireEvent.click(row);
    const advisory = within(row.closest("li") as HTMLElement).getByText("GHSA-swig").closest("li") as HTMLElement;
    expect(within(advisory).getByText("no fix yet")).toBeTruthy();
  });
});

describe("Requirement: A change's Details", () => {
  test("Scenario: Parent upgrade details", () => {
    render(<Review scan={completed([maliciousPackage("chalk", "MAL-2025-46969"), BSON, MONGODB], { releases: RELEASES })} />);
    const row = button(/Update mongodb/);
    expect(screen.queryByText("GHSA-bson")).toBeNull();
    fireEvent.click(row);
    const change = row.closest("li") as HTMLElement;
    for (const text of ["bson", "1.0.9 → 1.1.4", "via mongodb → mongodb-core → bson", "GHSA-bson", "Crafted data can run attackers' code when your app loads it", "Deserialization of Untrusted Data in bson"]) {
      expect(within(change).getByText(text)).toBeTruthy();
    }
    for (const text of ["mongodb", "2.2.36 → 3.1.13", "direct dependency", "GHSA-mongodb", "Denial of Service in mongodb"]) expect(within(change).getByText(text)).toBeTruthy();
  });
});

describe("Requirement: Everything else is folded", () => {
  test("Scenario: This week folded", () => {
    render(<Review scan={completed([...urgent(1), finding({ name: "marked", version: "0.3.5", ranges: fixedIn("4.0.10") })])} />);
    const week = button("This week · 1 update all may need code changes");
    expect(screen.queryByText("Update marked to 4.0.10")).toBeNull();
    fireEvent.click(week);
    expect(week.getAttribute("aria-expanded")).toBe("true");
    expect(button(/Update marked to 4\.0\.10/).textContent).toContain("May need code changes");
  });

  test("Scenario: Can wait folded", () => {
    render(<Review scan={completed(TWO_AND_ONE)} />);
    const canWait = button("1 can wait");
    expect(screen.queryByText(/^Update ms /)).toBeNull();
    fireEvent.click(canWait);
    expect(canWait.getAttribute("aria-expanded")).toBe("true");
    const ms = button(/^Moderate Update ms to 2\.0\.1/);
    expect(ms.textContent).toContain("Drop-in");
    expect(screen.queryByText("GHSA-ms")).toBeNull();
    fireEvent.click(ms);
    expect(screen.getByText("GHSA-ms")).toBeTruthy();
  });

  test("Scenario: Skipped items explained", () => {
    const skipped = [skip(SkippedKind.Git, "from-git"), skip(SkippedKind.Withdrawn, "GHSA-gone"), skip(SkippedKind.Git, "other-git")];
    render(<Review scan={completed([], { skipped })} />);
    const fold = button("3 skipped Why");
    expect(screen.queryByText("Git dependencies")).toBeNull();
    fireEvent.click(fold);
    const list = fold.closest("li") as HTMLElement;
    expect(within(list).getAllByRole("heading", { level: 3 }).map((heading) => heading.textContent)).toEqual(["Git dependencies", "Withdrawn advisories"]);
    expect(within(list).getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "from-git comes from a git repository, so there's no registry version to check",
      "other-git comes from a git repository, so there's no registry version to check",
      "GHSA-gone advisory was withdrawn by its publisher",
    ]);
  });

  test("two skipped items with the same name and reason are both listed, with keys that do not clash", () => {
    const errors: unknown[] = [];
    const original = console.error;
    console.error = (...args: unknown[]) => errors.push(args.join(" "));
    try {
      render(<Review scan={completed([], { skipped: [skip(SkippedKind.Git, "foo"), skip(SkippedKind.Git, "foo")] })} />);
      fireEvent.click(button("2 skipped Why"));
    } finally {
      console.error = original;
    }
    expect(within(button("2 skipped Why").closest("li") as HTMLElement).getAllByRole("listitem")).toHaveLength(2);
    expect(errors.filter((error) => String(error).includes("same key"))).toEqual([]);
  });
});

describe("Requirement: A calm result", () => {
  test("Scenario: Clean scan", () => {
    render(<Review scan={completed([])} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(`No known issues in ${PACKAGES_CHECKED} packages checked`);
    expect(screen.getByText("Only known advisories are checked, so this does not prove the packages are safe.")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Start here" })).toBeNull();
    expect(screen.queryByRole("heading", { name: /^Do now/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /can wait|skipped|This week/ })).toBeNull();
  });

  test("Scenario: Nothing urgent", () => {
    render(<Review scan={completed([moderate("ms")])} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Nothing urgent: 1 update can wait");
    expect(screen.getByText("Nothing is malicious, exploited, or critical or high in runtime code, so every update can wait.")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Start here" })).toBeNull();
    expect(button("1 can wait").getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByText(/^Update ms /)).toBeNull();
  });
});

describe("Requirement: Can wait counts updates too", () => {
  test("Scenario: One refresh, two packages", () => {
    render(<Review scan={completed(["ini", "kind-of"].map((name) => refreshable(name, { severity: Severity.Moderate })))} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Nothing urgent: 1 update can wait");
    expect(button("1 can wait")).toBeTruthy();
  });
});

describe("Requirement: An indirect package shows how it got in", () => {
  test("Scenario: The shortest way first", () => {
    const qs = finding({ name: "qs", version: "5.2.0", severity: Severity.Moderate, direct: false, ways: [way("express@4.17.1 ^4.17.1", "body-parser@1.19.0 1.19.0", "qs@5.2.0 5.2.0"), way("request@2.88.0 ^2.88.0", "qs@5.2.0 5.2.0")], summary: "Prototype pollution in qs", ranges: fixedIn("6.11.1") });
    render(<Review scan={completed([...urgent(1), qs])} />);
    fireEvent.click(button("1 can wait"));
    const row = button(/Update qs 5\.2\.0 → 6\.11\.1/);
    expect(row.textContent).toContain("May need code changes");
    expect(screen.queryByText(/body-parser/)).toBeNull();
    fireEvent.click(row);
    expect(row.getAttribute("aria-expanded")).toBe("true");
    const action = row.closest("li") as HTMLElement;
    for (const text of ["via request → qs, and 1 other way", "GHSA-qs-5.2.0"]) expect(within(action).getByText(text)).toBeTruthy();
  });

  test("Scenario: No way in", () => {
    render(<Review scan={completed([finding({ name: "orphan", direct: false })])} />);
    const start = region("Start here");
    fireEvent.click(button("Details", start));
    expect(within(start).getByText("orphan")).toBeTruthy();
    expect(start.querySelector(".via")).toBeNull();
  });
});

describe("Requirement: Registry lookups are bounded", () => {
  const qs = nested("qs", "6.5.2", "6.5.3", [["express", "qs"]], ["6.5.2"], { severity: Severity.Moderate });
  const ms = nested("ms", "2.0.0", "2.0.1", [["connect", "ms"]], ["2.0.0"], { severity: Severity.Moderate });
  const bson = nested("bson", "1.0.9", "1.1.4", [["mongodb", "mongodb-core", "bson"]], ["~1.0.4"]);

  test("Scenario: The registry cap line", () => {
    render(<Review scan={completed([qs, ms, bson], { maxRegistryNames: 3 })} />);
    const line = screen.getByText("2 changes name the package itself: Shortlist looks up upgrade paths for the first 3 packages, most urgent first.");
    // Near the changes: the last line of the list beside Start here.
    expect(line.parentElement?.lastElementChild).toBe(line);
    expect(line.parentElement?.classList.contains("stack")).toBe(true);
  });

  test("no change past the cap, no line", () => {
    render(<Review scan={completed([qs, bson], { maxRegistryNames: 10 })} />);
    // The column beside Start here ends with the folded rows instead.
    expect(document.querySelector(".stack")?.lastElementChild?.getAttribute("aria-label")).toBe("Everything else");
    expect(screen.queryByText(/the package itself/)).toBeNull();
  });
});
