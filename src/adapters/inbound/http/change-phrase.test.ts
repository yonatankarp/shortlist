import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { finding, fixedIn, malicious } from "../../../../test/domain-support.ts";
import { bsonUnderMongodb, hop, MONGODB, MONGODB_RELEASES, nested, release, type ReleaseList, reportOf } from "../../../../test/presenter-support.ts";
import { AffectedRange, type Finding } from "../../../domain/finding.ts";
import type { AnyChange, ChangeItem } from "../../../domain/change.ts";
import { Severity } from "../../../domain/severity.ts";
import {
  changeNote,
  changeTitle,
  codeChangesText,
  DIFFICULTY,
  dropInsText,
  fixesText,
  howText,
  itemPath,
  moreText,
  plainWords,
  shortReasonText,
  type Tone,
  tone,
  warningOf,
} from "./change-phrase.ts";

const noFix = [AffectedRange.of({})];
const BSON = bsonUnderMongodb();

// The urgent changes, then those that can wait, each in rank order, as the page lists them.
function changes(findings: readonly Finding[], releases: ReleaseList = new Map()): AnyChange[] {
  const report = reportOf(findings, 10, releases);
  return [...report.changes, ...report.canWaitChanges];
}

// A change, and one package's item in it.
type ChangeAndItem = { readonly change: AnyChange; readonly item: ChangeItem };

// The change that fixes `name`, whichever list it is in, and that package's item in it.
function changeFixing(name: string, findings: readonly Finding[]): ChangeAndItem {
  const change = changes(findings).find((each) => each.items.some(({ action }) => action.name === name));
  const item = change?.items.find(({ action }) => action.name === name);
  assert.ok(change && item, `no change fixes ${name}`);
  return { change, item };
}

describe("Requirement: Findings become actions", () => {
  test("Scenario: One update fixes several issues", () => {
    const lodash = [finding({ name: "lodash", version: "4.17.15", id: "A", ranges: fixedIn("4.17.19") }), finding({ name: "lodash", version: "4.17.15", id: "B", ranges: fixedIn("4.17.21") })];
    const { change } = changeFixing("lodash", lodash);
    assert.deepEqual({ title: changeTitle(change), fixes: fixesText(change) }, { title: "Update lodash to 4.17.21", fixes: "2 issues" });
  });

  test("a malicious package without a clean version is removed; one without any fix is replaced or waited on", () => {
    assert.equal(changeTitle(changeFixing("chalk", [malicious({ name: "chalk", version: "5.6.1" })]).change), "Remove chalk 5.6.1");
    const marked = changeFixing("marked", [finding({ name: "marked", version: "0.3.5", ranges: noFix })]).change;
    assert.deepEqual([changeTitle(marked), howText(marked)], ["Replace marked 0.3.5", "No version fixes it yet: replace marked, or wait for a fix."]);
  });
});

describe("Requirement: Each installed copy is listed apart", () => {
  test("Scenario: Two installed copies, one target", () => {
    const copies = [
      nested("minimist", "0.0.8", "0.2.4", [["mkdirp", "minimist"]], ["0.0.8"]),
      nested("minimist", "0.0.10", "0.2.4", [["optimist", "minimist"]], ["0.0.10"]),
    ];
    assert.deepEqual(
      changes(copies).flatMap(({ items }) => items).map((item) => ({ pkg: `${item.action.from.value} → ${item.action.to?.value}`, path: itemPath(item) })),
      [
        { pkg: "0.0.8 → 0.2.4", path: "via mkdirp → minimist" },
        { pkg: "0.0.10 → 0.2.4", path: "via optimist → minimist" },
      ],
    );
  });
});

describe("Requirement: An indirect package shows how it got in", () => {
  test("Scenario: Two levels deep, three ways in", () => {
    const qs = nested("qs", "6.5.2", "6.5.3", [["superagent", "formidable", "qs"], ["express", "body-parser", "qs"], ["request", "form-data", "qs"]], ["6.5.2"]);
    assert.equal(itemPath(changeFixing("qs", [qs]).item), "via express → body-parser → qs, and 2 other ways");
  });

  test("Scenario: The shortest way first", () => {
    const qs = nested("qs", "6.5.2", "6.5.3", [["express", "body-parser", "qs"], ["request", "qs"]], ["6.5.2"]);
    assert.equal(itemPath(changeFixing("qs", [qs]).item), "via request → qs, and 1 other way");
  });

  test("Scenario: No way in", () => {
    const stray = finding({ name: "qs", direct: false, ways: [] });
    assert.equal(itemPath(changeFixing("qs", [stray]).item), undefined);
  });

  test("one other way, and none", () => {
    assert.equal(itemPath(changeFixing("qs", [nested("qs", "6.5.2", "6.5.3", [["c", "qs"], ["d", "qs"]], ["6.5.2"])]).item), "via c → qs, and 1 other way");
    assert.equal(itemPath(changeFixing("qs", [nested("qs", "6.5.2", "6.5.3", [["c", "qs"]], ["6.5.2"])]).item), "via c → qs");
  });

  test("Scenario: Direct dependency", () => {
    assert.equal(itemPath(changeFixing("qs", [finding({ name: "qs" })]).item), "direct dependency");
  });
});

describe("Requirement: Updates that may need code changes are marked", () => {
  test("Scenario: Major update", () => {
    const { change } = changeFixing("minimist", [finding({ name: "minimist", version: "0.0.8", ranges: fixedIn("1.2.6") })]);
    assert.deepEqual([changeTitle(change), DIFFICULTY[change.difficulty].tag], ["Update minimist to 1.2.6", "May need code changes"]);
  });

  test("Scenario: Compatible update", () => {
    const { change } = changeFixing("lodash", [finding({ name: "lodash", version: "4.17.15", ranges: fixedIn("4.17.21") })]);
    assert.equal(DIFFICULTY[change.difficulty].tag, "Drop-in");
  });
});

describe("Requirement: Fix first actions become changes", () => {
  test("a parent upgrade is worded with what it fixes, its difficulty and its npm command", () => {
    const [change] = changes([BSON, MONGODB], MONGODB_RELEASES);
    assert.ok(change);
    assert.deepEqual(
      { title: changeTitle(change), risk: shortReasonText(change.top), tone: tone(change.top), fixes: fixesText(change), tag: DIFFICULTY[change.difficulty], how: howText(change), more: moreText(change), note: changeNote(change) },
      {
        title: "Update mongodb to 3.1.13",
        risk: "Critical",
        tone: "critical",
        fixes: "fixes bson · 2 issues",
        tag: { tag: "May need code changes", short: "Code changes" },
        how: "Run `npm install mongodb@3.1.13`.",
        more: "The same update fixes 1 more urgent package.",
        note: undefined,
      },
    );
  });

  test("a refresh holding a malicious package is titled by it, with the npm update command", () => {
    const fsevents = nested("fsevents", "1.2.9", "1.2.11", [["nodemon", "chokidar", "fsevents"], ["forever", "chokidar", "fsevents"]], ["^1.2.7"], { id: "MAL-2023-1", malicious: true, severity: Severity.Unrated });
    const others = ["minimist", "set-value"].map((name) => nested(name, "1.2.0", "1.2.6", [["grunt", name]], ["^1.2.0"]));
    const [change] = changes([fsevents, ...others]);
    assert.ok(change);
    assert.deepEqual(
      { title: changeTitle(change), tag: DIFFICULTY[change.difficulty].tag, fixes: fixesText(change), how: howText(change), more: moreText(change) },
      {
        title: "Remove fsevents 1.2.9",
        tag: "Remove",
        fixes: "fixes minimist, set-value · 3 issues",
        how: "Refresh package-lock.json with `npm update`: the ranges you have already allow fsevents 1.2.11.",
        more: "The same refresh fixes 2 more urgent packages.",
      },
    );
    assert.equal(change.items[0] && itemPath(change.items[0]), "via forever → chokidar → fsevents, and 1 other way");
  });

  test("the same refresh counts only the packages it fixes on every way in, not one that also needs another change", () => {
    const minimist = nested("minimist", "1.2.5", "1.2.6", [["grunt", "minimist"]], ["^1.2.5"], { severity: Severity.Critical });
    const qs = finding({
      name: "qs",
      version: "6.5.2",
      direct: false,
      ways: [
        [hop("body-parser", "1.0.0", "^1.0.0"), hop("qs", "6.5.2", "6.5.2")],
        [hop("tiny-lr", "1.0.0", "^1.0.0"), hop("qs", "6.5.2", "^6.4.0")],
      ],
      wanted: ["6.5.2", "^6.4.0"],
      ranges: fixedIn("6.5.3"),
    });
    const releases = new Map([
      ["body-parser", [release("1.0.0", { qs: "6.5.2" }), release("1.0.1", { qs: "~6.5.3" })]],
      ["tiny-lr", [release("1.0.0", { qs: "^6.4.0" })]],
      ["qs", [release("6.5.2"), release("6.5.3")]],
    ]);
    const [refresh, update] = changes([minimist, qs], releases);
    assert.ok(refresh && update);
    assert.deepEqual([changeTitle(refresh), fixesText(refresh), moreText(refresh)], ["Refresh package-lock.json", "fixes minimist, qs · 2 issues", undefined]);
    assert.equal(changeTitle(update), "Update body-parser to 1.0.1");
  });

  test("a refresh of one package names it in the command", () => {
    const [change] = changes([nested("minimist", "1.2.5", "1.2.6", [["grunt", "minimist"]], ["^1.2.5"])]);
    assert.ok(change);
    assert.deepEqual({ title: changeTitle(change), tag: DIFFICULTY[change.difficulty].tag, how: howText(change), more: moreText(change) }, {
      title: "Refresh package-lock.json",
      tag: "Drop-in",
      how: "Refresh package-lock.json with `npm update minimist`: the ranges you have already allow minimist 1.2.6.",
      more: undefined,
    });
  });

  test("an override names the direct dependencies that have no fix yet", () => {
    const nconf = nested("nconf", "0.10.0", "0.11.4", [["forever", "nconf"], ["broadway", "nconf"]], ["^0.10.0"]);
    const releases = new Map([
      ["forever", [release("1.0.0", { nconf: "^0.10.0" })]],
      ["broadway", [release("1.0.0", { nconf: "^0.10.0" })]],
      ["nconf", [release("0.10.0"), release("0.11.4")]],
    ]);
    const [change] = changes([nconf], releases);
    assert.ok(change);
    assert.deepEqual({ title: changeTitle(change), tag: DIFFICULTY[change.difficulty].tag, how: howText(change), note: changeNote(change) }, {
      title: "Override nconf to 0.11.4",
      tag: "May need code changes",
      how: 'Add `"nconf": "0.11.4"` to `overrides` in package.json, then run `npm install`.',
      note: "Or wait for forever and broadway to ship a fix.",
    });
  });

  test("an override waiting on three direct dependencies names them with commas", () => {
    const nconf = nested("nconf", "0.10.0", "0.11.4", [["forever", "nconf"], ["broadway", "nconf"], ["flatiron", "nconf"]], ["^0.10.0"]);
    const releases = new Map([
      ["forever", [release("1.0.0", { nconf: "^0.10.0" })]],
      ["broadway", [release("1.0.0", { nconf: "^0.10.0" })]],
      ["flatiron", [release("1.0.0", { nconf: "^0.10.0" })]],
      ["nconf", [release("0.10.0"), release("0.11.4")]],
    ]);
    const [change] = changes([nconf], releases);
    assert.equal(change && changeNote(change), "Or wait for forever, broadway and flatiron to ship a fix.");
  });

  test("no fixed version, a malicious package with none, and a package the walk could not place", () => {
    const [replace] = changes([finding({ name: "swig", version: "1.4.2", ranges: noFix })]);
    assert.ok(replace);
    assert.deepEqual(
      { title: changeTitle(replace), tag: DIFFICULTY[replace.difficulty], how: howText(replace), note: changeNote(replace) },
      { title: "Replace swig 1.4.2", tag: { tag: "No fix yet", short: "No fix yet" }, how: "No version fixes it yet: replace swig, or wait for a fix.", note: undefined },
    );
    const [remove] = changes([malicious({ name: "chalk", version: "5.6.1" })]);
    assert.ok(remove);
    assert.deepEqual({ title: changeTitle(remove), tag: DIFFICULTY[remove.difficulty].tag, how: howText(remove) }, { title: "Remove chalk 5.6.1", tag: "Remove", how: "Run `npm uninstall chalk`." });
    const [packageChange] = changes([BSON]);
    assert.ok(packageChange);
    assert.deepEqual({ title: changeTitle(packageChange), how: howText(packageChange), note: changeNote(packageChange) }, {
      title: "Update bson 1.0.9 → 1.1.4",
      how: "Update mongodb to a version that allows bson 1.1.4, or override bson to 1.1.4.",
      note: "We couldn't tell which update of mongodb brings the fix, so this is the package's own update.",
    });
  });

  test("a nested malicious package with no clean version is removed with the direct dependencies that bring it in", () => {
    const [change] = changes([nested("evil", "1.0.0", "1.0.1", [["a", "evil"], ["b", "evil"]], ["^1.0.0"], { malicious: true, ranges: noFix })]);
    assert.ok(change);
    assert.deepEqual([changeTitle(change), howText(change)], ["Remove evil 1.0.0", "Remove a and b, which bring it in."]);
  });
});

describe("Requirement: A change's Details", () => {
  test("each package says how it came in", () => {
    const [change] = changes([BSON, MONGODB], MONGODB_RELEASES);
    assert.deepEqual(change?.items.map(itemPath), ["via mongodb → mongodb-core → bson", "direct dependency"]);
  });
});

describe("Requirement: Start here and Do now", () => {
  test("a change that removes a malicious package carries the warning, and another change none", () => {
    const fsevents = nested("fsevents", "1.2.9", "1.2.11", [["nodemon", "fsevents"]], ["^1.2.7"], { malicious: true, severity: Severity.Unrated });
    const [refresh] = changes([fsevents, nested("minimist", "1.2.0", "1.2.6", [["grunt", "minimist"]], ["^1.2.0"])]);
    assert.ok(refresh);
    assert.equal(warningOf(refresh), "Its install scripts may already have run on developer machines and in CI. Treat those as compromised and rotate their secrets.");
    const [update] = changes([finding({ name: "qs", exploited: true })]);
    assert.ok(update);
    assert.equal(warningOf(update), undefined);
  });

  test("how many drop in, and how many may need code changes", () => {
    const report = reportOf([finding({ name: "b", ranges: fixedIn("1.0.1") }), finding({ name: "c", ranges: fixedIn("1.0.2") }), finding({ name: "d", ranges: fixedIn("2.0.0") }), finding({ name: "e", ranges: fixedIn("3.0.0") })]);
    assert.equal(dropInsText(report.changes), "2 drop-in");
    assert.equal(codeChangesText(report.changes), "2 may need code changes");
    assert.equal(codeChangesText(report.changes.slice(2)), "all may need code changes");
    assert.deepEqual([dropInsText(report.changes.slice(2)), codeChangesText(report.changes.slice(0, 2))], [undefined, undefined]);
  });
});

describe("Requirement: A row stays on one line", () => {
  // A row's chip and the tone of its dot.
  type Chip = { readonly chip: string; readonly tone: Tone };

  const top = (spec: Parameters<typeof finding>[0]): Chip => {
    const [change] = changes([finding({ name: "x", ...spec })]);
    assert.ok(change);
    return { chip: shortReasonText(change.top), tone: tone(change.top) };
  };

  test("Scenario: Short chip", () => {
    assert.deepEqual(top({ malicious: true, severity: Severity.Unrated, ranges: noFix }), { chip: "Malicious", tone: "critical" });
    assert.deepEqual(top({ exploited: true, severity: Severity.Low }), { chip: "Exploited", tone: "critical" });
    assert.deepEqual(top({ dev: true, severity: Severity.Critical }), { chip: "Dev only", tone: "critical" });
    assert.deepEqual(top({ severity: Severity.Critical }), { chip: "Critical", tone: "critical" });
    assert.deepEqual(top({ severity: Severity.High }), { chip: "High", tone: "high" });
    assert.deepEqual(top({ severity: Severity.Moderate }), { chip: "Moderate", tone: "moderate" });
    assert.deepEqual(top({ severity: Severity.Low }), { chip: "Low", tone: "low" });
  });

  test("the first reason that applies is the chip: malicious, then exploited, then development only", () => {
    assert.equal(top({ malicious: true, dev: true, ranges: noFix }).chip, "Malicious");
    assert.equal(top({ exploited: true, severity: Severity.Critical }).chip, "Exploited");
    assert.equal(top({ severity: Severity.High }).chip, "High");
  });

  test("an unrated severity is toned as moderate, as it is ranked", () => {
    assert.deepEqual(top({ severity: Severity.Unrated }), { chip: "Unrated", tone: "moderate" });
  });
});

describe("Requirement: Each advisory explains itself in plain words", () => {
  test("Scenario: Prototype pollution", () => {
    assert.equal(plainWords(["CWE-1321", "CWE-20"]), "Attackers can change how your app's objects behave");
  });

  test("Scenario: Unknown weakness", () => {
    for (const ids of [[], ["CWE-20"], ["CWE-9999"]]) assert.equal(plainWords(ids), undefined, ids.join());
  });

  test("a specific weakness wins over a generic one, whatever the order", () => {
    assert.equal(plainWords(["CWE-400", "CWE-1321"]), "Attackers can change how your app's objects behave");
    assert.equal(plainWords(["CWE-20", "CWE-94"]), "Attackers can run their own code on your server");
  });

  test("the common weaknesses in npm advisories each have their sentence", () => {
    const sentences = {
      "CWE-1333": "A crafted input can freeze your server",
      "CWE-400": "A crafted input can freeze your server",
      "CWE-94": "Attackers can run their own code on your server",
      "CWE-78": "Attackers can run commands on your server",
      "CWE-22": "Attackers can reach files outside the folders they should",
      "CWE-79": "Attackers can run scripts in your users' browsers",
      "CWE-918": "Attackers can make your server send requests for them",
      "CWE-502": "Crafted data can run attackers' code when your app loads it",
      "CWE-601": "Links on your site can send users to an attacker's page",
      "CWE-287": "Attackers can get past login or access checks",
      "CWE-200": "Private information can leak to attackers",
      "CWE-248": "A crafted input can crash your server",
    };
    for (const [id, sentence] of Object.entries(sentences)) assert.equal(plainWords([id]), sentence, id);
  });
});

describe("the wording tables", () => {
  test("cannot be changed", () => {
    assert.ok([DIFFICULTY, ...Object.values(DIFFICULTY)].every(Object.isFrozen));
  });
});
