import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { actionFor, finding, fixedIn, malicious, v } from "../../../../test/domain-support.ts";
import { bsonUnderMongodb, MONGODB_RELEASES, nested, release, type ReleaseList, reportOf } from "../../../../test/presenter-support.ts";
import { AffectedRange, type Finding } from "../../../domain/finding.ts";
import { UpdateChange, Urgency } from "../../../domain/change.ts";
import { ScanReport } from "../../../domain/scan-report.ts";
import { npmVersionScheme } from "../../outbound/npm/version-scheme.ts";
import { Severity } from "../../../domain/severity.ts";
import { planText } from "./plan-phrase.ts";

const noFix = [AffectedRange.of({})];
const planOfFindings = (findings: readonly Finding[], releases: ReleaseList = new Map()) => planText(reportOf(findings, 120, releases));

describe("Requirement: The plan", () => {
  const nconf = nested("nconf", "0.10.0", "0.11.4", [["forever", "nconf"]], ["^0.10.0"]);
  const releases = new Map([
    ["forever", [release("1.0.0", { nconf: "^0.10.0" })]],
    ["nconf", [release("0.10.0"), release("0.11.4")]],
  ]);

  test("Scenario: A real app's plan", () => {
    const findings = [
      nested("fsevents", "1.2.9", "1.2.11", [["nodemon", "fsevents"]], ["^1.2.7"], { id: "MAL-2023-1", malicious: true, severity: Severity.Unrated }),
      nested("minimist", "1.2.0", "1.2.6", [["grunt", "minimist"]], ["^1.2.0"], { severity: Severity.Critical, cweIds: ["CWE-1333"] }),
      nested("set-value", "1.2.0", "1.2.6", [["grunt", "set-value"]], ["^1.2.0"], { cweIds: ["CWE-400"] }),
      finding({ name: "underscore", version: "1.9.1", severity: Severity.Critical, cweIds: ["CWE-94"], ranges: fixedIn("1.13.8") }),
      finding({ name: "mongodb", version: "2.2.36", cweIds: ["CWE-248"], ranges: fixedIn("3.1.13") }),
      finding({ name: "marked", version: "0.3.5", cweIds: ["CWE-1333"], ranges: fixedIn("4.0.10") }),
      finding({ name: "mocha", version: "2.5.3", cweIds: ["CWE-1333"], ranges: fixedIn("6.2.3") }),
      finding({ name: "swig", version: "1.4.2", ranges: noFix }),
      nconf,
    ];
    assert.deepEqual(planOfFindings(findings, releases), [
      "Today: remove fsevents and rotate CI secrets, since its install scripts may have run on build machines.",
      "Quick wins: one `npm update` fixes 2 packages; 1 update is drop-in.",
      "Needs work: marked 0.3→4, mocha 2→6 and 1 more cross a major version.",
      "Blocked: swig has no fix, so plan to replace it; override nconf until forever ships a fix.",
      "Most urgent issues let a crafted request freeze or crash your server; 1 lets attackers run code.",
    ]);
  });

  test("Scenario: Clean", () => {
    assert.deepEqual(planOfFindings([]), ["No known issues in 120 packages checked. Only known advisories are checked, so this does not prove they are safe."]);
  });

  test("Scenario: Nothing urgent", () => {
    const waiting = [finding({ name: "a", severity: Severity.Moderate, ranges: fixedIn("1.0.1") }), finding({ name: "b", severity: Severity.Low }), finding({ name: "c", severity: Severity.Low })];
    assert.deepEqual(planOfFindings(waiting), ["Nothing is urgent. 3 updates can wait; 1 is drop-in."]);
    assert.deepEqual(planOfFindings([finding({ name: "b", severity: Severity.Low })]), ["Nothing is urgent. 1 update can wait."]);
  });

  test("today names what is exploited, or else the first change, a refresh with what it fixes", () => {
    const qs = finding({ name: "qs", version: "6.5.2", severity: Severity.Low, exploited: true, ranges: fixedIn("6.5.3") });
    assert.equal(planOfFindings([qs])[0], "Today: update qs to 6.5.3, since it is exploited in the wild.");
    const refresh = ["minimist", "ini"].map((name) => nested(name, "1.2.0", "1.2.6", [["grunt", name]], ["^1.2.0"]));
    assert.deepEqual(planOfFindings(refresh), ["Today: refresh package-lock.json with `npm update`, which fixes 2 packages."]);
    assert.equal(planOfFindings([finding({ name: "underscore", version: "1.9.1", ranges: fixedIn("1.13.8") })])[0], "Today: update underscore to 1.13.8.");
  });

  test("today removes every malicious package and names each exploited one, by itself or under the change that fixes it", () => {
    const bad = ["evil", "worse"].map((name) => malicious({ name, version: "1.0.0" }));
    const exploited = ["qs", "ms"].map((name) => finding({ name, version: "1.0.0", exploited: true, ranges: fixedIn("1.0.1") }));
    assert.equal(
      planOfFindings([...bad, ...exploited])[0],
      "Today: remove evil and worse and rotate CI secrets, since their install scripts may have run on build machines; update ms to 1.0.1 and update qs to 1.0.1, since ms and qs are exploited in the wild.",
    );
    const bson = bsonUnderMongodb({ id: "GHSA-bson-1.0.9", summary: "GHSA-bson-1.0.9", cweIds: [], severity: Severity.High, exploited: true });
    assert.equal(planOfFindings([bson], MONGODB_RELEASES)[0], "Today: update mongodb to 3.1.3, since bson is exploited in the wild.");
  });

  test("one major crosses, and two overrides wait for their parents", () => {
    assert.equal(planOfFindings([finding({ name: "a", severity: Severity.Critical }), finding({ name: "b", ranges: fixedIn("2.0.0") })])[1], "Needs work: a 1→99 and b 1→2 cross a major version.");
    const braces = nested("braces", "2.3.2", "3.0.3", [["forever", "braces"]], ["^2.3.1"]);
    const both = new Map([...releases, ["forever", [release("1.0.0", { nconf: "^0.10.0", braces: "^2.3.1" })]], ["braces", [release("2.3.2"), release("3.0.3")]]]);
    assert.equal(planOfFindings([nconf, braces], both).at(-1), "Blocked: override braces and nconf until their parents ship a fix.");
  });

  test("an update whose direct dependency has no version in the lockfile names no version it crosses from", () => {
    const action = actionFor(finding({ name: "express", version: "4.0.0", ranges: fixedIn("5.0.0") }));
    const fields = { key: "update express", name: "express", to: v("5.0.0"), items: [{ action, paths: [] }] };
    const update = UpdateChange.of(fields, npmVersionScheme, Urgency.FixFirst);
    const report = ScanReport.of({ fixFirst: [action], canWait: [], changes: [update], canWaitChanges: [], packagesChecked: 10, skipped: [], maxRegistryNames: 150 });
    assert.equal(planText(report)[1], "Needs work: express →5 crosses a major version.");
  });

  test("an update on 0.0.x names its whole versions, since each is its own release line", () => {
    assert.equal(planOfFindings([finding({ name: "minimist", version: "0.0.8", ranges: fixedIn("0.0.10") })])[1], "Needs work: minimist 0.0.8→0.0.10 crosses a major version.");
  });

  test("two packages with no fix are named together", () => {
    const none = ["swig", "marked"].map((name) => finding({ name, version: "1.0.0", ranges: noFix }));
    assert.equal(planOfFindings(none).at(-1), "Blocked: marked and swig have no fix, so plan to replace them.");
  });

  test("a list past two names says how many more", () => {
    const majors = ["a", "b", "c", "d"].map((name) => finding({ name, ranges: fixedIn("2.0.0") }));
    assert.equal(planOfFindings(majors)[1], "Needs work: a 1→2, b 1→2 and 2 more cross a major version.");
  });
});

describe("Requirement: The risk theme", () => {
  test("Scenario: Outage first, some code", () => {
    const outages = ["a", "b", "c", "d"].map((name) => finding({ name, cweIds: ["CWE-400"] }));
    const findings = [...outages, finding({ name: "e", cweIds: ["CWE-94"] })];
    assert.equal(planOfFindings(findings).at(-1), "Most urgent issues let a crafted request freeze or crash your server; 1 lets attackers run code.");
  });

  test("a theme under half is counted out of the total", () => {
    const findings = [finding({ name: "a", cweIds: ["CWE-79"] }), finding({ name: "b", cweIds: ["CWE-22"] }), finding({ name: "c" })];
    assert.equal(planOfFindings(findings).at(-1), "1 of the 3 urgent issues let attackers run scripts in your users' browsers.");
  });
});
