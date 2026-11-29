import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { actionFor, distinctAdvisories, finding, fixedIn, line, malicious, registry, v, way } from "../../test/domain-support.ts";
import {
  bsonViaMongodb,
  ejsTemplateInjection,
  flatmapStreamViaEventStream,
  lodashCommandInjection,
  REQUEST_RELEASES,
  toughCookieViaRequest,
} from "../../test/domain-fixtures.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import { Difficulty } from "./change.ts";
import { prioritize, rankActions, registryNamesOf } from "./prioritize.ts";
import { Reason, reasonOf } from "./remediation-action.ts";
import { type ScanReport, Verdict } from "./scan-report.ts";
import { Severity } from "./severity.ts";
import { skip, SkippedKind } from "./skipped.ts";

const exactly = (version: string) => AffectedRange.of({ introduced: v(version), lastAffected: v(version) });
const everyVersion = AffectedRange.of({});


function review(findings: Finding[], packagesChecked = 412): ScanReport {
  return prioritize(findings, packagesChecked, [], npmVersionScheme, new Map());
}

function onlyAction(findings: Finding[]) {
  const { actions } = review(findings);
  assert.equal(actions.length, 1);
  return actions[0]!;
}

const names = (actions: readonly { name: string }[]) => actions.map((action) => action.name);

describe("Requirement: Findings become actions", () => {
  test("Scenario: Same package at two versions", () => {
    const report = review([finding({ name: "qs", version: "6.5.2" }), finding({ name: "qs", version: "6.10.1" })]);
    assert.deepEqual(
      report.actions.map((action) => `${action.name}@${action.from.value}`).sort(),
      ["qs@6.10.1", "qs@6.5.2"],
    );
  });

  test("Scenario: Counts", () => {
    const report = review([
      finding({ name: "a", id: "GHSA-1" }),
      finding({ name: "a", id: "GHSA-2" }),
      finding({ name: "a", id: "GHSA-3" }),
      finding({ name: "b", id: "GHSA-4" }),
      finding({ name: "b", id: "GHSA-5" }),
      finding({ name: "b", id: "GHSA-shared" }),
      finding({ name: "c", id: "GHSA-shared" }),
      finding({ name: "c", id: "GHSA-6" }),
    ]);
    assert.equal(distinctAdvisories(report), 7);
    assert.equal(report.actions.length, 3);
  });

  test("Scenario: One update fixes several issues", () => {
    const action = onlyAction([
      finding({ name: "lodash", version: "4.17.15", id: "A", ranges: fixedIn("4.17.19") }),
      finding({ name: "lodash", version: "4.17.15", id: "B", ranges: fixedIn("4.17.21") }),
    ]);
    assert.equal(action.to?.value, "4.17.21");
    assert.deepEqual(action.advisoriesResolved.map((advisory) => advisory.id), ["A", "B"]);
  });

  test("the same advisory reported twice for one installed version counts once", () => {
    const action = onlyAction([finding({ id: "A" }), finding({ id: "A", direct: false })]);
    assert.equal(action.advisoriesResolved.length, 1);
  });

  test("the path and other ways of the package are carried onto its action", () => {
    const action = onlyAction([finding({ name: "qs", direct: false, path: ["express", "body-parser", "qs"], otherWays: 2 })]);
    assert.deepEqual({ path: action.path, otherWays: action.otherWays }, { path: ["express", "body-parser", "qs"], otherWays: 2 });
  });

  test("the report keeps the packages checked, the distinct advisories and what was skipped", () => {
    const skipped = [skip(SkippedKind.Git, "left-pad")];
    const report = prioritize([finding({ name: "a", id: "A" }), finding({ name: "b", id: "A" })], 120, skipped, npmVersionScheme, new Map());
    assert.equal(report.packagesChecked, 120);
    assert.equal(distinctAdvisories(report), 1);
    assert.deepEqual(report.skipped, skipped);
  });
});

describe("Requirement: Advisories without a fix are flagged, never hidden", () => {
  test("Scenario: No fix", () => {
    const action = onlyAction([
      finding({ name: "minimist", version: "1.2.0", id: "A", ranges: [AffectedRange.of({ lastAffected: v("1.2.5") })] }),
    ]);
    assert.equal(action.to, undefined);
    assert.equal(action.advisoriesResolved.length, 0);
    assert.deepEqual(action.unfixed.map((advisory) => advisory.id), ["A"]);
  });

  test("Scenario: Partly fixable", () => {
    const action = onlyAction([
      finding({ name: "axios", version: "0.21.0", id: "fixed", ranges: fixedIn("0.21.2") }),
      finding({ name: "axios", version: "0.21.0", id: "unfixed", ranges: [AffectedRange.of({})] }),
    ]);
    assert.equal(action.to?.value, "0.21.2", "counts as having a fix");
    assert.deepEqual(action.advisoriesResolved.map((advisory) => advisory.id), ["fixed"]);
    assert.deepEqual(action.unfixed.map((advisory) => advisory.id), ["unfixed"]);
  });

  test("an action whose target resolves every advisory is not marked no fix yet", () => {
    const action = onlyAction([finding({ ranges: fixedIn("1.0.1") })]);
    assert.deepEqual(action.unfixed, []);
  });
});

describe("Requirement: Updates that may need code changes are marked", () => {
  test("Scenario: Major update", () => {
    const report = review([ejsTemplateInjection()]);
    assert.equal(report.actions[0]?.to?.value, "3.1.7");
    assert.equal(report.changes[0]?.difficulty, Difficulty.CodeChanges);
  });

  test("Scenario: Compatible update", () => {
    const [change] = review([lodashCommandInjection()]).changes;
    assert.equal(line(change!), "update lodash 4.17.15 → 4.17.21: lodash");
    assert.equal(change!.difficulty, Difficulty.DropIn);
  });

  test("an action without a target is not marked", () => {
    assert.notEqual(review([finding({ ranges: [everyVersion] })]).changes[0]?.difficulty, Difficulty.CodeChanges);
  });
});

function ranked(findings: Finding[]): string[] {
  return review(findings).actions.map((action) => `${action.name}@${action.from.value}`);
}

describe("Requirement: Actions are ranked by the risk they remove", () => {
  test("Scenario: Malicious beats exploited", () => {
    const order = ranked([finding({ name: "a", severity: Severity.Critical, exploited: true }), malicious({ name: "z" })]);
    assert.deepEqual(order, ["z@1.0.0", "a@1.0.0"]);
  });

  test("Scenario: Exploited beats severity", () => {
    const order = ranked([
      finding({ name: "a", severity: Severity.Critical }),
      finding({ name: "z", severity: Severity.Moderate, exploited: true }),
    ]);
    assert.deepEqual(order, ["z@1.0.0", "a@1.0.0"]);
  });

  test("Scenario: Severity beats exposure", () => {
    const order = ranked([
      finding({ name: "a", severity: Severity.High, direct: true }),
      finding({ name: "z", severity: Severity.Critical, direct: false }),
    ]);
    assert.deepEqual(order, ["z@1.0.0", "a@1.0.0"]);
  });

  test("Scenario: Exposure breaks a severity tie", () => {
    assert.deepEqual(ranked([finding({ name: "a", direct: false }), finding({ name: "z", direct: true })]), ["z@1.0.0", "a@1.0.0"]);
    assert.deepEqual(
      ranked([finding({ name: "a", exploited: true, dev: true }), finding({ name: "z", exploited: true, dev: false })]),
      ["z@1.0.0", "a@1.0.0"],
    );
  });

  test("runtime before direct: a runtime indirect action ranks above a development-only direct one", () => {
    // Both exploited, so both are in Fix first and only the comparators order them; z wins, so the name cannot.
    const order = ranked([
      finding({ name: "a", exploited: true, dev: true, direct: true }),
      finding({ name: "z", exploited: true, dev: false, direct: false }),
    ]);
    assert.deepEqual(order, ["z@1.0.0", "a@1.0.0"]);
  });

  test("direct before a fix: a direct action without a fix ranks above an indirect one with a fix", () => {
    const order = ranked([finding({ name: "a", direct: false }), finding({ name: "z", direct: true, ranges: [AffectedRange.of({})] })]);
    assert.deepEqual(order, ["z@1.0.0", "a@1.0.0"]);
  });

  test("Scenario: A fix breaks a full tie", () => {
    const order = ranked([finding({ name: "a", ranges: [AffectedRange.of({})] }), finding({ name: "z" })]);
    assert.deepEqual(order, ["z@1.0.0", "a@1.0.0"]);
  });

  test("then by package name, then by installed version, lower first", () => {
    const order = ranked([finding({ name: "b", version: "1.0.0" }), finding({ name: "a", version: "1.10.0" }), finding({ name: "a", version: "1.9.0" })]);
    assert.deepEqual(order, ["a@1.9.0", "a@1.10.0", "b@1.0.0"]);
  });

  test("an unrated advisory ranks with moderate ones", () => {
    const order = ranked([
      finding({ name: "low", severity: Severity.Low }),
      finding({ name: "moderate", severity: Severity.Moderate }),
      finding({ name: "high", severity: Severity.High }),
      finding({ name: "lacks-rating", severity: Severity.Unrated }),
    ]);
    assert.deepEqual(order, ["high@1.0.0", "lacks-rating@1.0.0", "moderate@1.0.0", "low@1.0.0"], "ties with moderate, broken by name");
  });

  test("Can wait keeps the ranking: a critical development-only action ranks above a moderate runtime one", () => {
    const report = review([finding({ name: "a", severity: Severity.Moderate }), finding({ name: "z", severity: Severity.Critical, dev: true })]);
    assert.deepEqual(names(report.canWait), ["z", "a"]);
  });

  test("an action's severity is its most severe advisory, and it is exploited when any advisory is", () => {
    const action = onlyAction([
      finding({ id: "A", severity: Severity.Low, exploited: true }),
      finding({ id: "B", severity: Severity.Critical }),
      finding({ id: "C", severity: Severity.Moderate }),
    ]);
    assert.equal(action.severity, Severity.Critical);
    assert.equal(action.exploited, true);
  });

  test("a rated advisory sets the action's severity over an unrated one of the same rank", () => {
    for (const severities of [[Severity.Unrated, Severity.Moderate], [Severity.Moderate, Severity.Unrated]]) {
      const action = onlyAction(severities.map((severity) => finding({ id: severity, severity })));
      assert.equal(action.severity, Severity.Moderate);
    }
  });

  test("the report lists every action, Fix first then Can wait", () => {
    const report = review([
      ...["e", "d", "c", "b", "a"].map((name) => finding({ name })),
      finding({ name: "x", severity: Severity.Critical, dev: true }),
    ]);
    assert.deepEqual(names(report.actions), ["a", "b", "c", "d", "e", "x"]);
  });
});

describe("Requirement: Fix first holds only the urgent fixes", () => {
  test("Scenario: High goes first, moderate waits", () => {
    const report = review([finding({ name: "a", severity: Severity.High }), finding({ name: "b", severity: Severity.Moderate })]);
    assert.deepEqual(names(report.fixFirst), ["a"]);
    assert.deepEqual(names(report.canWait), ["b"]);
  });

  test("Scenario: Critical development tool", () => {
    const report = review([finding({ severity: Severity.Critical, dev: true })]);
    assert.deepEqual(report.fixFirst, []);
    assert.equal(report.canWait.length, 1);
  });

  test("Scenario: Malicious or exploited development tool", () => {
    for (const urgent of [malicious({ dev: true }), finding({ severity: Severity.Low, exploited: true, dev: true })]) {
      const report = review([urgent]);
      assert.equal(report.fixFirst.length, 1);
      assert.deepEqual(report.canWait, []);
    }
  });

  test("a critical runtime action goes first; a low or unrated runtime one waits", () => {
    assert.equal(review([finding({ severity: Severity.Critical })]).fixFirst.length, 1);
    for (const severity of [Severity.Low, Severity.Unrated]) {
      assert.deepEqual(review([finding({ severity })]).fixFirst, [], severity);
    }
  });

  test("an action is malicious when any of its advisories is", () => {
    const action = onlyAction([finding({ id: "GHSA-1" }), malicious()]);
    assert.equal(action.malicious, true);
    assert.equal(onlyAction([finding()]).malicious, false);
  });

  test("Scenario: Malicious release with a fixed version", () => {
    const report = review([
      malicious({ name: "debug", version: "4.4.2", id: "MAL-2025-46974", ranges: [exactly("4.4.2")] }),
      finding({ name: "debug", version: "4.4.2", id: "GHSA-4x49-vf9v-38px", severity: Severity.High, ranges: [AffectedRange.of({ introduced: v("4.4.2"), fixed: v("4.4.3") })] }),
    ]);
    assert.equal(report.actions.length, 1);
    const [action] = report.actions;
    assert.equal(action?.malicious, true);
    assert.equal(action?.to?.value, "4.4.3");
    assert.deepEqual(action?.advisoriesResolved.map(({ id }) => id), ["MAL-2025-46974", "GHSA-4x49-vf9v-38px"]);
    assert.equal(distinctAdvisories(report), 2);
  });

  test("a malicious package with no clean version has no target", () => {
    const action = onlyAction([flatmapStreamViaEventStream()]);
    assert.equal(action.to, undefined);
  });
});

// change.test.ts plans changes from actions already ranked and sorted into their list; these check the ranking hands
// them over that way.
describe("the report plans its changes from the ranked lists", () => {
  test("Fix first changes come in rank order: malicious, exploited and critical changes are done now", () => {
    const report = review([
      finding({ name: "critical-major", version: "1.0.0", severity: Severity.Critical, ranges: fixedIn("2.0.0") }),
      finding({ name: "exploited-major", version: "1.0.0", severity: Severity.Low, exploited: true, ranges: fixedIn("2.0.0") }),
      malicious({ name: "bad", version: "1.0.0" }),
      finding({ name: "high-drop-in", version: "1.0.0", ranges: fixedIn("1.0.1") }),
    ]);
    assert.deepEqual(
      report.changes.map(({ name, group }) => `${name} ${group}`),
      ["bad do now", "exploited-major do now", "critical-major do now", "high-drop-in do now"],
    );
  });

  test("Can wait actions become the can-wait changes, and the urgent changes are unchanged", () => {
    const refreshable = (name: string) =>
      finding({ name, version: "1.2.0", severity: Severity.Moderate, direct: false, ways: [[{ name: "grunt", version: v("1.0.0"), range: "^1.0.0" }, { name, version: v("1.2.0"), range: "^1.2.0" }]], wanted: ["^1.2.0"], ranges: fixedIn("1.2.1") });
    const report = review([finding({ name: "debug", version: "2.6.8", severity: Severity.Low, ranges: fixedIn("2.6.9") }), refreshable("kind-of"), finding({ name: "urgent" }), refreshable("ini")]);
    assert.deepEqual(report.changes.map(line), ["update urgent 1.0.0 → 99.0.0: urgent"]);
    assert.deepEqual(report.canWaitChanges.map(line), ["refresh - → -: ini, kind-of", "update debug 2.6.8 → 2.6.9: debug"]);
  });

  test("both lists are planned with the registry's releases", () => {
    const plan = (found: Finding) => prioritize([found], 1, [], npmVersionScheme, registry(REQUEST_RELEASES));
    assert.deepEqual(plan(toughCookieViaRequest({ severity: Severity.High })).changes.map(line), ["override tough-cookie 2.4.3 → 4.1.3: tough-cookie"]);
    assert.deepEqual(plan(toughCookieViaRequest({ severity: Severity.Moderate })).canWaitChanges.map(line), ["override tough-cookie 2.4.3 → 4.1.3: tough-cookie"]);
  });

  test("a package with one finding gets the action change.test.ts plans from", () => {
    for (const found of [finding(), bsonViaMongodb(), malicious(), finding({ ranges: [everyVersion] })]) {
      assert.deepEqual(onlyAction([found]), actionFor(found));
    }
  });
});

describe("Requirement: Each change gives one reason", () => {
  test("Scenario: Exploited and critical", () => {
    assert.equal(reasonOf(onlyAction([finding({ exploited: true, severity: Severity.Critical })])), Reason.Exploited);
  });

  test("Scenario: Moderate waits with its reason", () => {
    const report = review([finding({ severity: Severity.Moderate })]);
    assert.equal(report.canWait.length, 1);
    assert.equal(reasonOf(report.canWait[0]!), Severity.Moderate);
  });

  test("malicious comes before every other reason", () => {
    const action = onlyAction([malicious({ dev: true }), finding({ id: "GHSA-1", exploited: true, severity: Severity.Critical, dev: true })]);
    assert.equal(reasonOf(action), Reason.Malicious);
  });

  test("exploited comes before development only", () => {
    assert.equal(reasonOf(onlyAction([finding({ exploited: true, dev: true })])), Reason.Exploited);
  });

  test("development only comes before the severity", () => {
    assert.equal(reasonOf(onlyAction([finding({ severity: Severity.Critical, dev: true })])), Reason.DevelopmentOnly);
  });

  test("otherwise the severity, unrated included", () => {
    assert.equal(reasonOf(onlyAction([finding({ severity: Severity.High })])), Severity.High);
    assert.equal(reasonOf(onlyAction([finding({ severity: Severity.Unrated })])), Severity.Unrated);
  });
});

describe("Requirement: The verdict level", () => {
  test("Scenario: Critical pushed aside", () => {
    const report = review([
      finding({ name: "p", id: "P", severity: Severity.High }),
      finding({ name: "x", id: "C1", severity: Severity.Critical, dev: true }),
      finding({ name: "y", id: "C2", severity: Severity.Critical, dev: true }),
    ]);
    assert.equal(report.verdict, Verdict.High);
    assert.equal(report.criticalWaiting, 2);
  });

  test("Scenario: Nothing outranks the verdict", () => {
    const report = review([finding({ name: "p", id: "P", severity: Severity.Critical }), finding({ name: "x", id: "X", severity: Severity.Critical, dev: true })]);
    assert.equal(report.verdict, Verdict.Critical);
    assert.equal(report.criticalWaiting, 0);
  });

  test("criticals pushed aside are distinct advisory ids, counted with nothing urgent too", () => {
    const report = review([
      finding({ name: "a", version: "1.0.0", id: "C1", severity: Severity.Critical, dev: true }),
      finding({ name: "a", version: "2.0.0", id: "C1", severity: Severity.Critical, dev: true }),
      finding({ name: "b", id: "C2", severity: Severity.Critical, dev: true }),
    ]);
    assert.equal(report.verdict, Verdict.NothingUrgent);
    assert.equal(report.criticalWaiting, 2);
  });

  test("only critical advisories are counted, each by its own severity", () => {
    const report = review([
      finding({ name: "x", id: "M", severity: Severity.Moderate, dev: true }),
      finding({ name: "x", id: "H", severity: Severity.High, dev: true }),
      finding({ name: "x", id: "C", severity: Severity.Critical, dev: true }),
      finding({ name: "y", id: "U", severity: Severity.Unrated, dev: true }),
    ]);
    assert.equal(report.criticalWaiting, 1);
    assert.equal(review([finding({ severity: Severity.High, dev: true })]).criticalWaiting, 0);
  });

  test("an advisory without a fix counts as well", () => {
    const report = review([finding({ id: "C", severity: Severity.Critical, dev: true, ranges: [everyVersion] })]);
    assert.equal(report.criticalWaiting, 1);
  });

  test("Scenario: Exploited", () => {
    const report = review([finding({ name: "a", severity: Severity.Moderate, exploited: true }), finding({ name: "b", severity: Severity.High })]);
    assert.equal(report.fixFirst[0]?.name, "a");
    assert.equal(report.verdict, Verdict.Critical);
  });

  test("a malicious action with only an unrated advisory makes it critical", () => {
    assert.equal(review([malicious(), finding({ name: "b", severity: Severity.High })]).verdict, Verdict.Critical);
    assert.equal(review([malicious({ dev: true })]).verdict, Verdict.Critical);
  });

  test("Scenario: Worst is high", () => {
    const report = review([
      finding({ name: "a", severity: Severity.Moderate }),
      finding({ name: "b", severity: Severity.High }),
      finding({ name: "c", severity: Severity.Critical, dev: true }),
    ]);
    assert.equal(report.verdict, Verdict.High);
  });

  test("Scenario: Nothing urgent", () => {
    const report = review([finding({ name: "a", severity: Severity.Critical, dev: true }), finding({ name: "b", severity: Severity.Moderate })]);
    assert.equal(report.verdict, Verdict.NothingUrgent);
  });

  test("Scenario: No findings", () => {
    const report = review([], 120);
    assert.equal(report.verdict, Verdict.Clean);
    assert.equal(report.criticalWaiting, 0);
  });

  test("a critical runtime action makes it critical", () => {
    assert.equal(review([finding({ severity: Severity.Critical })]).verdict, Verdict.Critical);
  });
});

describe("Requirement: Registry lookups are bounded", () => {
  test("the urgent changes' names come first, then the can-wait changes', each once, up to the cap", () => {
    const qs = finding({ name: "qs", version: "6.5.2", severity: Severity.Moderate, direct: false, ways: [way("express@4.0.0 ^4.0.0", "qs@6.5.2 6.5.2")], wanted: ["6.5.2"], ranges: fixedIn("6.5.3") });
    const ranked = rankActions([qs, bsonViaMongodb()], npmVersionScheme);
    assert.deepEqual(registryNamesOf(ranked, npmVersionScheme, 10), ["mongodb", "mongodb-core", "bson", "express", "qs"]);
    const capped = registryNamesOf(ranked, npmVersionScheme, 4);
    assert.deepEqual(capped, ["mongodb", "mongodb-core", "bson", "express"]);
    assert.ok(Object.isFrozen(capped));
  });
});
