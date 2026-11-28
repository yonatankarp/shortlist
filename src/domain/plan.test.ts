import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, fixedIn, malicious, v } from "../../test/domain-support.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import type { Move } from "./move.ts";
import { type PlanLine, planOf } from "./plan.ts";
import { prioritize } from "./prioritize.ts";
import { Severity } from "./severity.ts";
import { Theme } from "./weakness.ts";

const hop = (name: string, version: string, range: string) => ({ name, version: v(version), range });
// A nested package its parent's range already lets a refresh fix.
const refreshable = (name: string, spec: Parameters<typeof finding>[0] = {}) =>
  finding({ name, version: "1.2.9", direct: false, ways: [[hop("nodemon", "1.19.4", "^1.19.0"), hop(name, "1.2.9", "^1.2.7")]], wanted: ["^1.2.7"], ranges: fixedIn("1.2.11"), ...spec });

const nconf = finding({ name: "nconf", version: "0.10.0", direct: false, ways: [[hop("forever", "2.0.0", "^2.0.0"), hop("nconf", "0.10.0", "^0.10.0")]], wanted: ["^0.10.0"], ranges: fixedIn("0.11.4") });
const release = (version: string, dependencies: Record<string, string> = {}) => ({ version: v(version), dependencies });
const RELEASES = new Map([
  ["forever", [release("2.0.0", { nconf: "^0.10.0" })]],
  ["nconf", [release("0.10.0"), release("0.11.4")]],
]);

// Shaped like a real app: a malicious package a refresh removes with two others, a drop-in, two majors, a package
// with no fix and an override; most urgent issues freeze the server, one runs code.
const APP: Finding[] = [
  refreshable("fsevents", { id: "MAL-2023-1", malicious: true, severity: Severity.Unrated }),
  refreshable("minimist", { severity: Severity.Critical, cweIds: ["CWE-1333"] }),
  refreshable("set-value", { cweIds: ["CWE-400"] }),
  finding({ name: "underscore", version: "1.9.1", severity: Severity.Critical, cweIds: ["CWE-94"], ranges: fixedIn("1.13.8") }),
  finding({ name: "mongodb", version: "2.2.36", cweIds: ["CWE-248"], ranges: fixedIn("3.1.13") }),
  finding({ name: "marked", version: "0.3.5", cweIds: ["CWE-1333"], ranges: fixedIn("4.0.10") }),
  finding({ name: "swig", version: "1.4.2", ranges: [AffectedRange.of({})] }),
  nconf,
  finding({ name: "debug", version: "2.6.8", severity: Severity.Moderate, ranges: fixedIn("2.6.9") }),
];

const plan = (findings: readonly Finding[], releases = new Map()) => planOf(prioritize(findings, 120, [], npmVersionScheme, releases));
const names = (moves: readonly Move[]) => moves.map(({ name, items }) => name ?? items[0]?.action.name);

// A line with its moves as names, so a test reads what the line is about.
function shown(line: PlanLine) {
  if (line.kind === "today" || line.kind === "needs work") return { ...line, moves: names(line.moves) };
  if (line.kind === "blocked") return { ...line, noFix: names(line.noFix), overrides: names(line.overrides) };
  return line;
}

describe("Requirement: The plan", () => {
  test("Scenario: A real app's plan: today, quick wins, needs work, blocked and the risk", () => {
    assert.deepEqual(plan(APP, RELEASES).map(shown), [
      { kind: "today", moves: ["fsevents"] },
      { kind: "quick wins", refreshed: 2, dropIns: 1 },
      { kind: "needs work", moves: ["marked", "mongodb"] },
      { kind: "blocked", noFix: ["swig"], overrides: ["nconf"] },
      { kind: "risk", theme: Theme.Outage, count: 4, total: 8, runCode: 1 },
    ]);
  });

  test("Scenario: Exploited today", () => {
    const qs = finding({ name: "qs", version: "6.5.2", severity: Severity.Low, exploited: true, ranges: fixedIn("6.5.3") });
    assert.deepEqual(shown(plan([qs, finding({ name: "lodash", ranges: fixedIn("99.0.0") })])[0]!), { kind: "today", moves: ["qs"] });
  });

  test("with nothing malicious or exploited, today is the first move, and quick wins leave it out", () => {
    const lines = plan([refreshable("minimist", { severity: Severity.Critical }), refreshable("ini"), finding({ name: "marked", version: "0.3.5", ranges: fixedIn("4.0.10") })]);
    assert.deepEqual(lines.map(shown), [
      { kind: "today", moves: ["minimist"] },
      { kind: "needs work", moves: ["marked"] },
    ]);
  });

  test("Scenario: Clean", () => {
    assert.deepEqual(plan([]), [{ kind: "clean", packages: 120 }]);
  });

  test("Scenario: Nothing urgent", () => {
    const waiting = [finding({ name: "a", severity: Severity.Moderate, ranges: fixedIn("1.0.1") }), finding({ name: "b", severity: Severity.Low })];
    assert.deepEqual(plan(waiting), [{ kind: "waiting", updates: 2, dropIns: 1 }]);
  });

  test("a malicious package with no clean version is today's, and no risk line without a known weakness", () => {
    assert.deepEqual(plan([malicious({ name: "chalk", version: "5.6.1" })]).map(shown), [{ kind: "today", moves: ["chalk"] }]);
  });
});
