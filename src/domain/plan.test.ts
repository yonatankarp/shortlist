import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { finding, fixedIn, registry, v } from "../../test/domain-support.ts";
import { flatmapStreamViaEventStream, REQUEST_RELEASES, toughCookieViaRequest } from "../../test/domain-fixtures.ts";
import { AffectedRange, type Finding } from "./finding.ts";
import { type Change, Releases } from "./change.ts";
import {
  type AnyPlanLine,
  type BlockedLine,
  type CleanLine,
  type NeedsWorkLine,
  PlanLineKind,
  planOf,
  type QuickWinsLine,
  type RiskLine,
  type TodayLine,
  type WaitingLine,
} from "./plan.ts";
import { prioritize } from "./prioritize.ts";
import { Severity } from "./severity.ts";
import { unreachable } from "./unreachable.ts";
import { Theme } from "./weakness.ts";

const hop = (name: string, version: string, range: string) => ({ name, version: v(version), range });
// A nested package its parent's range already lets a refresh fix.
const refreshable = (name: string, spec: Parameters<typeof finding>[0] = {}) =>
  finding({ name, version: "1.2.9", direct: false, ways: [[hop("nodemon", "1.19.4", "^1.19.0"), hop(name, "1.2.9", "^1.2.7")]], wanted: ["^1.2.7"], ranges: fixedIn("1.2.11"), ...spec });

// Shaped like a real app: a malicious package a refresh removes with two others, a drop-in, two majors, a package
// with no fix and an override; most urgent issues freeze the server, one runs code.
const APP: Finding[] = [
  refreshable("fsevents", { id: "MAL-2023-462", malicious: true, severity: Severity.Unrated }),
  refreshable("minimist", { severity: Severity.Critical, cweIds: ["CWE-1333"] }),
  refreshable("set-value", { cweIds: ["CWE-400"] }),
  finding({ name: "underscore", version: "1.9.1", severity: Severity.Critical, cweIds: ["CWE-94"], ranges: fixedIn("1.13.8") }),
  finding({ name: "mongodb", version: "2.2.36", cweIds: ["CWE-248"], ranges: fixedIn("3.1.13") }),
  finding({ name: "marked", version: "0.3.5", cweIds: ["CWE-1333"], ranges: fixedIn("4.0.10") }),
  finding({ name: "swig", version: "1.4.2", ranges: [AffectedRange.of({})] }),
  toughCookieViaRequest({ severity: Severity.High }),
  finding({ name: "debug", version: "2.6.8", severity: Severity.Moderate, ranges: fixedIn("2.6.9") }),
];

const plan = (findings: readonly Finding[], releases: Releases = Releases.none()) => planOf(prioritize(findings, 120, [], npmVersionScheme, releases));
// Changes by the package each names.
type Names = readonly (string | undefined)[];

const names = (changes: readonly Change[]): Names => changes.map(({ name, items }) => name ?? items[0]?.action.name);

// A plan line as plain data, each change by its name.
type ShownToday = Omit<TodayLine, "changes" | "first"> & { readonly changes: Names; readonly first: string | undefined };
type ShownNeedsWork = Omit<NeedsWorkLine, "changes"> & { readonly changes: Names };
type ShownBlocked = Omit<BlockedLine, "noFix" | "overrides"> & { readonly noFix: Names; readonly overrides: Names };
type ShownLine = ShownToday | ShownNeedsWork | ShownBlocked | CleanLine | WaitingLine | QuickWinsLine | RiskLine;

// A line as plain data with its changes as names, so a test reads what the line is about.
function shown(line: AnyPlanLine): ShownLine {
  switch (line.kind) {
    case PlanLineKind.Today:
      return { ...line, changes: names(line.changes), first: line.first && names([line.first])[0] };
    case PlanLineKind.NeedsWork:
      return { ...line, changes: names(line.changes) };
    case PlanLineKind.Blocked:
      return { ...line, noFix: names(line.noFix), overrides: names(line.overrides) };
    case PlanLineKind.Clean:
    case PlanLineKind.Waiting:
    case PlanLineKind.QuickWins:
    case PlanLineKind.Risk:
      return { ...line };
    default:
      return unreachable(line);
  }
}

describe("Requirement: The plan", () => {
  test("Scenario: A real app's plan", () => {
    assert.deepEqual(plan(APP, registry(REQUEST_RELEASES)).map(shown), [
      { kind: "today", changes: ["fsevents"], first: undefined },
      { kind: "quick wins", refreshed: 2, dropIns: 1 },
      { kind: "needs work", changes: ["marked", "mongodb"] },
      { kind: "blocked", noFix: ["swig"], overrides: ["tough-cookie"] },
      { kind: "risk", theme: Theme.Outage, count: 4, total: 8, runCode: 1 },
    ]);
  });

  test("an exploited package is today's change, not the first one", () => {
    const qs = finding({ name: "qs", version: "6.5.2", severity: Severity.Low, exploited: true, ranges: fixedIn("6.5.3") });
    assert.deepEqual(shown(plan([qs, finding({ name: "lodash", ranges: fixedIn("99.0.0") })])[0]!), { kind: "today", changes: ["qs"], first: undefined });
  });

  test("with nothing malicious or exploited, today is the first change, and quick wins leave it out", () => {
    const lines = plan([refreshable("minimist", { severity: Severity.Critical }), refreshable("ini"), finding({ name: "marked", version: "0.3.5", ranges: fixedIn("4.0.10") })]);
    assert.deepEqual(lines.map(shown), [
      { kind: "today", changes: ["minimist"], first: "minimist" },
      { kind: "needs work", changes: ["marked"] },
    ]);
  });

  test("Scenario: Clean", () => {
    assert.deepEqual(plan([]).map(shown), [{ kind: "clean", packages: 120 }]);
  });

  test("Scenario: Nothing urgent", () => {
    const waiting = [finding({ name: "a", severity: Severity.Moderate, ranges: fixedIn("1.0.1") }), finding({ name: "b", severity: Severity.Low })];
    assert.deepEqual(plan(waiting).map(shown), [{ kind: "waiting", updates: 2, dropIns: 1 }]);
  });

  test("a malicious package with no clean version is today's, and no risk line without a known weakness", () => {
    assert.deepEqual(plan([flatmapStreamViaEventStream()]).map(shown), [{ kind: "today", changes: ["flatmap-stream"], first: undefined }]);
  });
});

describe("PlanLine", () => {
  test("each line, and the lists it holds, cannot be changed", () => {
    const lines = plan(APP, registry(REQUEST_RELEASES));
    assert.ok(Object.isFrozen(lines));
    for (const line of lines) {
      assert.ok(Object.isFrozen(line), line.kind);
      for (const value of Object.values(line)) if (Array.isArray(value)) assert.ok(Object.isFrozen(value), line.kind);
    }
  });
});
