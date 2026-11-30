import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { dependency, RecordingLogger } from "../../../../test/application-support.ts";
import { FakeFetch, json, noAnswer, type Route } from "../../../../test/http-support.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { DependencyAdvisories } from "../../../domain/advisory-record.ts";
import { DataSource, FailureKind } from "../../../domain/failure.ts";
import type { AffectedRange } from "../../../domain/finding.ts";
import type { Dependency } from "../../../domain/lockfile.ts";
import { SkippedKind } from "../../../domain/skipped.ts";
import { Severity } from "../../../domain/severity.ts";
import { osvAdvisoryIds } from "./advisory-ids.ts";
import { OsvAdvisorySource, type QueryBatch } from "./advisory-source.ts";

const BATCH = "https://api.osv.dev/v1/querybatch";
const vuln = (id: string) => `https://api.osv.dev/v1/vulns/${id}`;

// Shaped like OSV.dev's records, trimmed to the fields the adapter reads plus a few it must ignore.
const LODASH_RECORD = {
  id: "GHSA-35jh-r3h4-6jhm",
  modified: "2024-03-01T00:00:00Z",
  summary: "Command Injection in lodash",
  details: "lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
  aliases: ["CVE-2021-23337"],
  affected: [
    {
      package: { ecosystem: "npm", name: "lodash" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
      database_specific: { source: "https://example.test/advisories" },
    },
  ],
  database_specific: { severity: "HIGH", cwe_ids: ["CWE-77"] },
};

// Malicious-package records, trimmed the same way. A compromised release lists exact versions and no range.
const CHALK_RECORD = {
  id: "MAL-2025-46969",
  modified: "2025-09-12T01:13:34Z",
  summary: "Malicious code in chalk (npm)",
  aliases: ["GHSA-2v46-p5h4-248w"],
  affected: [{ package: { ecosystem: "npm", name: "chalk" }, versions: ["5.6.1"] }],
};

const FLATMAP_RECORD = {
  id: "MAL-2025-20690",
  modified: "2025-08-14T18:52:04Z",
  summary: "Malicious code in flatmap-stream (npm)",
  affected: [{ package: { ecosystem: "npm", name: "flatmap-stream" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }],
};

const DEBUG_MAL_RECORD = {
  id: "MAL-2025-46974",
  modified: "2025-09-16T06:44:36Z",
  summary: "Malicious code in debug (npm)",
  aliases: ["CVE-2025-59144", "GHSA-4x49-vf9v-38px", "GHSA-8mgj-vmr8-frr6"],
  affected: [{ package: { ecosystem: "npm", name: "debug" }, versions: ["4.4.2"] }],
};

const DEBUG_GHSA_RECORD = {
  id: "GHSA-4x49-vf9v-38px",
  modified: "2025-09-16T06:44:36Z",
  summary: "debug@4.4.2 contains malware after npm account takeover",
  aliases: ["CVE-2025-59144", "GHSA-8mgj-vmr8-frr6", "MAL-2025-46974"],
  affected: [
    {
      package: { ecosystem: "npm", name: "debug" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "4.4.2" }, { fixed: "4.4.3" }] }],
      versions: ["4.4.2"],
    },
  ],
  database_specific: { severity: "HIGH" },
};

const LODASH = dependency("lodash", "4.17.15");

type Run = { advisories: OsvAdvisorySource; fake: FakeFetch; logger: RecordingLogger };

type Limits = { readonly timeoutMs?: number; readonly detailsAtOnce?: number };

function osv(routes: Record<string, Route>, limits: Limits = {}): Run {
  const fake = new FakeFetch(routes);
  const logger = new RecordingLogger();
  return { advisories: new OsvAdvisorySource({ fetch: fake.fetch, logger, ids: osvAdvisoryIds, ...limits }), fake, logger };
}

function match(run: Run, dependencies: readonly Dependency[]) {
  return run.advisories.match(dependencies);
}

// Answers each query with the ids listed under its name@version.
function batchOf(idsByPackage: Record<string, string[]>): Route {
  return ({ body }) => {
    const { queries } = body as QueryBatch;
    return json({ results: queries.map((query) => ({ vulns: (idsByPackage[`${query.package.name}@${query.version}`] ?? []).map((id) => ({ id, modified: "2024-03-01T00:00:00Z" })) })) });
  };
}

function rangesOf(ranges: readonly AffectedRange[]) {
  return ranges.map(({ introduced, fixed, lastAffected }) => ({ introduced: introduced?.value, fixed: fixed?.value, lastAffected: lastAffected?.value }));
}

describe("Requirement: Advisories come from OSV.dev", () => {
  test("a matched advisory is read with its id, CVE aliases, weaknesses, summary, severity and ranges", async () => {
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [LODASH_RECORD.id] }), [vuln(LODASH_RECORD.id)]: () => json(LODASH_RECORD) });
    const [result] = await match(run, [LODASH]);
    assert.equal(result?.dependency, LODASH);
    const [advisory] = result?.advisories ?? [];
    assert.equal(advisory?.id, "GHSA-35jh-r3h4-6jhm");
    assert.deepEqual(advisory?.cveAliases, ["CVE-2021-23337"]);
    assert.equal(advisory?.summary, "Command Injection in lodash");
    assert.equal(advisory?.severity, Severity.High);
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [{ introduced: undefined, fixed: "4.17.21", lastAffected: undefined }]);
    assert.equal(advisory?.malicious, false);
    assert.deepEqual(advisory?.cweIds, ["CWE-77"]);
    assert.deepEqual(result?.skipped, []);
    assert.ok(!("exploited" in (advisory ?? {})), "exploited is set by the runner, from the catalog");
  });

  test("an advisory keeps its weakness ids as given, and has none when it lists none", async () => {
    const odd = { ...LODASH_RECORD, id: "GHSA-odd", database_specific: { cwe_ids: ["CWE-1321", 7, "CWE-20"] } };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [odd.id, CHALK_RECORD.id] }), [vuln(odd.id)]: () => json(odd), [vuln(CHALK_RECORD.id)]: () => json(CHALK_RECORD) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(
      result?.advisories.map(({ id, cweIds }) => ({ id, cweIds })),
      [{ id: "GHSA-odd", cweIds: ["CWE-1321", "CWE-20"] }],
    );
  });

  test("a package without advisories gets none, and no details are fetched", async () => {
    const run = osv({ [BATCH]: () => json({ results: [{}] }) });
    const express = dependency("express", "4.21.2");
    assert.deepEqual(await match(run, [express]), [DependencyAdvisories.of({ dependency: express, advisories: [], skipped: [] })]);
    assert.equal(run.fake.sent.length, 1);
  });

  test("Scenario: Exact affected versions", async () => {
    const chalk = dependency("chalk", "5.6.1");
    const run = osv({ [BATCH]: batchOf({ "chalk@5.6.1": [CHALK_RECORD.id] }), [vuln(CHALK_RECORD.id)]: () => json(CHALK_RECORD) });
    const [result] = await match(run, [chalk]);
    const [advisory] = result?.advisories ?? [];
    assert.equal(advisory?.id, "MAL-2025-46969");
    assert.equal(advisory?.malicious, true);
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [{ introduced: "5.6.1", fixed: undefined, lastAffected: "5.6.1" }]);
    assert.deepEqual(result?.skipped, []);
  });

  test("exact versions are read only for a package entry without a SEMVER range, and only for the dependency's package", async () => {
    const record = {
      id: "GHSA-both",
      affected: [
        { package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }], versions: ["4.17.15", "4.17.20"] },
        { package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "GIT", repo: "https://example.test/lodash.git", events: [{ introduced: "abc" }] }], versions: ["4.17.15"] },
        { package: { ecosystem: "npm", name: "lodash-es" }, versions: ["4.17.15"] },
        { package: { ecosystem: "npm", name: "lodash" }, versions: ["4.17", 7] },
      ],
    };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [record.id] }), [vuln(record.id)]: () => json(record) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(rangesOf(result?.advisories[0]?.ranges ?? []), [
      { introduced: undefined, fixed: "4.17.21", lastAffected: undefined },
      { introduced: "4.17.15", fixed: undefined, lastAffected: "4.17.15" },
    ]);
    assert.deepEqual(result?.skipped, [{ id: "GHSA-both", kind: SkippedKind.RangeNotRead }], "the version 4.17 cannot be read");
  });

  test("only npm SEMVER ranges of the dependency's own package are read, one range per introduced event", async () => {
    const record = {
      id: "GHSA-many-ranges",
      aliases: ["GHSA-other-id", "CVE-2020-0001"],
      affected: [
        {
          package: { ecosystem: "npm", name: "lodash" },
          ranges: [
            { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }, { introduced: "4.17.13" }, { fixed: "4.17.21" }] },
            { type: "SEMVER", events: [{ introduced: "5.0.0" }, { last_affected: "5.0.2" }] },
            { type: "SEMVER", events: [{ introduced: "6.0.0" }, { limit: "7.0.0" }] },
            { type: "GIT", repo: "https://example.test/lodash.git", events: [{ introduced: "abc" }, { fixed: "def" }] },
          ],
        },
        { package: { ecosystem: "npm", name: "lodash-es" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }] },
        { package: { ecosystem: "PyPI", name: "lodash" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }] },
      ],
      database_specific: { severity: "SEVERE" },
    };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [record.id] }), [vuln(record.id)]: () => json(record) });
    const [advisory] = (await match(run, [LODASH]))[0]?.advisories ?? [];
    assert.deepEqual(advisory?.cveAliases, ["CVE-2020-0001"]);
    assert.equal(advisory?.severity, Severity.Unrated, "a severity it does not know is unrated");
    assert.equal(advisory?.summary, "");
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [
      { introduced: undefined, fixed: "4.17.12", lastAffected: undefined },
      { introduced: "4.17.13", fixed: "4.17.21", lastAffected: undefined },
      { introduced: "5.0.0", fixed: undefined, lastAffected: "5.0.2" },
      { introduced: "6.0.0", fixed: undefined, lastAffected: undefined },
    ]);
  });

  test("events before the first introduced, and closing events after a range is closed, are ignored; an open range stays open", async () => {
    const events = [
      { fixed: "1.0.0" },
      { introduced: "2.0.0" },
      { introduced: "3.0.0" },
      { fixed: "3.1.0", last_affected: "3.0.9" },
      { fixed: "3.2.0" },
      { introduced: "4.0.0" },
      { last_affected: "4.0.5" },
      { introduced: "5.0.0" },
    ];
    const record = { id: "GHSA-odd-events", affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events }] }] };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [record.id] }), [vuln(record.id)]: () => json(record) });
    const [advisory] = (await match(run, [LODASH]))[0]?.advisories ?? [];
    assert.deepEqual(rangesOf(advisory?.ranges ?? []), [
      { introduced: "2.0.0", fixed: undefined, lastAffected: undefined },
      { introduced: "3.0.0", fixed: "3.1.0", lastAffected: undefined },
      { introduced: "4.0.0", fixed: undefined, lastAffected: "4.0.5" },
      { introduced: "5.0.0", fixed: undefined, lastAffected: undefined },
    ]);
  });

  test("an advisory whose id starts with MAL- is malicious, and one that only aliases a MAL- id is not", async () => {
    const debug = dependency("debug", "4.4.2");
    const flatmap = dependency("flatmap-stream", "0.1.1", { direct: false });
    const run = osv({
      [BATCH]: batchOf({ "debug@4.4.2": [DEBUG_GHSA_RECORD.id, DEBUG_MAL_RECORD.id], "flatmap-stream@0.1.1": [FLATMAP_RECORD.id] }),
      [vuln(DEBUG_GHSA_RECORD.id)]: () => json(DEBUG_GHSA_RECORD),
      [vuln(DEBUG_MAL_RECORD.id)]: () => json(DEBUG_MAL_RECORD),
      [vuln(FLATMAP_RECORD.id)]: () => json(FLATMAP_RECORD),
    });
    const [forDebug, forFlatmap] = await match(run, [debug, flatmap]);
    assert.deepEqual(
      forDebug?.advisories.map(({ id, malicious, severity }) => ({ id, malicious, severity })),
      [
        { id: "GHSA-4x49-vf9v-38px", malicious: false, severity: Severity.High },
        { id: "MAL-2025-46974", malicious: true, severity: Severity.Unrated },
      ],
    );
    assert.deepEqual(rangesOf(forDebug?.advisories[0]?.ranges ?? []), [{ introduced: "4.4.2", fixed: "4.4.3", lastAffected: undefined }]);
    const [malicious] = forFlatmap?.advisories ?? [];
    assert.equal(malicious?.malicious, true);
    assert.deepEqual(malicious?.cveAliases, []);
    assert.deepEqual(rangesOf(malicious?.ranges ?? []), [{ introduced: undefined, fixed: undefined, lastAffected: undefined }]);
  });

  test("queries go 1,000 per batch", async () => {
    const run = osv({ [BATCH]: batchOf({}) });
    const dependencies = Array.from({ length: 1001 }, (_, i) => dependency(`pkg-${i}`, "1.0.0"));
    const results = await match(run, dependencies);
    assert.equal(results.length, 1001, "every dependency gets its result");
    const sizes = run.fake.sent.map(({ body }) => (body as QueryBatch).queries.length);
    assert.deepEqual(sizes, [1000, 1]);
    assert.deepEqual((run.fake.sent[0]?.body as QueryBatch).queries[0], { package: { name: "pkg-0", ecosystem: "npm" }, version: "1.0.0" });
    assert.equal(run.fake.sent[0]?.method, "POST");
  });

  test("a query with a next_page_token is asked again for its next page", async () => {
    let page = 0;
    const paged: Route = ({ body }) => {
      const [query] = (body as QueryBatch).queries;
      page++;
      if (page === 1) return json({ results: [{ vulns: [{ id: LODASH_RECORD.id }], next_page_token: "page-2" }] });
      assert.equal(query?.page_token, "page-2");
      return json({ results: [{ vulns: [{ id: "GHSA-second-page" }] }] });
    };
    const second = { ...LODASH_RECORD, id: "GHSA-second-page" };
    const run = osv({ [BATCH]: paged, [vuln(LODASH_RECORD.id)]: () => json(LODASH_RECORD), [vuln(second.id)]: () => json(second) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(
      result?.advisories.map(({ id }) => id),
      [LODASH_RECORD.id, "GHSA-second-page"],
    );
  });

  test("an advisory listed for several dependencies keeps each one's own listing order", async () => {
    const [first, second] = [{ ...LODASH_RECORD, id: "GHSA-first" }, { ...LODASH_RECORD, id: "GHSA-second" }];
    const newer = dependency("lodash", "4.17.16");
    const run = osv({
      [BATCH]: batchOf({ "lodash@4.17.15": [second.id], "lodash@4.17.16": [first.id, second.id] }),
      [vuln(first.id)]: () => json(first),
      [vuln(second.id)]: () => json(second),
    });
    const results = await match(run, [LODASH, newer]);
    assert.deepEqual(
      results.map(({ advisories }) => advisories.map(({ id }) => id)),
      [["GHSA-second"], ["GHSA-first", "GHSA-second"]],
    );
  });

  test("details are fetched once per distinct advisory, at most the configured number at a time", async () => {
    const ids = Array.from({ length: 10 }, (_, i) => `GHSA-${i}`);
    let inFlight = 0;
    let mostInFlight = 0;
    const routes: Record<string, Route> = {
      [BATCH]: batchOf({ "lodash@4.17.15": ids, "lodash@4.17.16": ids }),
    };
    for (const id of ids) {
      routes[vuln(id)] = async () => {
        inFlight++;
        mostInFlight = Math.max(mostInFlight, inFlight);
        await new Promise((resolve) => setImmediate(resolve));
        inFlight--;
        return json({ ...LODASH_RECORD, id });
      };
    }
    const run = osv(routes, { detailsAtOnce: 3 });
    await match(run, [LODASH, dependency("lodash", "4.17.16")]);
    assert.equal(run.fake.sent.filter(({ url }) => url.startsWith(vuln(""))).length, 10);
    assert.equal(mostInFlight, 3);
  });
});

describe("Requirement: Not affecting is a checked answer, not a skip", () => {
  test("an advisory whose ranges miss the installed version is passed on for the runner to check, not skipped", async () => {
    const elsewhere = {
      ...LODASH_RECORD,
      id: "GHSA-only-5x",
      affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "5.0.0" }] }] }],
    };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [elsewhere.id] }), [vuln(elsewhere.id)]: () => json(elsewhere) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(
      result?.advisories.map(({ id }) => id),
      ["GHSA-only-5x"],
    );
    assert.deepEqual(result?.skipped, []);
    assert.deepEqual(run.logger.warnings, []);
  });
});

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("Scenario: Advisory without a readable range", async () => {
    const unreadable = {
      ...LODASH_RECORD,
      id: "GHSA-unreadable",
      affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.x" }] }] }],
    };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [unreadable.id] }), [vuln(unreadable.id)]: () => json(unreadable) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(result?.advisories, [], "the advisory is not used");
    assert.deepEqual(result?.skipped, [{ id: "GHSA-unreadable", kind: SkippedKind.NoReadableRange }]);
    assert.deepEqual(run.logger.warnings, ["Skipped GHSA-unreadable for lodash: advisory has no affected range we can read."]);
  });

  test("Scenario: Advisory details not found", async () => {
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": ["GHSA-missing", LODASH_RECORD.id] }), [vuln(LODASH_RECORD.id)]: () => json(LODASH_RECORD) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(
      result?.advisories.map(({ id }) => id),
      [LODASH_RECORD.id],
    );
    assert.deepEqual(result?.skipped, [{ id: "GHSA-missing", kind: SkippedKind.NotFound }]);
    assert.deepEqual(run.logger.warnings, ["Skipped GHSA-missing for lodash: advisory details could not be found."]);
  });

  test("a withdrawn advisory is not used, and is skipped and logged", async () => {
    const withdrawn = { ...LODASH_RECORD, id: "GHSA-gone", withdrawn: "2024-05-01T00:00:00Z" };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [withdrawn.id] }), [vuln(withdrawn.id)]: () => json(withdrawn) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(result?.advisories, []);
    assert.deepEqual(result?.skipped, [{ id: "GHSA-gone", kind: SkippedKind.Withdrawn }]);
    assert.deepEqual(run.logger.warnings, ["Skipped GHSA-gone for lodash: advisory was withdrawn by its publisher."]);
  });

  test("an advisory with a range not read is used with the ranges that were read, and is skipped and logged once", async () => {
    const record = {
      ...LODASH_RECORD,
      affected: [
        {
          package: { ecosystem: "npm", name: "lodash" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "not-a-version" }, { introduced: "0" }, { fixed: "4.17" }, { introduced: "4.17.13" }, { fixed: "4.17.21" }] }],
        },
      ],
    };
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [record.id] }), [vuln(record.id)]: () => json(record) });
    const [result] = await match(run, [LODASH]);
    assert.deepEqual(rangesOf(result?.advisories[0]?.ranges ?? []), [{ introduced: "4.17.13", fixed: "4.17.21", lastAffected: undefined }]);
    assert.deepEqual(result?.skipped, [{ id: "GHSA-35jh-r3h4-6jhm", kind: SkippedKind.RangeNotRead }]);
    assert.deepEqual(run.logger.warnings, [
      "Skipped GHSA-35jh-r3h4-6jhm for lodash: one of the advisory's affected ranges can't be read; the others were checked.",
    ]);
  });
});

describe("Requirement: A log line holds no control characters from outside", () => {
  test("an advisory id's control characters are left out of its warning", async () => {
    const id = "GHSA-x\u001b[2J\nINFO forged";
    const withdrawn = { ...LODASH_RECORD, id, withdrawn: "2024-05-01T00:00:00Z" };
    const missing = "GHSA-y\r\n\u001b[31m";
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [id, missing] }), [vuln(encodeURIComponent(id))]: () => json(withdrawn) });
    await match(run, [LODASH]);
    assert.equal(run.logger.warnings.length, 2);
    for (const warning of run.logger.warnings) assert.doesNotMatch(warning, /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
  });
});

describe("Requirement: A scan's progress is shown in named steps", () => {
  async function failsNamingOsv(run: Run): Promise<void> {
    const error = await match(run, [LODASH]).catch((caught: unknown) => caught);
    assert.ok(error instanceof ScanFailure && error.failure.kind === FailureKind.SourceUnavailable);
    assert.equal(error.failure.source, DataSource.AdvisoryDatabase);
  }

  test("OSV.dev failing, refusing, or answering what cannot be read fails the scan, naming OSV.dev", async () => {
    const serverError: Route = () => new Response("upstream exploded", { status: 503 });
    const notJson: Route = () => new Response("<html>maintenance</html>", { status: 200 });
    const tooMany: Route = () => new Response("slow down", { status: 429 });
    const listed = batchOf({ "lodash@4.17.15": [LODASH_RECORD.id] });
    await failsNamingOsv(osv({ [BATCH]: serverError }));
    await failsNamingOsv(osv({ [BATCH]: notJson }));
    await failsNamingOsv(osv({ [BATCH]: tooMany }));
    await failsNamingOsv(osv({ [BATCH]: () => json({ results: [] }) }));
    await failsNamingOsv(osv({ [BATCH]: listed, [vuln(LODASH_RECORD.id)]: tooMany }));
    await failsNamingOsv(osv({ [BATCH]: listed, [vuln(LODASH_RECORD.id)]: serverError }));
    await failsNamingOsv(osv({ [BATCH]: listed, [vuln(LODASH_RECORD.id)]: () => json(["not", "a", "record"]) }));
  });

  test("OSV.dev not answering within the configured timeout fails the scan, naming OSV.dev", async () => {
    await failsNamingOsv(osv({ [BATCH]: noAnswer }, { timeoutMs: 20 }));
  });
});

describe("OsvAdvisorySource", () => {
  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(osv({}).advisories));
  });

  test("a match cannot be changed, nor its advisories, their lists, or its skipped list", async () => {
    const run = osv({ [BATCH]: batchOf({ "lodash@4.17.15": [LODASH_RECORD.id, "GHSA-missing"] }), [vuln(LODASH_RECORD.id)]: () => json(LODASH_RECORD) });
    const results = await match(run, [LODASH]);
    const [result] = results;
    const [advisory] = result?.advisories ?? [];
    for (const value of [results, result, result?.advisories, result?.skipped, result?.skipped[0], advisory, advisory?.cveAliases, advisory?.cweIds, advisory?.ranges]) {
      assert.ok(Object.isFrozen(value));
    }
  });
});
