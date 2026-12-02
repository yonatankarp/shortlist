import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gitHubAddressScheme } from "../src/adapters/inbound/github-address.ts";
import { failureReasons } from "../src/adapters/inbound/http/run-phrase.ts";
import type { ReportView } from "../src/adapters/inbound/http/present.ts";
import { DataSource } from "../src/domain/failure.ts";
import { RepoRef } from "../src/domain/repo-ref.ts";
import { buildScenarios, SCENARIOS_FILE, scenariosJson } from "./mock-scenarios.ts";

const scenarios = buildScenarios();
const ends = (name: string) => {
  const states = scenarios[name]?.states ?? [];
  return states.at(-1);
};

// The titles of a review's urgent changes, Start here first.
const titlesOf = ({ start, doNow, thisWeek }: ReportView): string[] => [start, ...doNow, ...thisWeek].flatMap((change) => change?.title ?? []);

describe("the page's mock scenarios", () => {
  test("the committed file is what the generator writes", () => {
    assert.equal(readFileSync(SCENARIOS_FILE, "utf8"), scenariosJson(), "web/src/mock/scenarios.json is stale: run npm run mock:scenarios");
  });

  test("every failure reason the server can send has a scenario", () => {
    // Each kind's reason, and the unavailable one for every source; a kind that takes no source ignores it.
    const reasons = Object.values(failureReasons(RepoRef.of("example-org", "shop"), gitHubAddressScheme));
    const sent = new Set(reasons.flatMap((reason) => Object.values(DataSource).map((source) => reason(source))));
    const shown = Object.keys(scenarios).flatMap((name) => {
      const last = ends(name);
      return last && "scan" in last && last.scan.status === "failed" ? [last.scan.reason] : [];
    });
    for (const reason of sent) assert.ok(shown.includes(reason), `no scenario fails with: ${reason}`);
  });

  test("the bulky repository has 30 or more urgent updates and 100 that can wait", () => {
    const last = ends("bulky-repo");
    assert.ok(last && "scan" in last && last.scan.report);
    const { start, doNow, thisWeek, waiting } = last.scan.report;
    const urgent = [start, ...doNow, ...thisWeek].flatMap((change) => change?.packages ?? []);
    assert.ok(new Set(urgent.map(({ name, from }) => `${name}@${from}`)).size >= 30);
    assert.equal(new Set(waiting.flatMap((change) => change.packages).map(({ name, from }) => `${name}@${from}`)).size, 100);
  });

  test("a scan under a small registry cap names the packages past it in their own changes, and the review says why", () => {
    const capped = ends("changes-past-cap");
    const uncapped = ends("changes-app");
    assert.ok(capped && "scan" in capped && capped.scan.report);
    assert.ok(uncapped && "scan" in uncapped && uncapped.scan.report);
    assert.equal(capped.scan.report.pastCap, "3 changes name the package itself: Shortlist looks up upgrade paths for the first 5 packages, most urgent first.");
    assert.equal(uncapped.scan.report.pastCap, undefined);
    assert.ok(titlesOf(capped.scan.report).some((title) => title.includes("path-to-regexp")));
    assert.ok(!titlesOf(uncapped.scan.report).some((title) => title.includes("path-to-regexp")));
  });

  test("the lost scan ends without an ended state, and the refused start has the server's message", () => {
    const lost = scenarios["gone-mid-stream"]?.states ?? [];
    assert.ok(lost.at(-1) && "gone" in lost.at(-1)!);
    assert.ok(lost.every((played) => !("scan" in played) || (played.scan.status !== "completed" && played.scan.status !== "failed")));
    assert.match(scenarios["start-refused"]?.refused ?? "", /github\.com/);
  });
});
