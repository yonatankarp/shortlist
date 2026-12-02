// Scans as the API presents them, for the page tests. They are built with the real presenter, so they cannot
// drift from what the API sends. Outside web/src, so the page's import rule does not apply to them.
import { gitHubAddressScheme } from "../src/adapters/inbound/github-address.ts";
import { presentScan, type ReportView, type ScanView } from "../src/adapters/inbound/http/present.ts";
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import type { Finding } from "../src/domain/finding.ts";
import { Releases } from "../src/domain/release.ts";
import { reportOf } from "../src/domain/build-report.ts";
import { rankActions } from "../src/domain/prioritize.ts";
import { MAX_REGISTRY_NAMES } from "../src/domain/registry-names.ts";
import { UnexpectedFailure } from "../src/domain/failure.ts";
import { RepoRef } from "../src/domain/repo-ref.ts";
import { type QueuedScan, type RunningScan, Scan, STEPS } from "../src/domain/scan.ts";
import { ScanId } from "../src/domain/scan-id.ts";
import { Severity } from "../src/domain/severity.ts";
import type { Skipped } from "../src/domain/skipped.ts";
import { SUMMARY_LIMITS } from "../src/domain/summary-check.ts";
import { Summary } from "../src/domain/summary.ts";
import { finding, type FindingSpec, fixedIn, malicious, way } from "./domain-support.ts";

export { AffectedRange, type Finding } from "../src/domain/finding.ts";
export { Severity } from "../src/domain/severity.ts";
export { skip, SkippedKind } from "../src/domain/skipped.ts";
export { finding, type FindingSpec, fixedIn, malicious, registry, way } from "./domain-support.ts";
export { nested } from "./presenter-support.ts";

// How many packages every completed scan checked, as its clean headline counts them.
export const PACKAGES_CHECKED = 120;

// The digits of a UUID's last group, which counts the scans a test made.
const SERIAL_DIGITS = 12;
let last = 0;

// The scan id with this serial in its last group.
export const scanIdOf = (serial: number): string => `019a6c2e-7c1f-7e3a-9b1d-${String(serial).padStart(SERIAL_DIGITS, "0")}`;

export const scanId = (): string => scanIdOf(++last);

type Options = { readonly id?: string; readonly name?: string };

const created = ({ id = scanId(), name = "shop" }: Options): QueuedScan => Scan.create(ScanId.of(id), RepoRef.of("example-org", name));

export const queued = (options: Options = {}): ScanView => presentScan(created(options), gitHubAddressScheme);

// Started and advanced to the step with this index, 0 to 5.
function startedAt(stepIndex: number, options: Options): RunningScan {
  let scan = created(options).start();
  for (let at = 0; at < stepIndex; at++) scan = scan.advance();
  return scan;
}

// Running at the step with this index, 0 to 5.
export const running = (stepIndex: number, options: Options = {}): ScanView => presentScan(startedAt(stepIndex, options), gitHubAddressScheme);

// The step a scan failed at, 0 to 5, or null for one that failed while still queued.
type FailedOptions = Options & { readonly stepIndex?: number | null };

// Failed at its step. The page shows the reason as the server words it, so any reason will do: it stands in for the presenter's.
export function failed(reason: string, { stepIndex = 0, ...options }: FailedOptions = {}): ScanView {
  const open = stepIndex === null ? created(options) : startedAt(stepIndex, options);
  return { ...presentScan(open.fail(UnexpectedFailure.of()), gitHubAddressScheme), reason };
}

// A failure reason as the server words it, for the run screen's tests.
export const OSV_DOWN = "OSV.dev is unavailable right now. Try again in a few minutes.";

type CompletedOptions = Options & {
  readonly skipped?: readonly Skipped[];
  readonly modelLines?: readonly string[];
  readonly releases?: Releases;
  readonly maxRegistryNames?: number;
};

// Completed at the last step, as the scan runner completes. `modelLines` are a model's plan, which must pass the
// grounding check; without them the plan is built from its facts. `maxRegistryNames` is the cap the registry was asked under.
export function completed(
  findings: readonly Finding[],
  { skipped = [], modelLines, releases = Releases.none(), maxRegistryNames = MAX_REGISTRY_NAMES, ...options }: CompletedOptions = {},
): ScanView {
  const report = reportOf(rankActions(findings, npmVersionScheme), PACKAGES_CHECKED, skipped, npmVersionScheme, releases, maxRegistryNames);
  const summary = modelLines === undefined ? Summary.plan() : Summary.of(report, modelLines, SUMMARY_LIMITS);
  return presentScan(startedAt(STEPS.length - 1, options).complete(report, summary), gitHubAddressScheme);
}

// An urgent finding: critical, in a direct runtime dependency, fixed in 1.0.1.
export const critical = (name: string): Finding => finding({ name, severity: Severity.Critical, ranges: fixedIn("1.0.1") });

// The first `count` of seven urgent findings, which rank by name: alpha first.
const URGENT_NAMES = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"];
export const urgent = (count: number): Finding[] => URGENT_NAMES.slice(0, count).map(critical);

// A finding that can wait: moderate, in a direct runtime dependency, fixed in 2.0.1.
export const moderate = (name: string): Finding => finding({ name, severity: Severity.Moderate, ranges: fixedIn("2.0.1") });

// A malicious package as OSV.dev lists one, its advisory named by `id`.
export const maliciousPackage = (name: string, id = `MAL-${name}`): Finding => malicious({ name, version: "5.6.1", id, summary: `Malicious code in ${name}` });

// A nested package a refresh fixes: its parent's range already allows the target.
export const refreshable = (name: string, spec: FindingSpec = {}): Finding =>
  finding({ name, version: "1.2.9", direct: false, ways: [way("nodemon@1.19.4 ^1.19.0", `${name}@1.2.9 ^1.2.7`)], wanted: ["^1.2.7"], ranges: fixedIn("1.2.11"), ...spec });

// The report of a completed scan, for a test of one part of the review.
export function reviewed(findings: readonly Finding[], options: CompletedOptions = {}): ReportView {
  const { report } = completed(findings, options);
  if (!report) throw new Error("a completed scan has a report");
  return report;
}
