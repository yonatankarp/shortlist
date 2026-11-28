// Builders shared by the domain tests. Outside src, so the architecture check does not take it for domain
// code: it imports the npm adapter.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { AffectedRange, Finding, type Hop } from "../src/domain/finding.ts";
import { advisoriesOf } from "../src/domain/remediation-action.ts";
import { type Scan, STEPS } from "../src/domain/scan.ts";
import type { ScanReport } from "../src/domain/scan-report.ts";
import { Severity } from "../src/domain/severity.ts";
import type { Version } from "../src/domain/version-scheme.ts";

// The domain tests write versions as npm writes them.
export const v = (raw: string): Version => npmVersionScheme.parse(raw);

// The step a scan is at, by its index into the steps.
export const stepOf = ({ stepIndex }: Scan) => (stepIndex === undefined ? undefined : STEPS[stepIndex]);

// How many distinct advisories a report's actions hold: one affecting two installed versions counts once.
export const distinctAdvisories = ({ actions }: ScanReport): number =>
  new Set(actions.flatMap(advisoriesOf).map(({ id }) => id)).size;

// Every version below `version` is affected, and `version` fixes it.
export const fixedIn = (version: string): AffectedRange[] => [AffectedRange.of({ fixed: v(version) })];

type FindingSpec = {
  name?: string;
  version?: string;
  id?: string;
  cveAliases?: string[];
  cweIds?: string[];
  summary?: string;
  severity?: Severity;
  exploited?: boolean;
  malicious?: boolean;
  direct?: boolean;
  dev?: boolean;
  path?: string[];
  otherWays?: number;
  ways?: Hop[][];
  wanted?: string[];
  ranges?: AffectedRange[];
};

// A high, non-exploited, non-malicious finding in a direct runtime dependency, fixed in 99.0.0, unless told otherwise.
export function finding({
  name = "pkg",
  version = "1.0.0",
  id = `GHSA-${name}-${version}`,
  cveAliases = [],
  cweIds = [],
  summary = id,
  severity = Severity.High,
  exploited = false,
  malicious = false,
  direct = true,
  dev = false,
  path = [],
  otherWays = 0,
  ways = [],
  wanted = [],
  ranges = fixedIn("99.0.0"),
}: FindingSpec = {}): Finding {
  return Finding.of(
    {
      dependency: { name, version: v(version), direct, dev, path, otherWays, ways, wanted },
      advisory: { id, cveAliases, cweIds, summary, severity, exploited, malicious },
      ranges,
    },
    npmVersionScheme,
  );
}

// A malicious-package advisory as OSV.dev publishes one: no severity, no fix.
export const malicious = (spec: FindingSpec = {}): Finding =>
  finding({ id: "MAL-2025-1", severity: Severity.Unrated, malicious: true, ranges: [AffectedRange.of({})], ...spec });
