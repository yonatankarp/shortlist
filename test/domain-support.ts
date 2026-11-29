// Builders shared by the domain tests. Outside src, so the architecture check does not take it for domain
// code: it imports the npm adapter.
import { npmVersionScheme } from "../src/adapters/outbound/npm/version-scheme.ts";
import { AffectedRange, Finding, type Hop } from "../src/domain/finding.ts";
import { Severity } from "../src/domain/severity.ts";
import { type SemverVersion, VersionKind } from "../src/domain/version-scheme.ts";

// The domain tests write versions as npm writes them; text that is not one is a mistake in the test.
export function v(raw: string): SemverVersion {
  const version = npmVersionScheme.parse(raw);
  if (version.kind === VersionKind.Other) throw new Error(`${raw} is not a version.`);
  return version;
}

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

// A malicious-package advisory as OSV.dev publishes one: no severity, no fix. Its default id is made up.
export const malicious = (spec: FindingSpec = {}): Finding =>
  finding({ id: "MAL-0000-0001", severity: Severity.Unrated, malicious: true, ranges: [AffectedRange.of({})], ...spec });
