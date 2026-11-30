import type { AdvisoryIdScheme } from "../../../domain/advisory-record.ts";

const MALICIOUS_PREFIX = "MAL-"; // OSV.dev's malicious-package records
const CVE_PREFIX = "CVE-";

// OSV.dev's advisory ids: a malicious-package record's own id starts with MAL-, and a CVE alias with CVE-.
export const osvAdvisoryIds: AdvisoryIdScheme = Object.freeze({
  isMalicious: (id: string) => id.startsWith(MALICIOUS_PREFIX),
  cveAliases: (aliases: readonly string[]) => aliases.filter((alias) => alias.startsWith(CVE_PREFIX)),
});
