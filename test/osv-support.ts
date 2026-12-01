// OSV.dev records the OSV.dev adapter's tests share.

// lodash's command injection, shaped like OSV.dev's record, trimmed to the fields the adapter reads plus a few it must
// ignore.
export const LODASH_RECORD = Object.freeze({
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
});
