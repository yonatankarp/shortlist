import { markedChanges } from "./marked-changes.ts";
import type { ScanReport } from "./scan-report.ts";

export class InvalidSummary extends Error {}

// How long a plan line may be. The caller sets it, and the model is told the same limits.
export type SummaryLimits = { readonly maxLineLength: number; readonly maxSentences: number };

// A plan line stays one glance long unless the server is set otherwise.
export const SUMMARY_LIMITS: SummaryLimits = Object.freeze({ maxLineLength: 200, maxSentences: 2 });

const VERSION = /\d+(?:\.\d+)+(?:-[\w.-]+)?(?:\+[\w.-]+)?/g;
// GHSA-xxxx-xxxx-xxxx, CVE-2021-23337, MAL-2025-1, PYSEC-2021-1
const ADVISORY_ID = /\b[A-Z]{2,}(?:-[A-Z0-9]+){2,}\b/gi;
// "[1]" names the package of the report's first marked change. Any other bracket is no marker.
const MARKER = /\[\d+\]/g;
const BRACKET = /[[\]]/;
// A link (a scheme, www. or a bare domain with a path, not a scoped package), markup, a code span or a control
// character: the page shows each line as plain text.
const UNSAFE = /:\/\/|www\.|(?<![@\w.-])[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\/|<|\]\(|`|[\u0000-\u001f\u007f]/i;
const COMMAND = /\b(?:npm|npx|pnpm|yarn)\s+(?:i|install|add|uninstall|remove|update|audit|exec|run|dlx)\b/i;
const EXPLOIT = /exploit/i;

const sentences = (text: string): number => text.match(/[.!?]+(?=\s|$)/g)?.length ?? 0;
// A sentence's last dot is not part of a prerelease tag or a name.
const trim = (token: string) => token.replace(/[.-]+$/, "");
const versionsIn = (text: string): string[] => (text.match(VERSION) ?? []).map(trim);
// A hyphenated word is an id only when it starts in capitals or holds a digit.
const idsIn = (text: string): string[] =>
  (text.match(ADVISORY_ID) ?? [])
    .filter((token) => /^[A-Z]+-/.test(token) || /\d/.test(token))
    .map((token) => token.toUpperCase());
const allIn = (tokens: readonly string[], known: ReadonlySet<string>): boolean =>
  tokens.every((token) => known.has(token));

// A model's line as written, with its markers, and as the page shows it, each marker replaced by its package's name.
type Line = { readonly written: string; readonly shown: string };

// What a line may hold: the report's versions, advisory ids and the packages its markers name, whether it may say
// exploit, and how long it may be.
type Grounds = {
  readonly versions: ReadonlySet<string>;
  readonly ids: ReadonlySet<string>;
  readonly names: ReadonlyMap<string, string>; // by marker
  readonly exploited: boolean;
  readonly limits: SummaryLimits;
};

function groundsOf(report: ScanReport, limits: SummaryLimits): Grounds {
  const { actions } = report;
  const changes = [...report.changes, ...report.canWaitChanges];
  const versions = new Set(
    [...actions, ...changes]
      .flatMap(({ from, to }) => [from, to])
      .flatMap((version) => (version ? [version.value] : [])),
  );
  const advisories = actions.flatMap((action) => action.advisories);
  const ids = new Set(advisories.flatMap(({ id, cveAliases }) => [id, ...cveAliases]).map((id) => id.toUpperCase()));
  const names = new Map(markedChanges(report).map(({ marker, name }) => [marker, name]));
  return { versions, ids, names, exploited: actions.some((action) => action.exploited), limits };
}

// A marker with no change is left as written, for the check to reject.
const lineOf = (written: string, { names }: Grounds): Line =>
  Object.freeze({ written, shown: written.replace(MARKER, (marker) => names.get(marker) ?? marker) });

// A rule each line keeps, and the reason a line that breaks it is rejected. What the model wrote is checked for what
// it names, so a package's name is never read as a version or an id; what the page shows is checked for its length.
type LineCheck = { readonly reason: string; readonly passes: (line: Line, grounds: Grounds) => boolean };

// A line is rejected for the first rule it breaks, in this order.
const LINE_CHECKS: readonly LineCheck[] = Object.freeze([
  { reason: "A line must not be empty.", passes: ({ written }) => written.trim() !== "" },
  {
    reason: "It holds a marker no change has.",
    passes: ({ written }, { names }) => (written.match(MARKER) ?? []).every((marker) => names.has(marker)),
  },
  { reason: "It holds a bracket that is no marker.", passes: ({ written }) => !BRACKET.test(written.replace(MARKER, "")) },
  {
    reason: "It names a version no change or action has.",
    passes: ({ written }, { versions }) => allIn(versionsIn(written), versions),
  },
  { reason: "It names an advisory no action has.", passes: ({ written }, { ids }) => allIn(idsIn(written), ids) },
  { reason: "It holds a link, markup, code or a control character.", passes: ({ written }) => !UNSAFE.test(written) },
  { reason: "It holds a command.", passes: ({ written }) => !COMMAND.test(written) },
  {
    reason: "It says exploit, and no action is exploited.",
    passes: ({ written }, { exploited }) => exploited || !EXPLOIT.test(written),
  },
  {
    reason: "It has more sentences than a line may.",
    passes: ({ shown }, { limits }) => sentences(shown) <= limits.maxSentences,
  },
  { reason: "It is longer than a line may be.", passes: ({ shown }, { limits }) => shown.length <= limits.maxLineLength },
]);

// The line as the page shows it; throws for a line that names anything the report does not have, or is not plain and
// short.
function checkLine(written: string, grounds: Grounds): string {
  const line = lineOf(written, grounds);
  const broken = LINE_CHECKS.find(({ passes }) => !passes(line, grounds));
  if (broken) throw new InvalidSummary(broken.reason);
  return line.shown;
}

// A model's lines as the page shows them; throws for the first line that names anything the report does not have, or
// is not plain and short.
export function checkedLines(report: ScanReport, lines: readonly string[], limits: SummaryLimits): readonly string[] {
  const grounds = groundsOf(report, limits);
  return Object.freeze(lines.map((text) => checkLine(text, grounds)));
}
