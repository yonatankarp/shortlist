import { planOf } from "./plan.ts";
import { advisoriesOf } from "./remediation-action.ts";
import type { ScanReport } from "./scan-report.ts";

export class InvalidSummary extends Error {}

// A product rule, not a setting: a plan line stays one glance long, and the model is told the same limits.
const MAX_LINE_LENGTH = 200;
const MAX_LINE_SENTENCES = 2;

const VERSION = /\d+(?:\.\d+)+(?:-[\w.-]+)?(?:\+[\w.-]+)?/g;
// GHSA-xxxx-xxxx-xxxx, CVE-2021-23337, MAL-2025-1, PYSEC-2021-1
const ADVISORY_ID = /\b[A-Z]{2,}(?:-[A-Z0-9]+){2,}\b/gi;
// A scoped name, or a lowercase hyphenated word: what a package name looks like in prose.
const NAME = /(?<![\w@./-])(?:@[a-z0-9][\w.-]*\/[\w.-]+|[a-z][a-z0-9_.]*(?:-[a-z0-9_.]+)+)/g;
// Hyphenated English a plan may use, which is no package name.
const ENGLISH: ReadonlySet<string> = new Set([
  "drop-in",
  "end-to-end",
  "up-to-date",
  "built-in",
  "follow-up",
  "third-party",
  "well-known",
  "long-term",
  "short-term",
  "open-source",
  "real-world",
]);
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
const namesIn = (text: string, ids: ReadonlySet<string>): string[] =>
  (text.match(NAME) ?? []).map(trim).filter((token) => !ids.has(token.toUpperCase()) && !ENGLISH.has(token));
const allIn = (tokens: readonly string[], known: ReadonlySet<string>): boolean =>
  tokens.every((token) => known.has(token));
export const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

// What a line may name: the report's versions, advisory ids and package names, and whether it may say exploit.
type Grounds = {
  readonly versions: ReadonlySet<string>;
  readonly ids: ReadonlySet<string>;
  readonly names: ReadonlySet<string>;
  readonly exploited: boolean;
};

function groundsOf(report: ScanReport): Grounds {
  const { actions } = report;
  const changes = [...report.changes, ...report.canWaitChanges];
  const versions = new Set(
    [...actions, ...changes]
      .flatMap(({ from, to }) => [from, to])
      .flatMap((version) => (version ? [version.value] : [])),
  );
  const advisories = actions.flatMap(advisoriesOf);
  const ids = new Set(advisories.flatMap(({ id, cveAliases }) => [id, ...cveAliases]).map((id) => id.toUpperCase()));
  const names = new Set([...actions.map(({ name }) => name), ...changes.flatMap(({ name }) => (name ? [name] : []))]);
  return { versions, ids, names, exploited: actions.some((action) => action.exploited) };
}

// Throws for a line that names anything the report does not have, or is not plain and short.
function checkLine(text: string, { versions, ids, names, exploited }: Grounds): void {
  if (text.trim() === "") throw new InvalidSummary("A line must not be empty.");
  if (!allIn(versionsIn(text), versions)) throw new InvalidSummary("It names a version no change or action has.");
  if (!allIn(idsIn(text), ids)) throw new InvalidSummary("It names an advisory no action has.");
  if (!allIn(namesIn(text, ids), names)) throw new InvalidSummary("It names a package no change or action has.");
  if (UNSAFE.test(text)) throw new InvalidSummary("It holds a link, markup, code or a control character.");
  if (COMMAND.test(text)) throw new InvalidSummary("It holds a command.");
  if (!exploited && EXPLOIT.test(text)) throw new InvalidSummary("It says exploit, and no action is exploited.");
  if (sentences(text) > MAX_LINE_SENTENCES || text.length > MAX_LINE_LENGTH) {
    const limit = `${MAX_LINE_SENTENCES} sentences and ${MAX_LINE_LENGTH} characters`;
    throw new InvalidSummary(`A line must be at most ${limit}.`);
  }
}

// A report's plan: a model's lines, or, with none, the lines the presenter builds from the plan's facts. It is shown
// beside the report and never read to decide anything.
export class Summary {
  readonly lines: readonly string[];
  readonly byModel: boolean;

  private constructor(lines: readonly string[], byModel: boolean) {
    this.lines = Object.freeze([...lines]);
    this.byModel = byModel;
    Object.freeze(this);
  }

  // A model's lines, kept only when there is one per line of the plan and each names nothing the report does not have.
  static of(report: ScanReport, lines: readonly string[]): Summary {
    const { actions } = report;
    // A malicious action keeps the plan's fixed words: nothing a model writes may soften them.
    if (actions.some((action) => action.malicious)) {
      throw new InvalidSummary("A report with a malicious action gets the plan's own words.");
    }
    if (lines.length !== planOf(report).length) throw new InvalidSummary("It must have one line per line of the plan.");
    const grounds = groundsOf(report);
    for (const text of lines) checkLine(text, grounds);
    return new Summary(lines, true);
  }

  // The plan built from its facts, for when there is no model or its answer is not accepted.
  static plan(): Summary {
    return new Summary([], false);
  }
}
