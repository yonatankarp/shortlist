import { planOf } from "./plan.ts";
import { advisoriesOf } from "./remediation-action.ts";
import type { ScanReport } from "./scan-report.ts";

export class InvalidSummary extends Error {}

// How long a plan line may be. The caller sets it, and the model is told the same limits.
export type SummaryLimits = { readonly maxLineLength: number; readonly maxSentences: number };

// A plan line stays one glance long unless the server is set otherwise.
export const SUMMARY_LIMITS: SummaryLimits = Object.freeze({ maxLineLength: 200, maxSentences: 2 });

const VERSION = /\d+(?:\.\d+)+(?:-[\w.-]+)?(?:\+[\w.-]+)?/g;
// GHSA-xxxx-xxxx-xxxx, CVE-2021-23337, MAL-2025-1, PYSEC-2021-1
const ADVISORY_ID = /\b[A-Z]{2,}(?:-[A-Z0-9]+){2,}\b/gi;
// A run of what a package name, version or id is made of: one word, a hyphenated or dotted one, or a scoped name.
const WORD = /[@\w./-]+/g;
const WHOLE_NUMBER = /^\d+$/; // a count the plan gives
// Every other word a plan may use. A word outside it may be a package's name, so a line holding one is rejected.
// Plain words that are also well-known packages' names, such as express, next, debug or request, are left out.
export const ENGLISH: ReadonlySet<string> = new Set(
  [
    "a about across after again against all allow allows already also an and any app application apps are as at",
    "attack attacker attackers attacks be because been before begin blocked both break breaks bring brings browser",
    "browsers bug bugs but by can change changes check ci clean close closes code command commands control could",
    "credentials crash crashes critical cross crosses data database day days denial deserialization development",
    "direct do does done down drop drops e.g each easy easier effort either even every execution exploit exploited",
    "exploits expose exposes expression file files first five fix fixed fixes fixing flaw flaws follow for four",
    "freeze freezes from get gets give has have here high hijack hole holes how i.e if impact in indirect inject",
    "injection input inputs install into is issue issues it its just keep known large last latest leak leaks less",
    "let lets like list lock lockfile low machine machines main major make makes may memory minor moderate more",
    "most move moving must need needed needs nested network new no none not nothing now object objects of off old",
    "older on one only or other others our out outage outages over override overrides own package packages parent",
    "parents part plan pollution private problem problems prototype public pull quick quickest reach read real",
    "redirect redirects refresh refreshes regular release releases remote remove removes replace replaces",
    "resolve resolves response review risk risks run runs runtime s safe safer same schedule scripting second",
    "secret secrets serious server servers service session severe ship simple site sites small so some sql start",
    "steal step steps still such system systems take takes team template test than that the their them then there",
    "these they third this those three time to today token tokens two under unsafe until up update updates upgrade",
    "upgrades urgent us use used users using version versions very via vulnerabilities vulnerability wait waiting",
    "was way ways we week well which while who whose will wins with within without work would write xss you your",
    "affected away checked everywhere found fully go hard too",
    "drop-in end-to-end up-to-date built-in follow-up third-party well-known long-term short-term open-source",
    "real-world cross-site denial-of-service",
    "npm", // the registry, as in "the npm package"
  ].flatMap((words) => words.split(" ")),
);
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
const wordsIn = (text: string): string[] => (text.match(WORD) ?? []).map(trim).filter((word) => word !== "");
const allIn = (tokens: readonly string[], known: ReadonlySet<string>): boolean =>
  tokens.every((token) => known.has(token));

// What a line may hold: the report's versions, advisory ids and package names, whether it may say exploit, and how
// long it may be.
type Grounds = {
  readonly versions: ReadonlySet<string>;
  readonly ids: ReadonlySet<string>;
  readonly names: ReadonlySet<string>;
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
  const advisories = actions.flatMap(advisoriesOf);
  const ids = new Set(advisories.flatMap(({ id, cveAliases }) => [id, ...cveAliases]).map((id) => id.toUpperCase()));
  const names = new Set([...actions.map(({ name }) => name), ...changes.flatMap(({ name }) => (name ? [name] : []))]);
  return { versions, ids, names, exploited: actions.some((action) => action.exploited), limits };
}

// A word is plain English, a count, or a version, advisory id or package name the report has. A capital is no
// disguise: package names are lowercase.
const isGrounded = (word: string, { versions, ids, names }: Grounds): boolean =>
  ENGLISH.has(word.toLowerCase()) ||
  WHOLE_NUMBER.test(word) ||
  versions.has(word) ||
  ids.has(word.toUpperCase()) ||
  names.has(word.toLowerCase());

// A rule each line keeps, and the reason a line that breaks it is rejected.
type LineCheck = { readonly reason: string; readonly passes: (text: string, grounds: Grounds) => boolean };

// A line is rejected for the first rule it breaks, in this order.
const LINE_CHECKS: readonly LineCheck[] = [
  { reason: "A line must not be empty.", passes: (text) => text.trim() !== "" },
  {
    reason: "It names a version no change or action has.",
    passes: (text, { versions }) => allIn(versionsIn(text), versions),
  },
  { reason: "It names an advisory no action has.", passes: (text, { ids }) => allIn(idsIn(text), ids) },
  {
    reason: "It names a package no change or action has, or a word a plan does not use.",
    passes: (text, grounds) => wordsIn(text).every((word) => isGrounded(word, grounds)),
  },
  { reason: "It holds a link, markup, code or a control character.", passes: (text) => !UNSAFE.test(text) },
  { reason: "It holds a command.", passes: (text) => !COMMAND.test(text) },
  {
    reason: "It says exploit, and no action is exploited.",
    passes: (text, { exploited }) => exploited || !EXPLOIT.test(text),
  },
  {
    reason: "It has more sentences than a line may.",
    passes: (text, { limits }) => sentences(text) <= limits.maxSentences,
  },
  { reason: "It is longer than a line may be.", passes: (text, { limits }) => text.length <= limits.maxLineLength },
];

// Throws for a line that names anything the report does not have, or is not plain and short.
function checkLine(text: string, grounds: Grounds): void {
  const broken = LINE_CHECKS.find(({ passes }) => !passes(text, grounds));
  if (broken) throw new InvalidSummary(broken.reason);
}

// A report's plan: a model's lines, or, with none, the lines the presenter builds from the plan's facts. It is shown
// beside the report and never read to decide anything.
export class Summary {
  readonly lines: readonly string[];

  private constructor(lines: readonly string[]) {
    this.lines = Object.freeze([...lines]);
    Object.freeze(this);
  }

  // Only a model's summary has lines: the plan's own are built by the presenter.
  get byModel(): boolean {
    return this.lines.length > 0;
  }

  // A malicious action keeps the plan's fixed words: nothing a model writes may soften them.
  static keepsPlanWords({ actions }: ScanReport): boolean {
    return actions.some((action) => action.malicious);
  }

  // A model's lines, kept only when there is one per line of the plan and each names nothing the report does not have
  // and keeps within the limits.
  static of(report: ScanReport, lines: readonly string[], limits: SummaryLimits): Summary {
    if (Summary.keepsPlanWords(report)) {
      throw new InvalidSummary("A report with a malicious action gets the plan's own words.");
    }
    if (lines.length !== planOf(report).length) throw new InvalidSummary("It must have one line per line of the plan.");
    const grounds = groundsOf(report, limits);
    for (const text of lines) checkLine(text, grounds);
    return new Summary(lines);
  }

  // The plan built from its facts, for when there is no model or its answer is not accepted.
  static plan(): Summary {
    return new Summary([]);
  }
}
