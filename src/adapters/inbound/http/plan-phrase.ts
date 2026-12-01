import semver from "semver";
import { type AnyChange, type Change, ChangeKind, fullyFixes } from "../../../domain/change.ts";
import {
  type AnyPlanLine,
  type BlockedLine,
  type CleanLine,
  type NeedsWorkLine,
  planOf,
  PlanLineKind,
  type QuickWinsLine,
  type RiskLine,
  type WaitingLine,
} from "../../../domain/plan.ts";
import type { RemediationAction } from "../../../domain/remediation-action.ts";
import type { ScanReport } from "../../../domain/scan-report.ts";
import type { SemverVersion } from "../../../domain/version-scheme.ts";
import { unreachable } from "../../../domain/unreachable.ts";
import { Theme } from "../../../domain/weakness.ts";
import { changeTitle, parentsOf } from "./change-phrase.ts";
import { plural } from "./phrase.ts";

// The words of the short plan: one line per fact the domain found.

// How many names a list spells out before it says how many more.
const NAMES_LISTED = 2;

// "a", "a and b", or "a, b and 3 more".
const listed = (names: readonly string[]): string =>
  names.length <= NAMES_LISTED
    ? names.join(" and ")
    : `${names.slice(0, NAMES_LISTED).join(", ")} and ${names.length - NAMES_LISTED} more`;

const lowerFirst = (text: string): string => `${text.charAt(0).toLowerCase()}${text.slice(1)}`;

// A version's major as people say it: "4" for 4.0.10, and "0.3" for 0.3.5, since below 1.0.0 the minor breaks. The
// plan is worded for npm, so npm's semver reads it.
const majorOf = ({ value }: SemverVersion): string => {
  const { major, minor } = new semver.SemVer(value);
  return major === 0 ? `0.${minor}` : `${major}`;
};

const THEME_WORDS: Readonly<Record<Theme, string>> = Object.freeze({
  [Theme.Outage]: "let a crafted request freeze or crash your server",
  [Theme.RunCode]: "let attackers run their own code",
  [Theme.Files]: "let attackers reach files outside the folders they should",
  [Theme.Objects]: "let attackers change how your app's objects behave",
  [Theme.Browser]: "let attackers run scripts in your users' browsers",
});

// The names of the packages the changes fix whose action `has` holds, each once.
const namesWhere = (changes: readonly Change[], has: (action: RemediationAction) => boolean): string[] => [
  ...new Set(changes.flatMap(({ items }) => items.filter(({ action }) => has(action)).map(({ action }) => action.name))),
];

// What to do today: remove a malicious package and rotate secrets, fix what is exploited, or else the first change.
function todayText(changes: readonly AnyChange[]): string {
  const parts = [removalText(changes), exploitedText(changes)].filter((part) => part !== undefined);
  const [first] = changes;
  if (parts.length === 0 && first) return FIRST_CHANGE[first.kind](first);
  return parts.join("; ");
}

// Removing the malicious packages, and rotating the secrets their install scripts may have read.
function removalText(changes: readonly AnyChange[]): string | undefined {
  const bad = namesWhere(changes, ({ malicious }) => malicious);
  if (bad.length === 0) return undefined;
  const scripts = `${bad.length === 1 ? "its" : "their"} install scripts may have run on build machines`;
  return `remove ${listed(bad)} and rotate CI secrets, since ${scripts}`;
}

// A change that fixes an exploited package and removes no malicious one: the removal already names that change.
const fixesExploited = ({ items }: Change): boolean =>
  !items.some(({ action }) => action.malicious) && items.some(({ action }) => action.exploited);

// The changes that fix what is exploited, and what is.
function exploitedText(changes: readonly AnyChange[]): string | undefined {
  const fixing = changes.filter(fixesExploited);
  if (fixing.length === 0) return undefined;
  const titles = fixing.map((change) => lowerFirst(changeTitle(change)));
  return `${listed(titles)}, since ${exploitedSubject(fixing)} exploited in the wild`;
}

// "it is" when the one change touches the one exploited package itself, else "a and b are".
function exploitedSubject(fixing: readonly Change[]): string {
  const names = namesWhere(fixing, ({ exploited }) => exploited);
  if (fixing.length === 1 && names.length === 1 && names[0] === fixing[0]?.name) return "it is";
  return `${listed(names)} ${names.length === 1 ? "is" : "are"}`;
}

// A refresh with what it fixes on every way in.
function firstRefreshText({ items }: Change): string {
  const fixed = items.filter(fullyFixes).length;
  const fixes = fixed > 0 ? `, which fixes ${plural(fixed, "package", "packages")}` : "";
  return `refresh package-lock.json with \`npm update\`${fixes}`;
}

const firstTitleText = (change: AnyChange): string => lowerFirst(changeTitle(change));

// Today's line when nothing is malicious or exploited: the first change, by its kind.
const FIRST_CHANGE: Readonly<Record<ChangeKind, (change: AnyChange) => string>> = Object.freeze({
  [ChangeKind.Refresh]: firstRefreshText,
  [ChangeKind.Update]: firstTitleText,
  [ChangeKind.Override]: firstTitleText,
  [ChangeKind.Package]: firstTitleText,
});

function quickWinsText({ refreshed, dropIns }: QuickWinsLine): string {
  const parts = [
    refreshed > 0 && `one \`npm update\` fixes ${plural(refreshed, "package", "packages")}`,
    dropIns > 0 && `${plural(dropIns, "update is", "updates are")} drop-in`,
  ];
  return `Quick wins: ${parts.filter(Boolean).join("; ")}.`;
}

// A version's major, or nothing when the lockfile gives no version, so the line never says "undefined".
const majorOrNothing = (version: SemverVersion | undefined): string => (version ? majorOf(version) : "");

function needsWorkText({ changes }: NeedsWorkLine): string {
  const names = changes.map(({ name, from, to }) => `${name} ${majorOrNothing(from)}→${majorOrNothing(to)}`);
  return `Needs work: ${listed(names)} ${names.length === 1 ? "crosses" : "cross"} a major version.`;
}

function blockedText(line: BlockedLine): string {
  const noFix = line.noFix.map(({ name }) => name ?? "");
  const overrides = line.overrides.map(({ name }) => name ?? "");
  const [only] = line.overrides;
  const replace = noFix.length === 1 ? "has no fix, so plan to replace it" : "have no fix, so plan to replace them";
  const until = only && (overrides.length === 1 ? `${parentsOf(only)} ships a fix` : "their parents ship a fix");
  const parts = [
    noFix.length > 0 && `${listed(noFix)} ${replace}`,
    only && `override ${listed(overrides)} until ${until}`,
  ];
  return `Blocked: ${parts.filter(Boolean).join("; ")}.`;
}

function riskText({ theme, count, total, runCode }: RiskLine): string {
  const lead = count > total - count ? "Most urgent issues" : `${count} of the ${total} urgent issues`;
  const lets = runCode === 1 ? "lets" : "let";
  const code = theme !== Theme.RunCode && runCode > 0 ? `; ${runCode} ${lets} attackers run code` : "";
  return `${lead} ${THEME_WORDS[theme]}${code}.`;
}

function cleanText({ packages }: CleanLine): string {
  const caveat = "Only known advisories are checked, so this does not prove they are safe.";
  return `No known issues in ${plural(packages, "package", "packages")} checked. ${caveat}`;
}

function waitingText({ updates, dropIns }: WaitingLine): string {
  const some = dropIns === 1 ? "1 is" : `${dropIns} are`;
  const easy = dropIns > 0 ? `; ${some} drop-in` : "";
  return `Nothing is urgent. ${plural(updates, "update", "updates")} can wait${easy}.`;
}

// Wording only: each line kind has its own facts, so the switch narrows the line to them.
function lineText(line: AnyPlanLine): string {
  switch (line.kind) {
    case PlanLineKind.Clean:
      return cleanText(line);
    case PlanLineKind.Waiting:
      return waitingText(line);
    case PlanLineKind.Today:
      return `Today: ${todayText(line.changes)}.`;
    case PlanLineKind.QuickWins:
      return quickWinsText(line);
    case PlanLineKind.NeedsWork:
      return needsWorkText(line);
    case PlanLineKind.Blocked:
      return blockedText(line);
    case PlanLineKind.Risk:
      return riskText(line);
    default:
      return unreachable(line);
  }
}

// The short plan: one line per fact the domain found, in plain words.
export const planText = (report: ScanReport): readonly string[] => Object.freeze(planOf(report).map(lineText));
