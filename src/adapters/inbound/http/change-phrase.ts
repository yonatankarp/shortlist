import { type AnyChange, type Change, type ChangeItem, ChangeKind, Difficulty, fullyFixes, shownPaths } from "../../../domain/change.ts";
import { Reason, type RemediationAction, reasonOf, urgentSeverityOf } from "../../../domain/remediation-action.ts";
import { Severity } from "../../../domain/severity.ts";
import { Weakness, weaknessOf } from "../../../domain/weakness.ts";
import { plural } from "./phrase.ts";

// Every word the page shows about a change: its row, its instruction and its Details.

// The reason in a word or two, for a row that must stay on one line on a phone.
const SHORT_REASON: Readonly<Record<Reason, string>> = Object.freeze({
  [Reason.Malicious]: "Malicious",
  [Reason.Exploited]: "Exploited",
  [Reason.DevelopmentOnly]: "Dev only",
  [Severity.Critical]: "Critical",
  [Severity.High]: "High",
  [Severity.Moderate]: "Moderate",
  [Severity.Low]: "Low",
  [Severity.Unrated]: "Unrated",
});

// A scan cannot see what already ran, so every malicious action says this.
const WARNING =
  "Its install scripts may already have run on developer machines and in CI. Treat those as compromised and rotate their secrets.";

// Marks an advisory the change's target does not fix.
export const NO_FIX = "no fix yet";

// What a weakness lets an attacker do, in words for someone who is not a security expert.
const PLAIN_WORDS: Readonly<Record<Weakness, string>> = Object.freeze({
  [Weakness.Objects]: "Attackers can change how your app's objects behave",
  [Weakness.Code]: "Attackers can run their own code on your server",
  [Weakness.Commands]: "Attackers can run commands on your server",
  [Weakness.Deserialization]: "Crafted data can run attackers' code when your app loads it",
  [Weakness.Database]: "Attackers can read or change your database",
  [Weakness.Browser]: "Attackers can run scripts in your users' browsers",
  [Weakness.Files]: "Attackers can reach files outside the folders they should",
  [Weakness.Requests]: "Attackers can make your server send requests for them",
  [Weakness.Redirect]: "Links on your site can send users to an attacker's page",
  [Weakness.Access]: "Attackers can get past login or access checks",
  [Weakness.CrossSite]: "Other sites can act for your signed-in users",
  [Weakness.Leak]: "Private information can leak to attackers",
  [Weakness.Guessable]: "Values meant to be secret can be guessed",
  [Weakness.Types]: "A value of an unexpected type can slip past the package's checks",
  [Weakness.Freeze]: "A crafted input can freeze your server",
  [Weakness.Crash]: "A crafted input can crash your server",
});

// The sentence for an advisory's weakness; none for a weakness the table does not know.
export const plainWords = (cweIds: readonly string[]): string | undefined => {
  const weakness = weaknessOf(cweIds);
  return weakness && PLAIN_WORDS[weakness];
};

export const shortReasonText = (action: RemediationAction): string => SHORT_REASON[reasonOf(action)];

// The colour of a row's dot, as a stable code the page styles.
export const Tone = { Critical: "critical", High: "high", Moderate: "moderate", Low: "low" } as const;
export type Tone = (typeof Tone)[keyof typeof Tone];

// Each severity's tone: unrated is ranked as moderate, so it is toned as one.
const TONE: Readonly<Record<Severity, Tone>> = Object.freeze({
  [Severity.Critical]: Tone.Critical,
  [Severity.High]: Tone.High,
  [Severity.Moderate]: Tone.Moderate,
  [Severity.Low]: Tone.Low,
  [Severity.Unrated]: Tone.Moderate,
});

// A row's tone: its urgent severity when it has one, so malicious and exploited are critical, else its severity's.
export const tone = (action: RemediationAction): Tone => TONE[urgentSeverityOf(action) ?? action.severity];

// A difficulty's tag, and its short form for a row on a phone.
export type DifficultyTag = { readonly tag: string; readonly short: string };

const difficultyTag = (tag: string, short = tag): DifficultyTag => Object.freeze({ tag, short });

export const DIFFICULTY: Readonly<Record<Difficulty, DifficultyTag>> = Object.freeze({
  [Difficulty.Remove]: difficultyTag("Remove"),
  [Difficulty.DropIn]: difficultyTag("Drop-in"),
  [Difficulty.CodeChanges]: difficultyTag("May need code changes", "Code changes"),
  [Difficulty.NoFix]: difficultyTag("No fix yet"),
});

const malicious = ({ items }: Change): RemediationAction | undefined => items.find(({ action }) => action.malicious)?.action;

// The direct dependencies a change's paths come in through, as "a, b and c".
export const parentsOf = ({ items }: Change): string => {
  const firsts = items.flatMap(({ paths, action }) =>
    paths.length > 0 ? paths.map(([first]) => first ?? action.name) : [action.name],
  );
  const names = [...new Set(firsts)];
  const [others, last] = [names.slice(0, -1), names.at(-1) ?? ""];
  return others.length > 0 ? `${others.join(", ")} and ${last}` : last;
};

// What the page says about each kind of change: its title, unless it removes a malicious package; its npm
// instruction, with commands in backticks; its note, if any; and what the customer calls it when it fixes more than
// one package. npm update refreshes a nested package within its parents' ranges and leaves package.json alone; npm
// install changes a direct dependency; overrides force a nested one.
type ChangeWords = {
  readonly title: (change: Change) => string;
  readonly how: (change: Change) => string;
  readonly note: (change: Change) => string | undefined;
  readonly word: string;
};

// The title of a change with no target: what it replaces.
const replaceTitle = ({ name, from }: Change): string => `Replace ${name} ${from?.value}`;

const CHANGE_WORDS: Readonly<Record<ChangeKind, ChangeWords>> = Object.freeze({
  [ChangeKind.Refresh]: Object.freeze({
    title: () => "Refresh package-lock.json",
    how: refreshHow,
    note: () => undefined,
    word: "refresh",
  }),
  [ChangeKind.Update]: Object.freeze({
    title: (change: Change) => (change.to ? `Update ${change.name} to ${change.to.value}` : replaceTitle(change)),
    how: ({ name, to }: Change) => `Run \`npm install ${name}@${to?.value}\`.`,
    note: () => undefined,
    word: "update",
  }),
  [ChangeKind.Override]: Object.freeze({
    title: (change: Change) => (change.to ? `Override ${change.name} to ${change.to.value}` : replaceTitle(change)),
    how: ({ name, to }: Change) =>
      `Add \`"${name}": "${to?.value}"\` to \`overrides\` in package.json, then run \`npm install\`.`,
    note: (change: Change) => `Or wait for ${parentsOf(change)} to ship a fix.`,
    word: "update",
  }),
  [ChangeKind.Package]: Object.freeze({
    title: (change: Change) =>
      change.to ? `Update ${change.name} ${change.from?.value} → ${change.to.value}` : replaceTitle(change),
    how: packageHow,
    note: (change: Change) =>
      change.to
        ? `We couldn't tell which update of ${parentsOf(change)} brings the fix, so this is the package's own update.`
        : undefined,
    word: "update",
  }),
});

// The warning on a change that removes a malicious package; none on any other.
export const warningOf = (change: Change): string | undefined => (malicious(change) ? WARNING : undefined);

export function changeTitle(change: AnyChange): string {
  const bad = malicious(change);
  return bad ? `Remove ${bad.name} ${bad.from.value}` : CHANGE_WORDS[change.kind].title(change);
}

// "fixes bson · 3 issues": the packages besides the one the title names, and the distinct advisories.
export function fixesText(change: Change): string {
  const named = malicious(change)?.name ?? change.name;
  const others = [...new Set(change.items.map(({ action }) => action.name).filter((each) => each !== named))];
  const ids = change.items.flatMap(({ action }) => action.advisories.map(({ id }) => id));
  const issues = new Set(ids).size;
  return `${others.length > 0 ? `fixes ${others.join(", ")} · ` : ""}${plural(issues, "issue", "issues")}`;
}

export const howText = (change: AnyChange): string => CHANGE_WORDS[change.kind].how(change);

// npm update, naming the package when the refresh fixes only one.
function refreshHow({ items, top }: Change): string {
  const names = new Set(items.map(({ action }) => action.name));
  const command = `npm update${names.size === 1 ? ` ${top.name}` : ""}`;
  const allowed = `${top.name} ${top.to?.value}`;
  return `Refresh package-lock.json with \`${command}\`: the ranges you have already allow ${allowed}.`;
}

type HowRule = { readonly applies: (change: Change) => boolean; readonly how: (change: Change) => string };

// The package's own change is worded by the first of these that applies, else as a replacement: an update of its
// parents or an override when it has a target, else the removal of a malicious package, itself when direct or the
// direct dependencies that bring it in.
const PACKAGE_HOW: readonly HowRule[] = Object.freeze([
  {
    applies: ({ to }: Change) => to !== undefined,
    how: (change: Change) => {
      const { name, to } = change;
      return `Update ${parentsOf(change)} to a version that allows ${name} ${to?.value}, or override ${name} to ${to?.value}.`;
    },
  },
  { applies: ({ top }: Change) => top.malicious && top.direct, how: ({ name }: Change) => `Run \`npm uninstall ${name}\`.` },
  { applies: ({ top }: Change) => top.malicious, how: (change: Change) => `Remove ${parentsOf(change)}, which bring it in.` },
]);

function packageHow(change: Change): string {
  const rule = PACKAGE_HOW.find(({ applies }) => applies(change));
  return rule ? rule.how(change) : `No version fixes it yet: replace ${change.name}, or wait for a fix.`;
}

export const changeNote = (change: AnyChange): string | undefined => CHANGE_WORDS[change.kind].note(change);

// Counts only the packages the change fixes on every way in: one that also needs another change is not fixed by
// this one.
export function moreText(change: AnyChange): string | undefined {
  const more = change.items.slice(1).filter(fullyFixes).length;
  if (more === 0) return undefined;
  const { word } = CHANGE_WORDS[change.kind];
  return `The same ${word} fixes ${plural(more, "more urgent package", "more urgent packages")}.`;
}

// How a package came in on this change: the shortest path it shows and how many others; none with no way in.
export function itemPath(item: ChangeItem): string | undefined {
  if (item.action.direct) return "direct dependency";
  const [first, ...rest] = shownPaths(item);
  if (!first) return undefined;
  return `via ${first.join(" → ")}${rest.length > 0 ? `, and ${plural(rest.length, "other way", "other ways")}` : ""}`;
}

// What the Do now heading and the This week row add: how many drop in, and how many may need code changes.
export function dropInsText(changes: readonly Change[]): string | undefined {
  const count = changes.filter(({ dropsIn }) => dropsIn).length;
  return count === 0 ? undefined : `${count} drop-in`;
}

export function codeChangesText(changes: readonly Change[]): string | undefined {
  const count = changes.filter(({ difficulty }) => difficulty === Difficulty.CodeChanges).length;
  if (count === 0) return undefined;
  const howMany = count === changes.length ? "all" : count;
  return `${howMany} may need code changes`;
}
