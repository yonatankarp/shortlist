import { compareText, InvalidVersion, Version, type VersionScheme } from "../../../domain/version-scheme.ts";

// Anchored and without nested quantifiers, so hostile input cannot cause catastrophic backtracking.
const IDENTIFIER = /^[\dA-Za-z-]+$/;
const DIGITS = /^\d+$/;
const NO_LEADING_ZERO = /^(?:0|[1-9]\d*)$/;

type Semver = { readonly core: readonly [string, string, string]; readonly preRelease: readonly string[] };

function refuse(raw: string, why: string): InvalidVersion {
  return new InvalidVersion(`"${raw}" is not a semantic version: ${why}.`);
}

// Strict semver, the form the npm registry stores versions in: MAJOR.MINOR.PATCH, an optional -pre.release and an
// optional +build. Build metadata is cut at the first "+" and the pre-release at the first "-", because pre-release
// identifiers may contain hyphens themselves (1.0.0-rc-1).
function parseSemver(raw: string): Semver {
  const plus = raw.indexOf("+");
  const beforeBuild = plus === -1 ? raw : raw.slice(0, plus);
  const build = plus === -1 ? [] : raw.slice(plus + 1).split(".");
  const dash = beforeBuild.indexOf("-");
  const core = (dash === -1 ? beforeBuild : beforeBuild.slice(0, dash)).split(".");
  const preRelease = dash === -1 ? [] : beforeBuild.slice(dash + 1).split(".");

  const wellFormed =
    core.length === 3 &&
    core.every((part) => DIGITS.test(part)) &&
    [...preRelease, ...build].every((identifier) => IDENTIFIER.test(identifier));
  if (!wellFormed) throw refuse(raw, "expected MAJOR.MINOR.PATCH with optional -pre.release and +build");
  // Build metadata may have leading zeros; numbers that take part in ordering may not.
  const numbers = [...core, ...preRelease.filter((identifier) => DIGITS.test(identifier))];
  if (!numbers.every((part) => NO_LEADING_ZERO.test(part))) throw refuse(raw, "its numbers have leading zeros");
  return { core: core as [string, string, string], preRelease };
}

// Digits without leading zeros: a longer number is larger, and equal lengths compare digit by digit.
// Exact at any size, unlike Number().
function compareNumbers(a: string, b: string): number {
  return a.length - b.length || compareText(a, b);
}

function compareIdentifiers(a: string, b: string): number {
  const aIsNumber = DIGITS.test(a);
  const bIsNumber = DIGITS.test(b);
  if (aIsNumber && bIsNumber) return compareNumbers(a, b);
  if (aIsNumber !== bIsNumber) return aIsNumber ? -1 : 1;
  return compareText(a, b);
}

const semverOf = (version: Version): Semver => parseSemver(version.value);

// Semver precedence: core numbers in turn, then a pre-release before its release, then pre-release
// identifiers in turn, and with an equal prefix the shorter list first.
function compareSemver(a: Semver, b: Semver): number {
  const core =
    compareNumbers(a.core[0], b.core[0]) ||
    compareNumbers(a.core[1], b.core[1]) ||
    compareNumbers(a.core[2], b.core[2]);
  if (core !== 0) return core;
  if (a.preRelease.length === 0 || b.preRelease.length === 0) return b.preRelease.length - a.preRelease.length;
  for (let i = 0; i < Math.min(a.preRelease.length, b.preRelease.length); i++) {
    const order = compareIdentifiers(a.preRelease[i] as string, b.preRelease[i] as string);
    if (order !== 0) return order;
  }
  return a.preRelease.length - b.preRelease.length;
}

// Breaking outside the version lines npm's caret ranges (^) treat as compatible: the same major from 1.0.0
// up, the same minor on 0.x with x >= 1, and none on 0.0.x.
function isBreakingSemver(from: Semver, to: Semver): boolean {
  const [fromMajor, fromMinor] = from.core;
  const [toMajor, toMinor] = to.core;
  if (fromMajor !== toMajor) return true;
  if (fromMajor !== "0") return false;
  return fromMinor !== toMinor || fromMinor === "0";
}

// npm's range dialect, read the way npm reads it: `||` between comparator sets, each a hyphen range or comparators
// split by spaces. `^`, `~` and partial versions become plain bounds; an upper bound ends in `-0`, so it also keeps out
// the next version's prereleases. Anything else is not read.
type Comparator = { readonly op: "<" | "<=" | ">" | ">=" | "="; readonly version: Semver };
const PARTIAL =
  /^(\^|~>?|[<>]=?|=)?v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([\dA-Za-z.-]+))?(?:\+[\dA-Za-z.-]+)?$/;
const NOTHING: Comparator = { op: "<", version: { core: ["0", "0", "0"], preRelease: ["0"] } };

const at = (major: number, minor: number, patch: number, preRelease: readonly string[] = []): Semver => ({
  core: [String(major), String(minor), String(patch)],
  preRelease,
});

// One comparator, or one end of a hyphen range ("from" or "to"), as plain bounds; undefined when it is not one npm
// writes.
function boundsOf(text: string, end?: "from" | "to"): Comparator[] | undefined {
  const match = PARTIAL.exec(text);
  if (!match || (end && match[1])) return undefined;
  const [, op = end === "to" ? "<=" : end === "from" ? ">=" : "=", ...rest] = match;
  const [M, m, p] = rest
    .slice(0, 3)
    .map((part) => (part === undefined || /^[xX*]$/.test(part) ? undefined : Number(part)));
  const pre = rest[3]?.split(".") ?? [];
  const numbers = [...rest.slice(0, 3), ...pre].filter(
    (part): part is string => part !== undefined && DIGITS.test(part),
  );
  // x.1 is not npm's
  const wildcardFirst = (m === undefined && p !== undefined) || (M === undefined && m !== undefined);
  const badPre = (pre.length > 0 && p === undefined) || !pre.every((id) => IDENTIFIER.test(id));
  if (wildcardFirst || badPre || !numbers.every((n) => NO_LEADING_ZERO.test(n))) return undefined;
  if (M === undefined) return op === "<" || op === ">" ? [NOTHING] : [];
  const low = at(M, m ?? 0, p ?? 0, pre);
  // the end of a partial version
  const below = m === undefined ? at(M + 1, 0, 0, ["0"]) : p === undefined ? at(M, m + 1, 0, ["0"]) : undefined;
  switch (op) {
    case "=":
      return below ? [{ op: ">=", version: low }, { op: "<", version: below }] : [{ op: "=", version: low }];
    case "~":
    case "~>":
      return [
        { op: ">=", version: low },
        { op: "<", version: m === undefined ? at(M + 1, 0, 0, ["0"]) : at(M, m + 1, 0, ["0"]) },
      ];
    case "^": {
      const top =
        M > 0 || m === undefined
          ? at(M + 1, 0, 0, ["0"])
          : m > 0 || p === undefined
            ? at(0, m + 1, 0, ["0"])
            : at(0, 0, p + 1, ["0"]);
      return [{ op: ">=", version: low }, { op: "<", version: top }];
    }
    case ">":
      return [below ? { op: ">=", version: { ...below, preRelease: [] } } : { op: ">", version: low }];
    case ">=":
      return [{ op: ">=", version: low }];
    case "<":
      return [{ op: "<", version: below ? at(M, m ?? 0, 0, ["0"]) : low }];
    default: // "<="
      return [below ? { op: "<", version: below } : { op: "<=", version: low }];
  }
}

// Each set as plain comparators; undefined when any part is not read.
function setsOf(range: string): Comparator[][] | undefined {
  const sets = range.split("||").map((set) => {
    const parts = set.trim().replace(/(\^|~>?|[<>]=?|=)\s+/g, "$1").split(/\s+/).filter(Boolean);
    if (parts.includes("-")) {
      if (parts.length !== 3 || parts[1] !== "-") return undefined;
      const from = boundsOf(parts[0] as string, "from");
      const to = boundsOf(parts[2] as string, "to");
      return from && to && [...from, ...to];
    }
    const bounds = parts.map((part) => boundsOf(part));
    return bounds.every((comparators) => comparators !== undefined) ? bounds.flat() : undefined;
  });
  if (!sets.every((set) => set !== undefined)) return undefined;
  // As npm reads it: a set that holds every release makes the whole range that set, prereleases left out.
  const isAnything = ({ op, version }: Comparator) =>
    op === ">=" && version.core.join(".") === "0.0.0" && version.preRelease.length === 0;
  const everything = (set: readonly Comparator[]) => set.every(isAnything);
  return sets.some(everything) ? [[]] : sets;
}

const passes = (version: Semver, { op, version: bound }: Comparator): boolean => {
  const order = compareSemver(version, bound);
  if (op === "<") return order < 0;
  if (op === "<=") return order <= 0;
  if (op === ">") return order > 0;
  return op === ">=" ? order >= 0 : order === 0;
};

// A prerelease passes only a set that names a prerelease of the same major, minor and patch.
const inSet = (version: Semver, set: readonly Comparator[]): boolean =>
  set.every((comparator) => passes(version, comparator)) &&
  (version.preRelease.length === 0 ||
    set.some(({ version: bound }) => bound.preRelease.length > 0 && bound.core.join(".") === version.core.join(".")));

// The planner asks about the same few ranges for every release of a package, so each is read once.
const MAX_PARSED_RANGES = 10_000;
const parsedRanges = new Map<string, Comparator[][] | undefined>();

export const npmVersionScheme: VersionScheme = {
  parse(raw) {
    parseSemver(raw);
    return Version.of(raw);
  },
  compare: (a, b) => compareSemver(semverOf(a), semverOf(b)),
  isBreaking: (from, to) => isBreakingSemver(semverOf(from), semverOf(to)),
  satisfies(version, range) {
    if (!parsedRanges.has(range)) {
      if (parsedRanges.size >= MAX_PARSED_RANGES) parsedRanges.clear();
      parsedRanges.set(range, setsOf(range));
    }
    return parsedRanges.get(range)?.some((set) => inSet(semverOf(version), set));
  },
  stable: (version) => semverOf(version).preRelease.length === 0,
};
