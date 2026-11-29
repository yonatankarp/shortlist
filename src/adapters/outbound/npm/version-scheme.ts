import { compareText, InRange, InvalidVersion, Version, type VersionScheme } from "../../../domain/version-scheme.ts";

// Anchored and without nested quantifiers, so hostile input cannot cause catastrophic backtracking.
const IDENTIFIER = /^[\dA-Za-z-]+$/;
const DIGITS = /^\d+$/;
const NO_LEADING_ZERO = /^(?:0|[1-9]\d*)$/;

type Semver = { readonly core: readonly [string, string, string]; readonly preRelease: readonly string[] };

function refuse(raw: string, why: string): InvalidVersion {
  return new InvalidVersion(`"${raw}" is not a semantic version: ${why}.`);
}

// The text before the first `mark`, and the text after it, if there is one.
function cut(text: string, mark: string): readonly [string, string | undefined] {
  const at = text.indexOf(mark);
  return at === -1 ? [text, undefined] : [text.slice(0, at), text.slice(at + 1)];
}

const identifiersIn = (text: string | undefined): string[] => (text === undefined ? [] : text.split("."));

// Strict semver, the form the npm registry stores versions in: MAJOR.MINOR.PATCH, an optional -pre.release and an
// optional +build. Build metadata is cut at the first "+" and the pre-release at the first "-", because pre-release
// identifiers may contain hyphens themselves (1.0.0-rc-1).
function parseSemver(raw: string): Semver {
  const [beforeBuild, build] = cut(raw, "+");
  const [coreText, preReleaseText] = cut(beforeBuild, "-");
  const core = coreText.split(".");
  const preRelease = identifiersIn(preReleaseText);
  if (!isWellFormed(core, [...preRelease, ...identifiersIn(build)])) {
    throw refuse(raw, "expected MAJOR.MINOR.PATCH with optional -pre.release and +build");
  }
  // Build metadata may have leading zeros; numbers that take part in ordering may not.
  const numbers = [...core, ...preRelease.filter((identifier) => DIGITS.test(identifier))];
  if (!numbers.every((part) => NO_LEADING_ZERO.test(part))) throw refuse(raw, "its numbers have leading zeros");
  return { core: core as [string, string, string], preRelease };
}

// Three numbers, and identifiers of letters, digits and hyphens.
const isWellFormed = (core: readonly string[], identifiers: readonly string[]): boolean =>
  core.length === 3 && core.every((part) => DIGITS.test(part)) && identifiers.every((id) => IDENTIFIER.test(id));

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

// The operators a comparator may start with.
type Operator = "=" | "^" | "~" | "~>" | ">" | ">=" | "<" | "<=";
// Which end of a hyphen range a version is: "from" means at least it, "to" at most it.
type RangeEnd = "from" | "to";
const IMPLIED: Readonly<Record<RangeEnd, Operator>> = { from: ">=", to: "<=" };

const WILDCARD = /^[xX*]$/;
const numberOf = (part: string | undefined): number | undefined =>
  part === undefined || WILDCARD.test(part) ? undefined : Number(part);

// A version as a comparator writes it, with its operator: the minor and patch may be missing (1, 1.2, 1.x), and the
// major too (*). Its bounds are asked for only once its major is known.
class PartialVersion {
  readonly operator: Operator;
  readonly major: number | undefined;
  readonly minor: number | undefined;
  readonly patch: number | undefined;
  readonly preRelease: readonly string[];

  constructor(
    operator: Operator,
    [major, minor, patch]: readonly (number | undefined)[],
    preRelease: readonly string[],
  ) {
    this.operator = operator;
    this.major = major;
    this.minor = minor;
    this.patch = patch;
    this.preRelease = preRelease;
  }

  get isWildcard(): boolean {
    return this.major === undefined;
  }

  // The lowest version it means: a missing minor or patch is 0.
  get low(): Semver {
    return at(this.#major, this.minor ?? 0, this.patch ?? 0, this.preRelease);
  }

  // Below every release of it, its own prereleases too.
  get lowestPreRelease(): Semver {
    return at(this.#major, this.minor ?? 0, this.patch ?? 0, ["0"]);
  }

  get nextMajor(): Semver {
    return at(this.#major + 1, 0, 0, ["0"]);
  }

  get nextMinor(): Semver {
    return at(this.#major, (this.minor ?? 0) + 1, 0, ["0"]);
  }

  get nextPatch(): Semver {
    return at(this.#major, this.minor ?? 0, (this.patch ?? 0) + 1, ["0"]);
  }

  // Where a partial version stops: 1 stops at 2.0.0-0, 1.2 at 1.3.0-0. A full version has no end.
  get end(): Semver | undefined {
    if (this.minor === undefined) return this.nextMajor;
    if (this.patch === undefined) return this.nextMinor;
    return undefined;
  }

  // ~ allows patches, or minors when only the major is given.
  get tildeTop(): Semver {
    return this.minor === undefined ? this.nextMajor : this.nextMinor;
  }

  // ^ allows changes that do not touch the first non-zero part: the major, or on 0.x the minor, or on 0.0.x nothing.
  get caretTop(): Semver {
    if (this.#major > 0 || this.minor === undefined) return this.nextMajor;
    if (this.minor > 0 || this.patch === undefined) return this.nextMinor;
    return this.nextPatch;
  }

  get #major(): number {
    return this.major ?? 0; // never read for a wildcard: boundsOf answers that first
  }
}

// Checks of a comparator's parts, each refusing what npm does not write.
const wildcardBeforeNumber = ([major, minor, patch]: readonly (number | undefined)[]): boolean =>
  (minor === undefined && patch !== undefined) || (major === undefined && minor !== undefined); // x.1, 1.x.3
const badPreRelease = (preRelease: readonly string[], patch: number | undefined): boolean =>
  (preRelease.length > 0 && patch === undefined) || !preRelease.every((id) => IDENTIFIER.test(id));
const leadingZero = (parts: readonly (string | undefined)[]): boolean =>
  !parts.every((part) => part === undefined || !DIGITS.test(part) || NO_LEADING_ZERO.test(part));

const isOperator = (text: string): text is Operator => Object.hasOwn(EXPAND, text);

// One comparator, or one end of a hyphen range, as written; undefined when it is not one npm writes.
function parsePartial(text: string, end?: RangeEnd): PartialVersion | undefined {
  const match = PARTIAL.exec(text);
  if (!match) return undefined;
  const [, written, ...rest] = match;
  if (end && written) return undefined; // a hyphen range's ends take no operator
  const operator = written ?? (end ? IMPLIED[end] : "=");
  if (!isOperator(operator)) return undefined;
  const parts = rest.slice(0, 3);
  const numbers = parts.map(numberOf);
  const preRelease = rest[3]?.split(".") ?? [];
  if (wildcardBeforeNumber(numbers)) return undefined;
  if (badPreRelease(preRelease, numbers[2])) return undefined;
  if (leadingZero([...parts, ...preRelease])) return undefined;
  return new PartialVersion(operator, numbers, preRelease);
}

const atLeast = (version: Semver): Comparator => ({ op: ">=", version });
const below = (version: Semver): Comparator => ({ op: "<", version });
const exactly = (version: Semver): Comparator => ({ op: "=", version });
const release = (version: Semver): Semver => ({ ...version, preRelease: [] });
const tilde = (version: PartialVersion): Comparator[] => [atLeast(version.low), below(version.tildeTop)];

// Each operator as plain bounds: one entry per operator, so a new one does not compile until it is given one.
const EXPAND: Readonly<Record<Operator, (version: PartialVersion) => Comparator[]>> = {
  "=": (version) => (version.end ? [atLeast(version.low), below(version.end)] : [exactly(version.low)]),
  "~": tilde,
  "~>": tilde,
  "^": (version) => [atLeast(version.low), below(version.caretTop)],
  ">": (version) => [version.end ? atLeast(release(version.end)) : { op: ">", version: version.low }],
  ">=": (version) => [atLeast(version.low)],
  "<": (version) => [below(version.end ? version.lowestPreRelease : version.low)],
  "<=": (version) => [version.end ? below(version.end) : { op: "<=", version: version.low }],
};

// A wildcard holds every version, so nothing is below or above it.
const wildcardBounds = (operator: Operator): Comparator[] => (operator === "<" || operator === ">" ? [NOTHING] : []);

// One comparator, or one end of a hyphen range ("from" or "to"), as plain bounds; undefined when it is not one npm
// writes.
function boundsOf(text: string, end?: RangeEnd): Comparator[] | undefined {
  const version = parsePartial(text, end);
  if (!version) return undefined;
  if (version.isWildcard) return wildcardBounds(version.operator);
  return EXPAND[version.operator](version);
}

// One comparator set: a hyphen range, or comparators split by spaces; undefined when any part is not read.
function setOf(set: string): Comparator[] | undefined {
  const parts = set.trim().replace(/(\^|~>?|[<>]=?|=)\s+/g, "$1").split(/\s+/).filter(Boolean);
  if (parts.includes("-")) return hyphenRange(parts);
  const bounds = parts.map((part) => boundsOf(part));
  return bounds.every((comparators) => comparators !== undefined) ? bounds.flat() : undefined;
}

// "from - to": at least the one and at most the other; undefined for anything else with a lone hyphen in it.
function hyphenRange(parts: readonly string[]): Comparator[] | undefined {
  const [from, dash, to] = parts;
  if (parts.length !== 3 || dash !== "-") return undefined;
  const low = boundsOf(from as string, "from");
  const high = boundsOf(to as string, "to");
  return low && high && [...low, ...high];
}

// A set that holds every release: nothing but >= 0.0.0.
const isAnything = ({ op, version }: Comparator): boolean =>
  op === ">=" && version.core.join(".") === "0.0.0" && version.preRelease.length === 0;
const holdsEverything = (set: readonly Comparator[]): boolean => set.every(isAnything);

// Each set as plain comparators; undefined when any part is not read.
function setsOf(range: string): Comparator[][] | undefined {
  const sets = range.split("||").map(setOf);
  if (!sets.every((set) => set !== undefined)) return undefined;
  // As npm reads it: a set that holds every release makes the whole range that set, prereleases left out.
  return sets.some(holdsEverything) ? [[]] : sets;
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

// The planner asks about the same few ranges for every release of a package, so each is read once, until this many
// are kept and they are all forgotten.
export const MAX_PARSED_RANGES = 10_000;

// npm's version rules, each with its own cache of the ranges it read.
export function createNpmVersionScheme({ maxParsedRanges = MAX_PARSED_RANGES } = {}): VersionScheme {
  const parsedRanges = new Map<string, Comparator[][] | undefined>();
  return {
    parse(raw) {
      parseSemver(raw);
      return Version.of(raw);
    },
    compare: (a, b) => compareSemver(semverOf(a), semverOf(b)),
    isBreaking: (from, to) => isBreakingSemver(semverOf(from), semverOf(to)),
    satisfies(version, range) {
      if (!parsedRanges.has(range)) {
        if (parsedRanges.size >= maxParsedRanges) parsedRanges.clear();
        parsedRanges.set(range, setsOf(range));
      }
      const sets = parsedRanges.get(range);
      if (!sets) return InRange.Unread;
      return sets.some((set) => inSet(semverOf(version), set)) ? InRange.Yes : InRange.No;
    },
    stable: (version) => semverOf(version).preRelease.length === 0,
  };
}

// With the default cache: what the adapters parse versions with, and the tests use.
export const npmVersionScheme: VersionScheme = createNpmVersionScheme();
