export class InvalidVersion extends Error {}

// A version as its ecosystem writes it. Create one with a VersionScheme's parse, which validates it, and
// order it with that same scheme, because each ecosystem has its own ordering rules.
export class Version {
  readonly value: string;

  private constructor(value: string) {
    this.value = value;
  }

  static of(value: string): Version {
    return new Version(value);
  }
}

// Orders strings by UTF-16 code units, the same on every machine, unlike localeCompare.
export function compareText(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

// Whether a version is in a range: in it, out of it, or unread when the scheme does not read the range.
export const InRange = { Yes: "yes", No: "no", Unread: "unread" } as const;
export type InRange = (typeof InRange)[keyof typeof InRange];

// One ecosystem's version rules. Declared here, implemented next to that ecosystem's adapters and passed
// in from outside, so the domain knows no ecosystem's rules.
export interface VersionScheme {
  // Throws InvalidVersion for anything the ecosystem does not accept as a version.
  parse(raw: string): Version;
  // Negative when a is the lower version, positive when it is the higher one, 0 when they rank the same.
  compare(a: Version, b: Version): number;
  // Whether moving from one version to the other may need code changes, as the ecosystem's rules expect.
  isBreaking(from: Version, to: Version): boolean;
  // Whether the version is in a range as the ecosystem writes ranges.
  satisfies(version: Version, range: string): InRange;
  // Whether the version is a release, not a prerelease.
  stable(version: Version): boolean;
}
