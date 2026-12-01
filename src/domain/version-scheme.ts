export const VersionKind = { Semver: "semver", Other: "other" } as const;
export type VersionKind = (typeof VersionKind)[keyof typeof VersionKind];

// What a lockfile, the registry or an advisory writes where a version goes, as its ecosystem's VersionScheme read it.
// Like a sealed class: one final class per kind, AnyVersion is every one of them. Immutable.
export abstract class Version<K extends VersionKind = VersionKind> {
  readonly kind: K;
  readonly value: string;

  // The final classes add no fields, so the version is whole, and frozen, when this returns.
  protected constructor(kind: K, value: string) {
    this.kind = kind;
    this.value = value;
    Object.freeze(this);
  }

  // This version when the scheme reads it, so a caller needs no check of its kind; none for other text.
  abstract get semver(): SemverVersion | undefined;
}

// A version the scheme reads, so it can be ordered and checked against ranges.
export class SemverVersion extends Version<typeof VersionKind.Semver> {
  private constructor(value: string) {
    super(VersionKind.Semver, value);
  }

  // For a VersionScheme's parse only: `value` is the text the scheme validated as a version. The domain cannot check
  // it, since it knows no ecosystem's rules, so everything else gets its versions from a scheme's parse.
  static fromValidated(value: string): SemverVersion {
    return new SemverVersion(value);
  }

  get semver(): SemverVersion {
    return this;
  }
}

// Text that is not a version, like a git or file link, kept as it was written.
export class OtherVersion extends Version<typeof VersionKind.Other> {
  private constructor(value: string) {
    super(VersionKind.Other, value);
  }

  static of(value: string): OtherVersion {
    return new OtherVersion(value);
  }

  get semver(): undefined {
    return undefined;
  }
}

// Every kind of version. A switch over it whose default takes `never` stops compiling when a kind is added.
export type AnyVersion = SemverVersion | OtherVersion;

// Orders strings by UTF-16 code units, the same on every machine, unlike localeCompare.
export function compareText(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

// Whether a version is in a range: in it, out of it, or unread when the scheme does not read the range.
export const InRange = { Yes: "yes", No: "no", Unread: "unread" } as const;
export type InRange = (typeof InRange)[keyof typeof InRange];

// One ecosystem's version rules. Declared here, implemented next to that ecosystem's adapters and passed
// in from outside, so the domain knows no ecosystem's rules. Only a SemverVersion can be ordered, so a caller
// narrows what parse answers first.
export interface VersionScheme {
  // A SemverVersion for a version the ecosystem accepts, an OtherVersion for any other text.
  parse(raw: string): AnyVersion;
  // Negative when a is the lower version, positive when it is the higher one, 0 when they rank the same.
  compare(a: SemverVersion, b: SemverVersion): number;
  // Whether going from one version to the other may need code changes, as the ecosystem's rules expect.
  isBreaking(from: SemverVersion, to: SemverVersion): boolean;
  // The release line a version is on, as people say it. Going up from one version to another may need code changes
  // exactly when it leaves the line, as isBreaking says.
  line(version: SemverVersion): string;
  // Whether the version is in a range as the ecosystem writes ranges; unread for an OtherVersion.
  satisfies(version: AnyVersion, range: string): InRange;
  // Whether the version is a release, not a prerelease.
  stable(version: SemverVersion): boolean;
}
