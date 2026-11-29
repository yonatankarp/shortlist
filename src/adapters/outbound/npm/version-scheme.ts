import semver from "semver";
import { InRange, OtherVersion, SemverVersion, VersionKind, type VersionScheme } from "../../../domain/version-scheme.ts";

// npm's version rules, read by npm's own semver package with its default options, so a prerelease is in a range only
// when the range names a prerelease of the same major, minor and patch. semver keeps the ranges it parsed, so a range
// the planner asks about for every release is parsed once.
export const npmVersionScheme: VersionScheme = {
  parse(raw) {
    const valid = semver.valid(raw);
    return valid === null ? OtherVersion.of(raw) : SemverVersion.fromValidated(valid);
  },
  compare: (a, b) => semver.compare(a.value, b.value),
  isBreaking,
  satisfies(version, range) {
    if (version.kind === VersionKind.Other) return InRange.Unread;
    if (semver.validRange(range) === null) return InRange.Unread; // latest, github:, npm: aliases, file:, URLs
    return semver.satisfies(version.value, range) ? InRange.Yes : InRange.No;
  },
  stable: (version) => semver.prerelease(version.value) === null,
};

// Breaking outside the version lines npm's caret ranges (^) treat as compatible: the same major from 1.0.0 up, the
// same minor on 0.x with x >= 1, and none on 0.0.x.
function isBreaking(from: SemverVersion, to: SemverVersion): boolean {
  const before = new semver.SemVer(from.value);
  const after = new semver.SemVer(to.value);
  if (before.major !== after.major) return true;
  return before.major === 0 && (before.minor === 0 || before.minor !== after.minor);
}
