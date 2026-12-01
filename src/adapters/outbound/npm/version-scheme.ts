import semver from "semver";
import { InRange, OtherVersion, SemverVersion, type VersionScheme } from "../../../domain/version-scheme.ts";

// npm's version rules, read by npm's own semver package with its default options, so a prerelease is in a range only
// when the range names a prerelease of the same major, minor and patch. semver keeps the ranges it parsed, so a range
// the planner asks about for every release is parsed once.
export const npmVersionScheme: VersionScheme = Object.freeze<VersionScheme>({
  parse(raw) {
    const valid = semver.valid(raw);
    return valid === null ? OtherVersion.of(raw) : SemverVersion.fromValidated(valid);
  },
  compare: (a, b) => semver.compare(a.value, b.value),
  isBreaking,
  line,
  satisfies(version, range) {
    if (version.semver === undefined) return InRange.Unread;
    if (semver.validRange(range) === null) return InRange.Unread; // latest, github:, npm: aliases, file:, URLs
    return semver.satisfies(version.value, range) ? InRange.Yes : InRange.No;
  },
  stable: (version) => semver.prerelease(version.value) === null,
});

// Breaking outside the version lines npm's caret ranges (^) treat as compatible: the same major from 1.0.0 up, the
// same minor on 0.x with x >= 1, and none on 0.0.x.
function isBreaking(from: SemverVersion, to: SemverVersion): boolean {
  const before = new semver.SemVer(from.value);
  const after = new semver.SemVer(to.value);
  if (before.major !== after.major) return true;
  return before.major === 0 && (before.minor === 0 || before.minor !== after.minor);
}

// The same lines, as people say them: "4" for 4.0.10, "0.3" for 0.3.5, and on 0.0.x the whole version, pre-release
// included, since isBreaking keeps no two of them compatible: "0.0.3", "0.0.3-beta.1".
function line({ value }: SemverVersion): string {
  const { major, minor } = new semver.SemVer(value);
  if (major > 0) return `${major}`;
  return minor > 0 ? `0.${minor}` : value;
}
