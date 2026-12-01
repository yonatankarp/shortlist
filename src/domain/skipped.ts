// What the scan could not check: lockfile entries that are not registry packages or have no version it can
// read, and advisories it could not use, or use in full.
export const SkippedKind = {
  Link: "link",
  Git: "git",
  FileOrTarball: "file or tarball",
  InvalidVersion: "invalid version",
  Withdrawn: "withdrawn",
  NoReadableRange: "no readable range", // the advisory is dropped
  RangeNotRead: "range not read", // the advisory is still used with the ranges that were read
  NotFound: "not found", // the advisory's details answered 404
} as const;
export type SkippedKind = (typeof SkippedKind)[keyof typeof SkippedKind];

// `subject` is the package name or the advisory id; `raw` the version as the lockfile wrote it, empty for any other
// kind than an invalid version. The adapters word it.
export type Skipped = { readonly kind: SkippedKind; readonly subject: string; readonly raw: string };

export function skip(kind: SkippedKind, subject: string, raw = ""): Skipped {
  return Object.freeze({ kind, subject, raw });
}

// Why an advisory was skipped: the kinds that are about an advisory, not a lockfile entry.
export type AdvisoryCause =
  | typeof SkippedKind.NotFound
  | typeof SkippedKind.Withdrawn
  | typeof SkippedKind.NoReadableRange
  | typeof SkippedKind.RangeNotRead;

// An advisory, or a range of one, the source could not use. One with a range not read may still be a finding.
export type SkippedAdvisory = { readonly id: string; readonly kind: AdvisoryCause };
