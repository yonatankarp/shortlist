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

// The one place these words live, so the log, the API and the page say the same thing. {raw} is the
// version as the lockfile wrote it.
const REASON = {
  [SkippedKind.Link]: "is a link to a local folder, not a package from the npm registry",
  [SkippedKind.Git]: "comes from a git repository, so there's no registry version to check",
  [SkippedKind.FileOrTarball]: "comes from a file or tarball, so there's no registry version to check",
  [SkippedKind.InvalidVersion]: "version `{raw}` isn't a version number we can check",
  [SkippedKind.Withdrawn]: "advisory was withdrawn by its publisher",
  [SkippedKind.NoReadableRange]: "advisory has no affected range we can read",
  [SkippedKind.RangeNotRead]: "one of the advisory's affected ranges can't be read; the others were checked",
  [SkippedKind.NotFound]: "advisory details could not be found",
} as const;

// `subject` is the package name or the advisory id.
export type Skipped = { readonly kind: SkippedKind; readonly subject: string; readonly reason: string };

export function skip(kind: SkippedKind, subject: string, raw = ""): Skipped {
  return Object.freeze({ kind, subject, reason: REASON[kind].replace("{raw}", raw) });
}

// Why an advisory was skipped: the kinds that are about an advisory, not a lockfile entry.
export type AdvisoryCause =
  | typeof SkippedKind.NotFound
  | typeof SkippedKind.Withdrawn
  | typeof SkippedKind.NoReadableRange
  | typeof SkippedKind.RangeNotRead;

// An advisory, or a range of one, the source could not use. One with a range not read may still be a finding.
export type SkippedAdvisory = { readonly id: string; readonly kind: AdvisoryCause };

// A skipped advisory is listed under the first of these causes that applies to it.
const CAUSES: readonly AdvisoryCause[] = [
  SkippedKind.NotFound,
  SkippedKind.Withdrawn,
  SkippedKind.NoReadableRange,
  SkippedKind.RangeNotRead,
];

// Each skipped advisory once, in the order first seen, under its first cause.
export function firstCauses(skipped: readonly SkippedAdvisory[]): readonly Skipped[] {
  const causeById = new Map<string, AdvisoryCause>(); // a Map keeps the order each id was first seen
  for (const { id, kind } of skipped) {
    const held = causeById.get(id);
    if (held === undefined || CAUSES.indexOf(kind) < CAUSES.indexOf(held)) causeById.set(id, kind);
  }
  return Object.freeze([...causeById].map(([id, kind]) => skip(kind, id)));
}
