import { type Skipped, SkippedKind } from "../domain/skipped.ts";

// The one place these words live, so the log, the API and the page say the same thing. {raw} is the
// version as the lockfile wrote it.
const REASON: Readonly<Record<SkippedKind, string>> = Object.freeze({
  [SkippedKind.Link]: "is a link to a local folder, not a package from the npm registry",
  [SkippedKind.Git]: "comes from a git repository, so there's no registry version to check",
  [SkippedKind.FileOrTarball]: "comes from a file or tarball, so there's no registry version to check",
  [SkippedKind.InvalidVersion]: "version `{raw}` isn't a version number we can check",
  [SkippedKind.Withdrawn]: "advisory was withdrawn by its publisher",
  [SkippedKind.NoReadableRange]: "advisory has no affected range we can read",
  [SkippedKind.RangeNotRead]: "one of the advisory's affected ranges can't be read; the others were checked",
  [SkippedKind.NotFound]: "advisory details could not be found",
});

// Why it was skipped, as the sentence that follows its subject.
export const skipReason = ({ kind, raw }: Skipped): string => REASON[kind].replace("{raw}", raw);
