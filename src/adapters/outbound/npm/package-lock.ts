import type { Logger } from "../../../application/ports.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { LockfileVersionFailure } from "../../../domain/failure.ts";
import { LockfileContents } from "../../../domain/lockfile.ts";
import type { Skipped } from "../../../domain/skipped.ts";
import { isRecord, parseJson } from "../json.ts";
import { printable } from "../printable.ts";
import { skipReason } from "../../skip-reason.ts";
import type { PackageJson } from "./lockfile-entry.ts";
import { PackageTree } from "./package-tree.ts";

export const PACKAGE_LOCK = "package-lock.json";

// The lockfile versions npm 7 and later write, the ones with a `packages` section.
const READABLE_VERSIONS: readonly unknown[] = Object.freeze([2, 3]);

// The `packages` section of a lockfile npm 7 or later wrote. Anything else, JSON or not, is a lockfile it cannot read.
function packagesOf(text: string): PackageJson {
  const lock = parseJson(text);
  if (!isRecord(lock) || !READABLE_VERSIONS.includes(lock.lockfileVersion)) {
    throw new ScanFailure(LockfileVersionFailure.of());
  }
  return isRecord(lock.packages) ? lock.packages : {};
}

const warningOf = (item: Skipped): string =>
  `Skipped ${printable(item.subject)} in ${PACKAGE_LOCK}: it ${printable(skipReason(item))}.`;

// Reads a package-lock.json (lockfile v2 or v3) from its `packages` section only, so a v2 entry is read once. Each
// skipped entry is logged.
export function readPackageLock(text: string, logger: Logger): LockfileContents {
  const tree = PackageTree.of(packagesOf(text));
  const { skipped } = tree;
  for (const item of skipped) logger.warn(warningOf(item));
  return LockfileContents.of({ dependencies: tree.dependencies, skipped });
}
