import { type Dependency, packageKey } from "./finding.ts";
import type { Skipped } from "./skipped.ts";

type LockfileContentsOf = { readonly dependencies: readonly Dependency[]; readonly skipped: readonly Skipped[] };

// What a lockfile holds: one Dependency per installed name and version, merged over its listings, and the entries not
// checked. LockfileContents.of freezes it and copies of its lists.
export class LockfileContents {
  readonly dependencies: readonly Dependency[];
  readonly skipped: readonly Skipped[];

  private constructor({ dependencies, skipped }: LockfileContentsOf) {
    this.dependencies = Object.freeze([...dependencies]);
    this.skipped = Object.freeze([...skipped]);
  }

  static of(contents: LockfileContentsOf): LockfileContents {
    return Object.freeze(new LockfileContents(contents));
  }

  // Each name and version once: the count does not lean on the reader having merged them.
  get packagesChecked(): number {
    return new Set(this.dependencies.map(packageKey)).size;
  }
}
