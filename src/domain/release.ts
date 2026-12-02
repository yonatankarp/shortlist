import type { SemverVersion } from "./version-scheme.ts";

// The range a release depends on each package with, by the package's name.
export type DependencyRanges = Readonly<Record<string, string>>;
// A version a package lists in the registry, with the ranges it depends on by name.
export type Release = { readonly version: SemverVersion; readonly dependencies: DependencyRanges };

// Every release per package name the registry answered for. A name left out could not be read, or was not asked for.
// Releases.of keeps its own copy and freezes it, so nothing can add or take away a name.
export class Releases {
  readonly #byName: ReadonlyMap<string, readonly Release[]>;

  private constructor(byName: ReadonlyMap<string, readonly Release[]>) {
    this.#byName = new Map(byName);
  }

  static of(byName: ReadonlyMap<string, readonly Release[]>): Releases {
    const releases = new Releases(byName);
    Object.freeze(releases); // freeze's return type would drop the private field
    return releases;
  }

  // No name read, as when the registry was not asked or could not be read.
  static none(): Releases {
    return Releases.of(new Map());
  }

  has(name: string): boolean {
    return this.#byName.has(name);
  }

  // Every release of the name; none when the name was not read.
  listed(name: string): readonly Release[] | undefined {
    return this.#byName.get(name);
  }
}
