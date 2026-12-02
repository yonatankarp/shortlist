// Builders and readers for the npm lockfile adapter's tests.
import type { Dependency } from "../src/domain/lockfile.ts";

// Where the npm registry serves a release's tarball, as a lockfile entry's `resolved` names it.
export const registryTarball = (name: string, version: string): string =>
  `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz`;

// A dependency as a test compares it: its name, its version as text, and whether it is direct and development only.
export type DependencySummary = {
  readonly name: string;
  readonly version: string;
  readonly direct: boolean;
  readonly dev: boolean;
};

export const summary = (dependencies: readonly Dependency[]): DependencySummary[] =>
  dependencies.map(({ name, version, direct, dev }) => ({ name, version: version.value, direct, dev }));
