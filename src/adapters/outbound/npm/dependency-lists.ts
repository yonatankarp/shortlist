import { isRecord } from "../json.ts";

// The dependency lists a package lists what it requires in: those of the root of a lockfile, and those of an installed
// package, which the registry lists for each release too.
export const ROOT_LISTS = Object.freeze(["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const);
export const ENTRY_LISTS = Object.freeze(["dependencies", "optionalDependencies", "peerDependencies"] as const);

// The entry's dependency lists of these kinds, those that are objects.
function listsIn(entry: unknown, lists: readonly string[]): Record<string, unknown>[] {
  if (!isRecord(entry)) return [];
  return lists.map((list) => entry[list]).filter(isRecord);
}

const namesIn = (entry: unknown, lists: readonly string[]): string[] =>
  listsIn(entry, lists).flatMap((list) => Object.keys(list));

// The range each required name is declared with.
export const rangesIn = (entry: unknown, lists: readonly string[]): Record<string, string> =>
  Object.fromEntries(
    listsIn(entry, lists)
      .flatMap((list) => Object.entries(list))
      .flatMap(([name, range]) => (typeof range === "string" ? [[name, range] as const] : [])),
  );

// Each name an entry requires, with the range it declares when that is text.
export type Requires = ReadonlyMap<string, string | undefined>;

export function requiresIn(entry: unknown, lists: readonly string[]): Requires {
  const ranges = new Map(Object.entries(rangesIn(entry, lists)));
  return new Map(namesIn(entry, lists).map((name) => [name, ranges.get(name)]));
}
