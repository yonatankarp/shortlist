import { type Dependency, InstalledVersion, Listing, shortestWay, type Way } from "../../../domain/lockfile.ts";
import { type Hop, packageKey } from "../../../domain/finding.ts";
import type { Skipped } from "../../../domain/skipped.ts";
import { compareText } from "../../../domain/compare-text.ts";
import { isRecord } from "../json.ts";
import { type Checked, Entry, isChecked, NODE_MODULES, type PackageJson } from "./lockfile-entry.ts";

const ROOT = ""; // the root entry's key

// Every entry by key, the root first. A value that is not an object is no entry, but the root is always there.
function readEntries(packages: PackageJson): ReadonlyMap<string, Entry> {
  const { [ROOT]: root, ...rest } = packages;
  const others = Object.entries(rest).flatMap(([key, entry]) => (isRecord(entry) ? [Entry.of(key, entry)] : []));
  return new Map([Entry.of(ROOT, isRecord(root) ? root : {}), ...others].map((entry) => [entry.key, entry]));
}

// The folder Node looks in after `base`: the enclosing package's, or the root's, which is the last.
function parentOf(base: string): string {
  const at = base.lastIndexOf(`/${NODE_MODULES}`);
  return at === -1 ? ROOT : base.slice(0, at);
}

const keyIn = (base: string, name: string): string => `${base === ROOT ? "" : `${base}/`}${NODE_MODULES}${name}`;

// A chain of entries as a way in: each hop with the range its parent declares for it, the first with the range the
// direct listing declares.
const wayOf = (path: readonly Entry[], directRange: string | undefined): Hop[] =>
  path.map(({ name, installedName, version }, at) => ({
    name,
    version,
    range: at === 0 ? directRange : path[at - 1]?.requires.get(installedName),
  }));

// Each direct dependency by key, with the range its first listing declares.
type DirectRanges = ReadonlyMap<string, string | undefined>;

// What one entry requires of another, as it resolves, with the range it declares.
type Edge = { readonly to: Entry; readonly range: string | undefined };

// The shortest way in to an installed version, by its name and version, from one direct dependency, by its key.
type Reached = { readonly id: string; readonly root: string; readonly way: Way };

const isWay = (way: Way | undefined): way is Way => way !== undefined;

// Each way's direct dependency once, with its shortest way; on a tie the first, in the order given.
const shortestPerRoot = (reached: readonly Reached[]): Way[] =>
  [...Map.groupBy(reached, ({ root }) => root).values()]
    .map((list) => shortestWay(list.map(({ way }) => way)))
    .filter(isWay);

// The lockfile's entries as Node resolves them. Each entry's children are what it requires, resolved in name order, so
// every walk takes them in the same order. Frozen; its map is typed read-only, since freezing an object does not reach
// a Map's contents.
export class PackageTree {
  readonly #entries: ReadonlyMap<string, Entry>;

  private constructor(entries: ReadonlyMap<string, Entry>) {
    this.#entries = entries;
    Object.freeze(this);
  }

  static of(packages: PackageJson): PackageTree {
    return new PackageTree(readEntries(packages));
  }

  // Every skipped entry, in lockfile order.
  get skipped(): Skipped[] {
    return [...this.#entries.values()].flatMap((entry) => entry.skipped ?? []);
  }

  // One Dependency per name and version, in the order each was first listed.
  get dependencies(): Dependency[] {
    const direct = this.#directRanges();
    const ways = this.#shortestWays(direct);
    const listings = this.#listings(direct);
    const installed = new Map(this.#checked().map((entry) => [packageKey(entry), entry]));
    return [...installed].map(([id, { name, version }]) =>
      InstalledVersion.of({ name, version, listings: listings.get(id) ?? [], ways: ways.get(id) ?? [] }).dependency,
    );
  }

  // Where Node finds `name` when `from` requires it: the nearest node_modules folder up from `from` that has it.
  #resolve(from: string, name: string): Entry | undefined {
    const found = this.#entries.get(keyIn(from, name));
    if (found || from === ROOT) return found;
    return this.#resolve(parentOf(from), name);
  }

  #childrenOf(entry: Entry): Entry[] {
    return [...entry.requires.keys()].toSorted(compareText).flatMap((name) => this.#resolve(entry.key, name) ?? []);
  }

  #edgesFrom(entry: Entry): Edge[] {
    return this.#childrenOf(entry).map((to) => ({ to, range: entry.requires.get(to.installedName) }));
  }

  #checked(): Checked[] {
    return [...this.#entries.values()].filter(isChecked);
  }

  // The direct dependencies: what each project folder lists, as it resolves it, the root first. The first listing wins.
  #directRanges(): DirectRanges {
    const folders = [...this.#entries.values()].filter((entry) => entry.place.listsDirect);
    const byKey = Map.groupBy(
      folders.flatMap((folder) => this.#edgesFrom(folder)),
      ({ to }) => to.key,
    );
    return new Map([...byKey].map(([key, [first]]) => [key, first?.range]));
  }

  // Every range declared on an edge into each key.
  #wantedRanges(): Map<string, string[]> {
    const edges = [...this.#entries.values()].flatMap((entry) => this.#edgesFrom(entry));
    const byKey = Map.groupBy(edges, ({ to }) => to.key);
    return new Map([...byKey].map(([key, into]) => [key, into.flatMap(({ range }) => range ?? [])]));
  }

  // Each installed version's listings, one per key, by its name and version.
  #listings(direct: DirectRanges): Map<string, Listing[]> {
    const wanted = this.#wantedRanges();
    const byVersion = Map.groupBy(this.#checked(), (entry) => packageKey(entry));
    const listingOf = ({ key, dev }: Entry): Listing => Listing.of({ direct: direct.has(key), dev, wanted: wanted.get(key) ?? [] });
    return new Map([...byVersion].map(([id, copies]) => [id, copies.map(listingOf)]));
  }

  // Per name and version, the shortest way in from each direct dependency that reaches any of its keys, the direct
  // dependencies taken in name order.
  #shortestWays(direct: DirectRanges): Map<string, Way[]> {
    const reached = this.#rootsInNameOrder(direct).flatMap((root) => this.#reachedFrom(root, direct.get(root.key)));
    const byId = Map.groupBy(reached, ({ id }) => id);
    return new Map([...byId].map(([id, list]) => [id, shortestPerRoot(list)]));
  }

  // The direct dependencies' entries by name, then by key.
  #rootsInNameOrder(direct: DirectRanges): Entry[] {
    return [...direct.keys()]
      .flatMap((key) => this.#entries.get(key) ?? [])
      .toSorted((a, b) => compareText(a.name, b.name) || compareText(a.key, b.key));
  }

  // Every entry reachable from `root`, breadth first, each with the shortest chain of entries that reaches it; on a
  // tie the first by name order wins, because it is reached first.
  #shortestPaths(root: Entry): Map<string, readonly Entry[]> {
    const paths = new Map<string, readonly Entry[]>([[root.key, [root]]]);
    const queue = [root];
    for (const next of queue) {
      const path = paths.get(next.key) ?? [];
      // a parent's children have distinct keys, so none of them is reached twice from it
      const unseen = this.#childrenOf(next).filter((child) => !paths.has(child.key));
      for (const child of unseen) {
        paths.set(child.key, [...path, child]);
        queue.push(child); // for...of reads the length each step, so it visits what is pushed
      }
    }
    return paths;
  }

  // The shortest way in from `root` to each installed version it reaches.
  #reachedFrom(root: Entry, range: string | undefined): Reached[] {
    return [...this.#shortestPaths(root).values()].flatMap((path) => {
      const entry = path.at(-1);
      if (!entry || !isChecked(entry)) return [];
      return [{ id: packageKey(entry), root: root.key, way: wayOf(path, range) }];
    });
  }
}
