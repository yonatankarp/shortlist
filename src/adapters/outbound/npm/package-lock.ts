import type { Logger } from "../../../application/ports.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { LockfileVersionFailure } from "../../../domain/failure.ts";
import { type Hop, packageKey } from "../../../domain/finding.ts";
import { type Dependency, InstalledVersion, Listing, LockfileContents, shortestWay, type Way } from "../../../domain/lockfile.ts";
import { type Skipped, skip, SkippedKind } from "../../../domain/skipped.ts";
import { compareText } from "../../../domain/compare-text.ts";
import type { SemverVersion } from "../../../domain/version-scheme.ts";
import { isRecord, parseJson } from "../json.ts";
import { printable } from "../printable.ts";
import { skipReason } from "../../skip-reason.ts";
import { npmVersionScheme } from "./version-scheme.ts";

export const PACKAGE_LOCK = "package-lock.json";

// The lockfile versions npm 7 and later write, the ones with a `packages` section.
const READABLE_VERSIONS: readonly unknown[] = [2, 3];
const ROOT = ""; // the root entry's key
const NODE_MODULES = "node_modules/";
const NO_VERSION = "(none)"; // what the log shows for an entry without a version
const ROOT_LISTS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
export const ENTRY_LISTS = ["dependencies", "optionalDependencies", "peerDependencies"] as const;
const GIT_PREFIXES = ["git+", "git:", "github:"] as const;
const REGISTRY_TARBALL = /^https?:\/\/.+\/-\/[^/]+\.tgz$/; // …/-/name-version.tgz

// An entry of `packages` as the JSON holds it: an object, its fields not yet checked.
type PackageJson = Record<string, unknown>;

const resolvedOf = (entry: PackageJson): string | undefined =>
  typeof entry.resolved === "string" ? entry.resolved : undefined;

type SkipRule = { readonly kind: SkippedKind; readonly applies: (entry: PackageJson) => boolean };

// An entry not installed from the registry is skipped under the first rule that applies. It is judged by its shape,
// never by whether its version parses. One without `resolved` is from the registry.
const SKIP_RULES: readonly SkipRule[] = [
  { kind: SkippedKind.Link, applies: (entry) => entry.link === true },
  {
    kind: SkippedKind.Git,
    applies: (entry) => GIT_PREFIXES.some((prefix) => resolvedOf(entry)?.startsWith(prefix) === true),
  },
  {
    kind: SkippedKind.FileOrTarball,
    applies: (entry) => {
      const resolved = resolvedOf(entry);
      return resolved !== undefined && !REGISTRY_TARBALL.test(resolved);
    },
  },
];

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
type Requires = ReadonlyMap<string, string | undefined>;

function requiresIn(entry: PackageJson, lists: readonly string[]): Requires {
  const ranges = new Map(Object.entries(rangesIn(entry, lists)));
  return new Map(namesIn(entry, lists).map((name) => [name, ranges.get(name)]));
}

// How an entry is installed: at a version from the registry, or skipped with why. A project folder is neither.
type Installed = { readonly version: SemverVersion | undefined; readonly skipped: Skipped | undefined };

const NOT_INSTALLED: Installed = Object.freeze({ version: undefined, skipped: undefined });

function installedAs(entry: PackageJson, name: string): Installed {
  const rule = SKIP_RULES.find((each) => each.applies(entry));
  if (rule) return { version: undefined, skipped: skip(rule.kind, name) };
  const raw = typeof entry.version === "string" ? entry.version : NO_VERSION;
  const version = npmVersionScheme.parse(raw).semver;
  return { version, skipped: version ? undefined : skip(SkippedKind.InvalidVersion, name, raw) };
}

const PlaceKind = { ProjectFolder: "project folder", InNodeModules: "in node_modules" } as const;
type PlaceKind = (typeof PlaceKind)[keyof typeof PlaceKind];

// Where a key puts an entry, which decides how it is read. Like a sealed class: one final class per kind, AnyPlace is
// every one of them. Immutable: each final class's `of` freezes it.
abstract class Place<K extends PlaceKind = PlaceKind> {
  readonly kind: K;

  protected constructor(kind: K) {
    this.kind = kind;
  }

  abstract readonly lists: readonly string[]; // the dependency lists it requires from
  abstract readonly listsDirect: boolean; // whether what it requires is a direct dependency

  // The name an entry at `key` is installed under.
  abstract nameAt(key: string): string;

  abstract installed(entry: PackageJson, name: string): Installed;
}

// The root, a workspace member or a linked folder: a key outside node_modules. It lists what it requires as the root
// does, and is walked through for paths, never checked itself.
class ProjectFolder extends Place<typeof PlaceKind.ProjectFolder> {
  private constructor() {
    super(PlaceKind.ProjectFolder);
  }

  static of(): ProjectFolder {
    return Object.freeze(new ProjectFolder());
  }

  readonly lists = ROOT_LISTS;
  readonly listsDirect = true;

  nameAt(key: string): string {
    return key.slice(key.lastIndexOf("/") + 1);
  }

  installed(): Installed {
    return NOT_INSTALLED;
  }
}

// A package installed in a node_modules folder.
class InNodeModules extends Place<typeof PlaceKind.InNodeModules> {
  private constructor() {
    super(PlaceKind.InNodeModules);
  }

  static of(): InNodeModules {
    return Object.freeze(new InNodeModules());
  }

  readonly lists = ENTRY_LISTS;
  readonly listsDirect = false;

  nameAt(key: string): string {
    return key.slice(key.lastIndexOf(NODE_MODULES) + NODE_MODULES.length);
  }

  installed(entry: PackageJson, name: string): Installed {
    return installedAs(entry, name);
  }
}

type AnyPlace = ProjectFolder | InNodeModules;

const PROJECT_FOLDER = ProjectFolder.of();
const IN_NODE_MODULES = InNodeModules.of();

const placeOf = (key: string): AnyPlace => (key.includes(NODE_MODULES) ? IN_NODE_MODULES : PROJECT_FOLDER);

// One entry of `packages`: its key, where that puts it, its package name, what it requires, and how it is installed.
// Only an entry with a version is checked; the others are walked through for paths. Entry.of freezes it.
class Entry {
  readonly key: string;
  readonly place: AnyPlace;
  readonly name: string;
  readonly dev: boolean;
  readonly requires: Requires;
  readonly version: SemverVersion | undefined;
  readonly skipped: Skipped | undefined;

  private constructor(key: string, json: PackageJson) {
    this.key = key;
    this.place = placeOf(key);
    this.name = typeof json.name === "string" ? json.name : this.installedName; // an npm: alias, under its real name
    this.dev = json.dev === true;
    this.requires = requiresIn(json, this.place.lists);
    const { version, skipped } = this.place.installed(json, this.name);
    this.version = version;
    this.skipped = skipped;
  }

  static of(key: string, json: PackageJson): Entry {
    return Object.freeze(new Entry(key, json));
  }

  get installedName(): string {
    return this.place.nameAt(this.key);
  }
}

// An entry installed at a version from the registry.
type Checked = Entry & { readonly version: SemverVersion };

const isChecked = (entry: Entry): entry is Checked => entry.version !== undefined;

// Every entry by key, the root first. A value that is not an object is no entry, but the root is always there.
function readEntries(packages: PackageJson): ReadonlyMap<string, Entry> {
  const { [ROOT]: root, ...rest } = packages;
  const others = Object.entries(rest).flatMap(([key, entry]) => (isRecord(entry) ? [Entry.of(key, entry)] : []));
  return new Map([Entry.of(ROOT, isRecord(root) ? root : {}), ...others].map((entry) => [entry.key, entry]));
}

// The `packages` section of a lockfile npm 7 or later wrote. Anything else, JSON or not, is a lockfile it cannot read.
function packagesOf(text: string): PackageJson {
  const lock = parseJson(text);
  if (!isRecord(lock) || !READABLE_VERSIONS.includes(lock.lockfileVersion)) {
    throw new ScanFailure(LockfileVersionFailure.of());
  }
  return isRecord(lock.packages) ? lock.packages : {};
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
class PackageTree {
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
