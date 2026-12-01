import { type Skipped, SkippedKind, skip } from "../../../domain/skipped.ts";
import type { SemverVersion } from "../../../domain/version-scheme.ts";
import { ENTRY_LISTS, type Requires, requiresIn, ROOT_LISTS } from "./dependency-lists.ts";
import { npmVersionScheme } from "./version-scheme.ts";

export const NODE_MODULES = "node_modules/";
const NO_VERSION = "(none)"; // what the log shows for an entry without a version
const GIT_PREFIXES = Object.freeze(["git+", "git:", "github:"] as const);
const REGISTRY_TARBALL = /^https?:\/\/.+\/-\/[^/]+\.tgz$/; // …/-/name-version.tgz

// An entry of `packages` as the JSON holds it: an object, its fields not yet checked.
export type PackageJson = Record<string, unknown>;

const resolvedOf = (entry: PackageJson): string | undefined =>
  typeof entry.resolved === "string" ? entry.resolved : undefined;

type SkipRule = { readonly kind: SkippedKind; readonly applies: (entry: PackageJson) => boolean };

// An entry not installed from the registry is skipped under the first rule that applies. It is judged by its shape,
// never by whether its version parses. One without `resolved` is from the registry.
const SKIP_RULES: readonly SkipRule[] = Object.freeze([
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
]);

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
export class Entry {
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
export type Checked = Entry & { readonly version: SemverVersion };

export const isChecked = (entry: Entry): entry is Checked => entry.version !== undefined;
