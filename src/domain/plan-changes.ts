import {
  type AnyChange,
  type ChangeFields,
  type ChangeItem,
  Group,
  OverrideChange,
  PackageChange,
  RefreshChange,
  type Releases,
  UpdateChange,
  type Urgency,
} from "./change.ts";
import { type ClimbCases, Climber, ClimbKind } from "./climber.ts";
import { packageKey } from "./finding.ts";
import { type Path, pathOf } from "./lockfile.ts";
import { isRefresh, type RemediationAction } from "./remediation-action.ts";
import type { SemverVersion, VersionScheme } from "./version-scheme.ts";

const NO_NAMES: readonly string[] = Object.freeze([]);

// The paths in a change covers, each the names on one way in.
type Paths = readonly Path[];

// The action a walk climbed for, its target, the way's path, and every action in the list.
type ClimbContext = {
  readonly action: RemediationAction;
  readonly to: SemverVersion;
  readonly paths: Paths;
  readonly actions: readonly RemediationAction[];
};

// One action's share of a change: the change it needs, keyed by what that change touches, and the paths in it
// the change covers. Past the cap only when its walk could not tell only because of the cap.
type Share = Omit<ChangeFields, "items"> & {
  readonly make: MakeChange;
  readonly paths: Paths;
  readonly pastCap: boolean;
};
type MakeChange = (fields: ChangeFields, scheme: VersionScheme, urgency: Urgency, pastCap: boolean) => AnyChange;

const refresh = (paths: Paths): Share => Object.freeze({ key: "refresh", make: RefreshChange.of, paths, pastCap: false });

const update = (name: string, from: SemverVersion | undefined, to: SemverVersion, paths: Paths): Share => Object.freeze({
  key: `update ${name}`,
  make: UpdateChange.of,
  name,
  ...(from && { from }),
  to,
  paths,
  pastCap: false,
});

const override = ({ name, from }: RemediationAction, to: SemverVersion, paths: Paths): Share => Object.freeze({
  key: `override ${name}`,
  make: OverrideChange.of,
  name,
  from,
  to,
  paths,
  pastCap: false,
});

// A package change: to remove or replace it, or its own update when the walk could not tell; a nested package with no
// fix under it rides along.
const packageShare = ({ name, from, to }: RemediationAction, paths: Paths, pastCap = false): Share => Object.freeze({
  key: `package ${packageKey({ name, version: from })}`,
  make: PackageChange.of,
  name,
  from,
  ...(to && { to }),
  paths,
  pastCap,
});

// The share of a change a way needs, by where its walk ended: a package change when no release of the way's direct
// dependency brings the fix and the direct dependency has no fix either, so the package rides along with it, else an
// override; the package is its own change when the walk cannot tell, marked so when only the cap stopped it.
const shareCases = ({ action, to, paths, actions }: ClimbContext): ClimbCases<Share> => ({
  [ClimbKind.Refresh]: () => refresh(paths),
  [ClimbKind.Update]: (top, target) => update(top.name, top.version, target, paths),
  [ClimbKind.None]: (top) => {
    const noFix = actions.find((other) => other.direct && other.name === top.name && !other.to);
    return noFix ? packageShare(noFix, paths) : override(action, to, paths);
  },
  [ClimbKind.Unknown]: () => packageShare(action, paths),
  [ClimbKind.PastCap]: () => packageShare(action, paths, true),
});

// What an action's shares are worked out from.
type ShareContext = {
  readonly action: RemediationAction;
  readonly to: SemverVersion;
  readonly actions: readonly RemediationAction[];
  readonly climber: Climber;
  readonly scheme: VersionScheme;
};

type ShareRule = { readonly applies: (context: ShareContext) => boolean; readonly sharesOf: (context: ShareContext) => Share[] };

// An action with a target gets the shares of the first of these that applies, else one share per way in, from what
// npm's resolution of that way can do: an update of a direct dependency, a refresh when every declared range admits
// the target, and a package change for a nested package with no way in.
const SHARE_RULES: readonly ShareRule[] = Object.freeze([
  { applies: ({ action }: ShareContext) => action.direct, sharesOf: ({ action, to }: ShareContext) => [update(action.name, action.from, to, [])] },
  { applies: ({ action, scheme }: ShareContext) => isRefresh(action, scheme), sharesOf: ({ action }: ShareContext) => [refresh(action.ways.map(pathOf))] },
  { applies: ({ action }: ShareContext) => action.ways.length === 0, sharesOf: ({ action }: ShareContext) => [packageShare(action, [])] },
]);

// One share per way in, from the walk up that way.
const climbedShares = ({ action, to, actions, climber }: ShareContext): Share[] =>
  action.ways.map((way) => climber.climb(way, to).match(shareCases({ action, to, paths: [pathOf(way)], actions })));

// The changes one action needs, in order. One with no target is its own package change.
function sharesOf(
  action: RemediationAction,
  actions: readonly RemediationAction[],
  climber: Climber,
  scheme: VersionScheme,
): Share[] {
  const { to } = action;
  if (!to) return [packageShare(action, action.ways.map(pathOf))];
  const context: ShareContext = { action, to, actions, climber, scheme };
  return (SHARE_RULES.find(({ applies }) => applies(context))?.sharesOf ?? climbedShares)(context);
}

// A change taking shape: the shares with one key, merged, each action with the paths its shares cover.
type Draft = Omit<Share, "paths"> & { readonly items: readonly ChangeItem[] };

// The draft of a share's key with the share added, as a new frozen draft: the first share's fields, the highest
// target, the paths added up per action in first-seen order, and past the cap only while every share is.
function withShare(known: Draft | undefined, { paths, ...share }: Share, action: RemediationAction, scheme: VersionScheme): Draft {
  const base: Draft = known ?? { ...share, items: [] };
  const to = higherOf(base.to, share.to, scheme);
  return Object.freeze({ ...base, ...(to && { to }), pastCap: base.pastCap && share.pastCap, items: withPaths(base.items, action, paths) });
}

// The higher of two targets; either may be missing.
const higherOf = (held: SemverVersion | undefined, given: SemverVersion | undefined, scheme: VersionScheme): SemverVersion | undefined =>
  given && (!held || scheme.compare(given, held) > 0) ? given : held;

// The items with the paths added to the action's own, or with the action added last.
function withPaths(items: readonly ChangeItem[], action: RemediationAction, paths: Paths): readonly ChangeItem[] {
  const held = items.find((item) => item.action === action);
  const added: ChangeItem = Object.freeze({ action, paths: Object.freeze([...(held?.paths ?? []), ...paths]) });
  return Object.freeze(held ? items.map((item) => (item === held ? added : item)) : [...items, added]);
}

// The change a draft makes, its items in rank order.
function changeOf(
  { make, items, pastCap, ...fields }: Draft,
  rank: (action: RemediationAction) => number,
  scheme: VersionScheme,
  urgency: Urgency,
): AnyChange {
  const ranked = [...items].sort((a, b) => rank(a.action) - rank(b.action));
  return make({ ...fields, items: Object.freeze(ranked) }, scheme, urgency, pastCap);
}

// The changes that fix the given actions, each in the rank order of its top action: for Fix first, Do now first, then
// This week; for Can wait, all of them Can wait. Changes are keyed by what they change, so updates of one direct
// dependency merge, the highest target winning. `pastCap` holds the names the registry was not asked for because of
// the cap.
export function planChanges(
  actions: readonly RemediationAction[],
  urgency: Urgency,
  releases: Releases,
  scheme: VersionScheme,
  pastCap: readonly string[] = NO_NAMES,
): AnyChange[] {
  const climber = new Climber(releases, scheme, pastCap);
  const drafts = new Map<string, Draft>();
  for (const action of actions) {
    for (const share of sharesOf(action, actions, climber, scheme)) {
      drafts.set(share.key, withShare(drafts.get(share.key), share, action, scheme));
    }
  }
  const rank = (action: RemediationAction) => actions.indexOf(action);
  const byOrder = (a: AnyChange, b: AnyChange) => CHANGE_ORDER.map((compare) => compare(a, b, rank)).find((order) => order !== 0) ?? 0;
  return [...drafts.values()].map((draft) => changeOf(draft, rank, scheme, urgency)).sort(byOrder);
}

type ChangeComparator = (a: AnyChange, b: AnyChange, rank: (action: RemediationAction) => number) => number;

// Changes are sorted by the first of these that tells them apart: Do now first, then by the rank of the top action.
const CHANGE_ORDER: readonly ChangeComparator[] = Object.freeze([
  (a: AnyChange, b: AnyChange) => Number(b.group === Group.DoNow) - Number(a.group === Group.DoNow),
  (a: AnyChange, b: AnyChange, rank: (action: RemediationAction) => number) => rank(a.top) - rank(b.top),
]);
