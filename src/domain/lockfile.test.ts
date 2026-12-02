import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { v } from "../../test/domain-support.ts";
import { comparePaths, Dependency, InstalledVersion, Listing, LockfileContents, packageKey, pathOf, type Way } from "./lockfile.ts";

const dependency = (name: string, version: string, dev = false): Dependency =>
  Dependency.of({ name, version: v(version), direct: true, dev, ways: [], wanted: [] });

const wayThrough = (...names: string[]): Way => names.map((name) => ({ name, version: v("1.0.0"), range: undefined }));

const listing = (direct: boolean, dev: boolean, wanted: string[] = []): Listing => Listing.of({ direct, dev, wanted });

const qs = (listings: Listing[], ways: Way[] = []): Dependency => InstalledVersion.of({ name: "qs", version: v("6.5.2"), listings, ways }).dependency;

describe("packageKey", () => {
  test("names an installed package version as name@version, the same for each listing of it", () => {
    assert.equal(packageKey(dependency("ms", "2.1.3")), "ms@2.1.3");
    assert.equal(packageKey({ name: "@scope/pkg", version: v("1.0.0-beta.1") }), "@scope/pkg@1.0.0-beta.1");
    assert.equal(packageKey(dependency("ms", "2.1.3", true)), packageKey(dependency("ms", "2.1.3")));
  });
});

describe("LockfileContents", () => {
  test("packages checked counts each name and version once", () => {
    const contents = LockfileContents.of({ dependencies: [dependency("ms", "2.1.3", true), dependency("ms", "2.1.3"), dependency("ms", "2.0.0")], skipped: [] });
    assert.equal(contents.packagesChecked, 2);
  });
});

describe("InstalledVersion", () => {
  test("cannot be changed, nor its listings", () => {
    const installed = InstalledVersion.of({ name: "qs", version: v("6.5.2"), listings: [listing(false, false, ["^6.0.0"])], ways: [] });
    assert.ok([installed, installed.listings, installed.listings[0], installed.listings[0]?.wanted, installed.dependency].every(Object.isFrozen));
  });
});

describe("Dependency", () => {
  test("cannot be changed, nor its ways and ranges, nor through the lists it was given", () => {
    const ways = [[...wayThrough("express", "qs")]];
    const wanted = ["^6.0.0"];
    const qs = Dependency.of({ name: "qs", version: v("6.5.2"), direct: false, dev: false, ways, wanted });
    ways[0]?.push({ name: "changed", version: v("1.0.0"), range: undefined });
    ways.push([...wayThrough("changed")]);
    wanted.push("changed");
    assert.deepEqual({ path: qs.path, otherWays: qs.otherWays, wanted: qs.wanted }, { path: ["express", "qs"], otherWays: 0, wanted: ["^6.0.0"] });
    assert.ok([qs, qs.ways, qs.ways[0], qs.wanted, qs.path].every(Object.isFrozen));
  });
});

describe("Requirement: The lockfile is read into dependencies", () => {
  test("the listings of an installed version merge: direct when any is, development only when every one is, with each declared range once", () => {
    const merged = qs([listing(false, true, ["^6.0.0"]), listing(true, false, ["^6.0.0", "6.5.2"])]);
    assert.deepEqual({ direct: merged.direct, dev: merged.dev, wanted: merged.wanted }, { direct: true, dev: false, wanted: ["^6.0.0", "6.5.2"] });
    assert.equal(qs([listing(false, true), listing(false, true)]).dev, true);
  });
});

describe("Requirement: An indirect package shows how it got in", () => {
  test("the Path is the shortest way in, a tie in length goes to the first by name, and the others count as other ways", () => {
    const ways = [wayThrough("a", "deep", "qs"), wayThrough("z", "qs"), wayThrough("y", "qs")];
    const indirect = qs([listing(false, false)], ways);
    assert.deepEqual({ path: indirect.path, otherWays: indirect.otherWays, ways: indirect.ways }, { path: ["y", "qs"], otherWays: 2, ways });
  });

  test("paths are ordered as ways are: the shorter first, then on a tie the first by name", () => {
    const paths = [["a", "deep", "qs"], ["z", "qs"], ["y", "qs"], ["y", "qs"]];
    assert.deepEqual(paths.toSorted(comparePaths), [["y", "qs"], ["y", "qs"], ["z", "qs"], ["a", "deep", "qs"]]);
    assert.deepEqual(pathOf(wayThrough("express", "body-parser", "qs")), ["express", "body-parser", "qs"]);
  });

  test("Scenario: Direct dependency", () => {
    const direct = qs([listing(true, false)], [wayThrough("qs")]);
    assert.deepEqual({ path: direct.path, otherWays: direct.otherWays, ways: direct.ways }, { path: [], otherWays: 0, ways: [] });
  });
});
