import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { registryTarball, summary } from "../../../../test/lockfile-support.ts";
import type { Dependency } from "../../../domain/lockfile.ts";
import { skip, SkippedKind } from "../../../domain/skipped.ts";
import { PackageTree } from "./package-tree.ts";

// The dependency of that name; a test that names one that is not there fails.
function named(dependencies: readonly Dependency[], name: string): Dependency {
  const found = dependencies.find((dependency) => dependency.name === name);
  assert.ok(found, name);
  return found;
}

// A dependency's Path, joined, and how many other direct dependencies it also comes in through.
type ShownPath = { readonly path: string; readonly otherWays: number };

function pathOf(dependencies: readonly Dependency[], name: string): ShownPath {
  const found = named(dependencies, name);
  return { path: found.path.join(" → "), otherWays: found.otherWays };
}

// A dependency's ways and its declared ranges, sorted.
type WaysAndWanted = { readonly ways: readonly string[][]; readonly wanted: readonly string[] };

// Each way as "name@version range" hops, a hop without a version as "name@-".
function waysOf(dependencies: readonly Dependency[], name: string): WaysAndWanted {
  const found = named(dependencies, name);
  return { ways: found.ways.map((way) => way.map((hop) => `${hop.name}@${hop.version?.value ?? "-"} ${hop.range}`)), wanted: [...found.wanted].sort() };
}

describe("Requirement: The lockfile is read into dependencies", () => {
  test("Scenario: Direct and development only", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { express: "^4.18.2" }, devDependencies: { vitest: "^3.0.0" } },
      "node_modules/express": { version: "4.18.2" },
      "node_modules/vitest": { version: "3.0.0", dev: true },
    });
    assert.deepEqual(summary(dependencies), [
      { name: "express", version: "4.18.2", direct: true, dev: false },
      { name: "vitest", version: "3.0.0", direct: true, dev: true },
    ]);
  });

  test("Scenario: Workspace member", () => {
    const { dependencies } = PackageTree.of({
      "": { workspaces: ["packages/app"] },
      "node_modules/app": { resolved: "packages/app", link: true },
      "packages/app": { version: "1.0.0", dependencies: { express: "4" } },
      "node_modules/express": { version: "4.0.0", dependencies: { qs: "6" } },
      "node_modules/qs": { version: "6.0.0" },
    });
    assert.deepEqual(summary(dependencies), [
      { name: "express", version: "4.0.0", direct: true, dev: false },
      { name: "qs", version: "6.0.0", direct: false, dev: false },
    ]);
    assert.deepEqual(pathOf(dependencies, "qs"), { path: "express → qs", otherWays: 0 });
  });

  test("Scenario: Linked local folder", () => {
    const { dependencies, skipped } = PackageTree.of({
      "": { dependencies: { lib: "file:../lib" } },
      "../lib": { version: "1.0.0", dependencies: { lodash: "4" } },
      "node_modules/lib": { resolved: "../lib", link: true },
      "node_modules/lodash": { version: "4.17.15", dependencies: { ms: "2" } },
      "node_modules/ms": { version: "2.1.3" },
    });
    assert.deepEqual(skipped, [skip(SkippedKind.Link, "lib")]);
    assert.deepEqual(summary(dependencies), [
      { name: "lodash", version: "4.17.15", direct: true, dev: false },
      { name: "ms", version: "2.1.3", direct: false, dev: false },
    ]);
    assert.deepEqual(pathOf(dependencies, "ms"), { path: "lodash → ms", otherWays: 0 });
  });

  test("Scenario: Through a skipped entry", () => {
    const { dependencies, skipped } = PackageTree.of({
      "": { dependencies: { foo: "github:u/foo" } },
      "node_modules/foo": { version: "1.0.0", resolved: "git+ssh://git@github.com/u/foo.git#abc", dependencies: { lodash: "4" } },
      "node_modules/lodash": { version: "4.17.15" },
    });
    assert.deepEqual(skipped, [skip(SkippedKind.Git, "foo")]);
    assert.deepEqual(summary(dependencies), [{ name: "lodash", version: "4.17.15", direct: false, dev: false }]);
    assert.deepEqual(pathOf(dependencies, "lodash"), { path: "foo → lodash", otherWays: 0 });
  });

  test("every root dependency field makes an entry direct", () => {
    const { dependencies } = PackageTree.of({
      "": { optionalDependencies: { a: "1" }, peerDependencies: { b: "1" } },
      "node_modules/a": { version: "1.0.0" },
      "node_modules/b": { version: "1.0.0" },
    });
    assert.deepEqual(
      dependencies.map(({ direct }) => direct),
      [true, true],
    );
  });

  test("an npm: alias is read under its real name", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { "my-lodash": "npm:lodash@4.17.15" } },
      "node_modules/my-lodash": { name: "lodash", version: "4.17.15", resolved: registryTarball("lodash", "4.17.15") },
    });
    assert.deepEqual(summary(dependencies), [{ name: "lodash", version: "4.17.15", direct: true, dev: false }]);
  });

  test("an entry marked devOptional is not development only", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { fsevents: "^2.3.3" } },
      "node_modules/fsevents": { version: "2.3.3", resolved: registryTarball("fsevents", "2.3.3"), devOptional: true },
    });
    assert.deepEqual(summary(dependencies), [{ name: "fsevents", version: "2.3.3", direct: true, dev: false }]);
  });
});

describe("Requirement: An indirect package shows how it got in", () => {
  test("Scenario: Two levels deep, three ways in", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { express: "4", request: "2", superagent: "8" } },
      "node_modules/express": { version: "4.18.2", dependencies: { "body-parser": "1" } },
      "node_modules/body-parser": { version: "1.20.1", dependencies: { qs: "6" } },
      "node_modules/request": { version: "2.88.2", dependencies: { "form-data": "2" } },
      "node_modules/form-data": { version: "2.3.3", dependencies: { "tough-cookie": "2" } },
      "node_modules/tough-cookie": { version: "2.5.0", dependencies: { qs: "6" } },
      "node_modules/superagent": { version: "8.0.0", dependencies: { formidable: "2" } },
      "node_modules/formidable": { version: "2.1.2", dependencies: { "hexoid": "1" } },
      "node_modules/hexoid": { version: "1.0.0", dependencies: { qs: "6" } },
      "node_modules/qs": { version: "6.11.0" },
    });
    assert.deepEqual(pathOf(dependencies, "qs"), { path: "express → body-parser → qs", otherWays: 2 });
    assert.deepEqual(pathOf(dependencies, "body-parser"), { path: "express → body-parser", otherWays: 0 });
  });

  test("Scenario: Listed at two lockfile keys", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { a: "1", c: "1" } },
      "node_modules/a": { version: "1.0.0", dependencies: { b: "1" } },
      "node_modules/a/node_modules/b": { version: "1.0.0", dependencies: { qs: "6" } },
      "node_modules/a/node_modules/b/node_modules/qs": { version: "6.5.2" },
      "node_modules/c": { version: "1.0.0", dependencies: { qs: "6" } },
      "node_modules/c/node_modules/qs": { version: "6.5.2" },
    });
    assert.equal(dependencies.filter(({ name }) => name === "qs").length, 1);
    assert.deepEqual(pathOf(dependencies, "qs"), { path: "c → qs", otherWays: 1 });
  });

  test("a hoisted chain resolves each name from the top", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { a: "1" } },
      "node_modules/a": { version: "1.0.0", dependencies: { b: "1" } },
      "node_modules/b": { version: "1.0.0", optionalDependencies: { c: "1" } },
      "node_modules/c": { version: "1.0.0", peerDependencies: { d: "1" } },
      "node_modules/d": { version: "1.0.0" },
    });
    assert.equal(pathOf(dependencies, "d").path, "a → b → c → d");
  });

  test("a nested copy shadows the hoisted one for the package that holds it", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { a: "1", ms: "2" } },
      "node_modules/a": { version: "1.0.0", dependencies: { ms: "1" } },
      "node_modules/a/node_modules/ms": { version: "1.0.0" },
      "node_modules/ms": { version: "2.0.0" },
    });
    const nested = dependencies.find(({ name, version }) => name === "ms" && version.value === "1.0.0");
    assert.deepEqual({ direct: nested?.direct, path: nested?.path }, { direct: false, path: ["a", "ms"] });
    const hoisted = dependencies.find(({ name, version }) => name === "ms" && version.value === "2.0.0");
    assert.deepEqual({ direct: hoisted?.direct, path: hoisted?.path }, { direct: true, path: [] });
  });

  test("on a tie across lockfile keys, the Path is the first by name, whatever the lockfile order", () => {
    const tied = PackageTree.of({
      "": { dependencies: { b: "1", z: "1", qs: "1" } },
      "node_modules/qs": { version: "1.0.0" },
      "node_modules/a": { version: "1.0.0", dependencies: { qs: "6" } },
      "node_modules/a/node_modules/qs": { version: "6.5.2" },
      "node_modules/b": { version: "1.0.0", dependencies: { c: "1" } },
      "node_modules/c": { version: "1.0.0", dependencies: { qs: "6" } },
      "node_modules/c/node_modules/qs": { version: "6.5.2" },
      "node_modules/z": { version: "1.0.0", dependencies: { a: "1" } },
    }).dependencies.find(({ name, version }) => name === "qs" && version.value === "6.5.2");
    assert.equal(tied?.path.join(" → "), "b → c → qs");
  });
});

describe("Requirement: The lockfile keeps ways and declared ranges", () => {
  test("Scenario: Two ways in", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { express: "^4.16.0", superagent: "^3.8.0" } },
      "node_modules/express": { version: "4.16.4", dependencies: { "body-parser": "1.18.3" } },
      "node_modules/body-parser": { version: "1.18.3", dependencies: { qs: "6.5.2" } },
      "node_modules/superagent": { version: "3.8.3", dependencies: { qs: "^6.5.1" } },
      "node_modules/qs": { version: "6.5.2" },
    });
    assert.deepEqual(waysOf(dependencies, "qs"), {
      ways: [
        ["express@4.16.4 ^4.16.0", "body-parser@1.18.3 1.18.3", "qs@6.5.2 6.5.2"],
        ["superagent@3.8.3 ^3.8.0", "qs@6.5.2 ^6.5.1"],
      ],
      wanted: ["6.5.2", "^6.5.1"],
    });
    assert.deepEqual(pathOf(dependencies, "qs"), { path: "superagent → qs", otherWays: 1 });
  });

  test("a workspace member's ranges start its ways", () => {
    const { dependencies } = PackageTree.of({
      "": { workspaces: ["packages/app"] },
      "node_modules/app": { resolved: "packages/app", link: true },
      "packages/app": { version: "1.0.0", dependencies: { express: "~4.0.0" } },
      "node_modules/express": { version: "4.0.0", optionalDependencies: { qs: "6" } },
      "node_modules/qs": { version: "6.0.0" },
    });
    assert.deepEqual(waysOf(dependencies, "qs"), { ways: [["express@4.0.0 ~4.0.0", "qs@6.0.0 6"]], wanted: ["6"] });
  });

  test("a way through a skipped entry has a hop without a version", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { foo: "github:u/foo" } },
      "node_modules/foo": { version: "1.0.0", resolved: "git+ssh://git@github.com/u/foo.git#abc", dependencies: { lodash: "4" } },
      "node_modules/lodash": { version: "4.17.15" },
    });
    assert.deepEqual(waysOf(dependencies, "lodash"), { ways: [["foo@- github:u/foo", "lodash@4.17.15 4"]], wanted: ["4"] });
  });

  test("the declared ranges cover every key of a name and version, and one way per direct dependency is its shortest", () => {
    const { dependencies } = PackageTree.of({
      "": { dependencies: { a: "1", c: "1" } },
      "node_modules/a": { version: "1.0.0", dependencies: { b: "1", qs: "~6.5.0" } },
      "node_modules/b": { version: "1.0.0", dependencies: { qs: "6.5.2" } },
      "node_modules/b/node_modules/qs": { version: "6.5.2" },
      "node_modules/c": { version: "1.0.0", dependencies: { qs: "^6.0.0" } },
      "node_modules/qs": { version: "6.5.2" },
    });
    assert.deepEqual(waysOf(dependencies, "qs"), {
      ways: [
        ["a@1.0.0 1", "qs@6.5.2 ~6.5.0"],
        ["c@1.0.0 1", "qs@6.5.2 ^6.0.0"],
      ],
      wanted: ["6.5.2", "^6.0.0", "~6.5.0"],
    });
  });

  test("a direct dependency's own range is declared, and its ways are empty", () => {
    const { dependencies } = PackageTree.of({ "": { dependencies: { qs: "^6.5.0" } }, "node_modules/qs": { version: "6.5.2" } });
    assert.deepEqual(waysOf(dependencies, "qs"), { ways: [], wanted: ["^6.5.0"] });
  });
});
