import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { registryTarball } from "../../../../test/lockfile-support.ts";
import { skip, SkippedKind } from "../../../domain/skipped.ts";
import { Entry, isChecked } from "./lockfile-entry.ts";

describe("Entry", () => {
  test("a package in node_modules is installed at its version, under the name its key gives, and cannot be changed", () => {
    const entry = Entry.of("node_modules/a/node_modules/@scope/b", { version: "1.2.3", dev: true, dependencies: { c: "^1.0.0" } });
    assert.deepEqual(
      { name: entry.name, version: entry.version?.value, dev: entry.dev, skipped: entry.skipped, requires: [...entry.requires] },
      { name: "@scope/b", version: "1.2.3", dev: true, skipped: undefined, requires: [["c", "^1.0.0"]] },
    );
    assert.ok(isChecked(entry));
    assert.ok(Object.isFrozen(entry));
  });

  test("an npm: alias is named by the package it installs, and installed under its key's name", () => {
    const entry = Entry.of("node_modules/my-lodash", { name: "lodash", version: "4.17.15", resolved: registryTarball("lodash", "4.17.15") });
    assert.deepEqual([entry.name, entry.installedName], ["lodash", "my-lodash"]);
  });

  test("a project folder is walked through, never checked, and requires its development dependencies too", () => {
    const folder = Entry.of("packages/app", { version: "1.0.0", devDependencies: { tool: "1" } });
    assert.deepEqual({ version: folder.version, skipped: folder.skipped, requires: [...folder.requires.keys()] }, { version: undefined, skipped: undefined, requires: ["tool"] });
    assert.ok(!isChecked(folder));
  });
});

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("an entry not installed from the registry is skipped by its shape, under the first rule that applies", () => {
    const skippedAs = (resolved: string, rest: Record<string, unknown> = {}) => Entry.of("node_modules/x", { version: "1.0.0", resolved, ...rest }).skipped;
    assert.deepEqual(skippedAs("git+ssh://example.test/x.git", { link: true }), skip(SkippedKind.Link, "x"));
    for (const resolved of ["git+ssh://example.test/x.git", "git://example.test/x.git", "github:acme/x"]) assert.deepEqual(skippedAs(resolved), skip(SkippedKind.Git, "x"), resolved);
    for (const resolved of ["file:../x", "https://example.test/downloads/x.tgz"]) assert.deepEqual(skippedAs(resolved), skip(SkippedKind.FileOrTarball, "x"), resolved);
    assert.equal(skippedAs(registryTarball("x", "1.0.0")), undefined);
    assert.equal(Entry.of("node_modules/x", { version: "1.0.0" }).skipped, undefined, "one without resolved is from the registry");
  });

  test("Scenario: Version that cannot be checked", () => {
    const odd = Entry.of("node_modules/odd", { version: "github:user/repo" });
    assert.deepEqual([odd.version, odd.skipped], [undefined, skip(SkippedKind.InvalidVersion, "odd", "github:user/repo")]);
    assert.deepEqual(Entry.of("node_modules/none", {}).skipped, skip(SkippedKind.InvalidVersion, "none", "(none)"));
  });
});
