import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { RecordingLogger } from "../../../../test/application-support.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { FailureKind } from "../../../domain/failure.ts";
import type { Dependency } from "../../../domain/lockfile.ts";
import { skip, SkippedKind } from "../../../domain/skipped.ts";
import { skipReason } from "../../skip-reason.ts";
import { readPackageLock } from "./package-lock.ts";

// A lockfile as npm writes it: `packages` keyed by install path, "" being the root package.
function lock(packages: Record<string, object>, lockfileVersion = 3): string {
  return JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion, requires: true, packages });
}

const registry = (name: string, version: string) => `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz`;

function read(text: string, logger = new RecordingLogger()) {
  return readPackageLock(text, logger);
}

function summary(dependencies: readonly Dependency[]) {
  return dependencies.map(({ name, version, direct, dev }) => ({ name, version: version.value, direct, dev }));
}

function pathOf(dependencies: readonly Dependency[], name: string) {
  const found = dependencies.find((dependency) => dependency.name === name);
  assert.ok(found, name);
  return { path: found.path.join(" → "), otherWays: found.otherWays };
}

describe("Requirement: The lockfile is read into dependencies", () => {
  test("Scenario: Direct and development only", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { express: "^4.18.2" }, devDependencies: { vitest: "^3.0.0" } },
        "node_modules/express": { version: "4.18.2" },
        "node_modules/vitest": { version: "3.0.0", dev: true },
      }),
    );
    assert.deepEqual(summary(dependencies), [
      { name: "express", version: "4.18.2", direct: true, dev: false },
      { name: "vitest", version: "3.0.0", direct: true, dev: true },
    ]);
  });

  test("Scenario: Workspace member", () => {
    const { dependencies } = read(
      lock({
        "": { workspaces: ["packages/app"] },
        "node_modules/app": { resolved: "packages/app", link: true },
        "packages/app": { version: "1.0.0", dependencies: { express: "4" } },
        "node_modules/express": { version: "4.0.0", dependencies: { qs: "6" } },
        "node_modules/qs": { version: "6.0.0" },
      }),
    );
    assert.deepEqual(summary(dependencies), [
      { name: "express", version: "4.0.0", direct: true, dev: false },
      { name: "qs", version: "6.0.0", direct: false, dev: false },
    ]);
    assert.deepEqual(pathOf(dependencies, "qs"), { path: "express → qs", otherWays: 0 });
  });

  // npm writes a linked folder as a link entry with no dependencies, and the folder itself as a key outside
  // node_modules that lists them: what that folder declares counts as direct, as a workspace member's does.
  test("Scenario: Linked local folder", () => {
    const { dependencies, skipped } = read(
      lock({
        "": { dependencies: { lib: "file:../lib" } },
        "../lib": { version: "1.0.0", dependencies: { lodash: "4" } },
        "node_modules/lib": { resolved: "../lib", link: true },
        "node_modules/lodash": { version: "4.17.15", dependencies: { ms: "2" } },
        "node_modules/ms": { version: "2.1.3" },
      }),
    );
    assert.deepEqual(skipped, [skip(SkippedKind.Link, "lib")]);
    assert.deepEqual(summary(dependencies), [
      { name: "lodash", version: "4.17.15", direct: true, dev: false },
      { name: "ms", version: "2.1.3", direct: false, dev: false },
    ]);
    assert.deepEqual(pathOf(dependencies, "ms"), { path: "lodash → ms", otherWays: 0 });
  });

  test("Scenario: Through a skipped entry", () => {
    const { dependencies, skipped } = read(
      lock({
        "": { dependencies: { foo: "github:u/foo" } },
        "node_modules/foo": { version: "1.0.0", resolved: "git+ssh://git@github.com/u/foo.git#abc", dependencies: { lodash: "4" } },
        "node_modules/lodash": { version: "4.17.15" },
      }),
    );
    assert.deepEqual(skipped, [skip(SkippedKind.Git, "foo")]);
    assert.deepEqual(summary(dependencies), [{ name: "lodash", version: "4.17.15", direct: false, dev: false }]);
    assert.deepEqual(pathOf(dependencies, "lodash"), { path: "foo → lodash", otherWays: 0 });
  });

  test("every root dependency field makes an entry direct", () => {
    const { dependencies } = read(
      lock({
        "": { optionalDependencies: { a: "1" }, peerDependencies: { b: "1" } },
        "node_modules/a": { version: "1.0.0" },
        "node_modules/b": { version: "1.0.0" },
      }),
    );
    assert.deepEqual(
      dependencies.map(({ direct }) => direct),
      [true, true],
    );
  });

  test("an npm: alias is read under its real name", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { "my-lodash": "npm:lodash@4.17.15" } },
        "node_modules/my-lodash": { name: "lodash", version: "4.17.15", resolved: registry("lodash", "4.17.15") },
      }),
    );
    assert.deepEqual(summary(dependencies), [{ name: "lodash", version: "4.17.15", direct: true, dev: false }]);
  });

  test("an entry marked devOptional is not development only", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { fsevents: "^2.3.3" } },
        "node_modules/fsevents": { version: "2.3.3", resolved: registry("fsevents", "2.3.3"), devOptional: true },
      }),
    );
    assert.deepEqual(summary(dependencies), [{ name: "fsevents", version: "2.3.3", direct: true, dev: false }]);
  });

  test("a lockfile v2 entry is read once, from packages only", () => {
    const text = JSON.stringify({
      lockfileVersion: 2,
      packages: { "": { dependencies: { ms: "^2.1.3" } }, "node_modules/ms": { version: "2.1.3", resolved: registry("ms", "2.1.3") } },
      dependencies: { ms: { version: "2.1.3", resolved: registry("ms", "2.1.3") } },
    });
    assert.deepEqual(summary(read(text).dependencies), [{ name: "ms", version: "2.1.3", direct: true, dev: false }]);
  });

  test("a lockfile that is not version 2 or 3, or not JSON, cannot be read", () => {
    const v1 = JSON.stringify({ lockfileVersion: 1, dependencies: { ms: { version: "2.1.3" } } });
    for (const text of [v1, "{ not json", "null", JSON.stringify({ packages: {} })]) {
      assert.throws(
        () => read(text),
        (error) => error instanceof ScanFailure && error.failure.kind === FailureKind.LockfileVersion,
        text,
      );
    }
  });
});

describe("Requirement: An indirect package shows how it got in", () => {
  test("Scenario: Two levels deep, three ways in", () => {
    const { dependencies } = read(
      lock({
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
      }),
    );
    assert.deepEqual(pathOf(dependencies, "qs"), { path: "express → body-parser → qs", otherWays: 2 });
    assert.deepEqual(pathOf(dependencies, "body-parser"), { path: "express → body-parser", otherWays: 0 });
  });

  test("Scenario: Listed at two lockfile keys", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { a: "1", c: "1" } },
        "node_modules/a": { version: "1.0.0", dependencies: { b: "1" } },
        "node_modules/a/node_modules/b": { version: "1.0.0", dependencies: { qs: "6" } },
        "node_modules/a/node_modules/b/node_modules/qs": { version: "6.5.2" },
        "node_modules/c": { version: "1.0.0", dependencies: { qs: "6" } },
        "node_modules/c/node_modules/qs": { version: "6.5.2" },
      }),
    );
    assert.equal(dependencies.filter(({ name }) => name === "qs").length, 1);
    assert.deepEqual(pathOf(dependencies, "qs"), { path: "c → qs", otherWays: 1 });
  });

  test("a hoisted chain resolves each name from the top", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { a: "1" } },
        "node_modules/a": { version: "1.0.0", dependencies: { b: "1" } },
        "node_modules/b": { version: "1.0.0", optionalDependencies: { c: "1" } },
        "node_modules/c": { version: "1.0.0", peerDependencies: { d: "1" } },
        "node_modules/d": { version: "1.0.0" },
      }),
    );
    assert.equal(pathOf(dependencies, "d").path, "a → b → c → d");
  });

  test("a nested copy shadows the hoisted one for the package that holds it", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { a: "1", ms: "2" } },
        "node_modules/a": { version: "1.0.0", dependencies: { ms: "1" } },
        "node_modules/a/node_modules/ms": { version: "1.0.0" },
        "node_modules/ms": { version: "2.0.0" },
      }),
    );
    const nested = dependencies.find(({ name, version }) => name === "ms" && version.value === "1.0.0");
    assert.deepEqual({ direct: nested?.direct, path: nested?.path }, { direct: false, path: ["a", "ms"] });
    const hoisted = dependencies.find(({ name, version }) => name === "ms" && version.value === "2.0.0");
    assert.deepEqual({ direct: hoisted?.direct, path: hoisted?.path }, { direct: true, path: [] });
  });

  test("on a tie across lockfile keys, the Path is the first by name, whatever the lockfile order", () => {
    const tied = read(
      lock({
        "": { dependencies: { b: "1", z: "1", qs: "1" } },
        "node_modules/qs": { version: "1.0.0" },
        "node_modules/a": { version: "1.0.0", dependencies: { qs: "6" } },
        "node_modules/a/node_modules/qs": { version: "6.5.2" },
        "node_modules/b": { version: "1.0.0", dependencies: { c: "1" } },
        "node_modules/c": { version: "1.0.0", dependencies: { qs: "6" } },
        "node_modules/c/node_modules/qs": { version: "6.5.2" },
        "node_modules/z": { version: "1.0.0", dependencies: { a: "1" } },
      }),
    ).dependencies.find(({ name, version }) => name === "qs" && version.value === "6.5.2");
    assert.equal(tied?.path.join(" → "), "b → c → qs");
  });
});

describe("Requirement: Whatever is skipped is logged and explained", () => {
  test("entries not installed from the registry are skipped with their reasons, not read", () => {
    const logger = new RecordingLogger();
    const { dependencies, skipped } = read(
      lock({
        "": {},
        "node_modules/linked": { resolved: "../linked", link: true },
        "node_modules/from-git": { version: "1.0.0", resolved: "git+ssh://git@github.com/acme/from-git.git#abc123" },
        "node_modules/from-git-short": { version: "1.0.0", resolved: "github:acme/from-git-short#abc123" },
        "node_modules/from-git-plain": { version: "1.0.0", resolved: "git://github.com/acme/from-git-plain.git" },
        "node_modules/from-file": { version: "1.0.0", resolved: "file:../from-file" },
        "node_modules/from-tarball": { version: "1.0.0", resolved: "https://example.test/downloads/from-tarball.tgz" },
        "node_modules/@scope/kept": { version: "1.0.0", resolved: registry("@scope/kept", "1.0.0") },
        "node_modules/no-resolved": { version: "1.0.0" },
      }),
      logger,
    );
    assert.deepEqual(skipped, [
      skip(SkippedKind.Link, "linked"),
      skip(SkippedKind.Git, "from-git"),
      skip(SkippedKind.Git, "from-git-short"),
      skip(SkippedKind.Git, "from-git-plain"),
      skip(SkippedKind.FileOrTarball, "from-file"),
      skip(SkippedKind.FileOrTarball, "from-tarball"),
    ]);
    assert.deepEqual(
      dependencies.map(({ name }) => name),
      ["@scope/kept", "no-resolved"],
    );
    assert.equal(logger.warnings.length, 6);
    assert.match(logger.warnings[1] ?? "", /from-git/);
  });

  test("Scenario: Version that cannot be checked", () => {
    const logger = new RecordingLogger();
    const { dependencies, skipped } = read(
      lock({
        "": {},
        "node_modules/odd": { version: "github:user/repo" },
        "node_modules/none": { resolved: registry("none", "1.0.0") },
        "node_modules/ok": { version: "1.0.0", resolved: registry("ok", "1.0.0") },
      }),
      logger,
    );
    assert.deepEqual(
      dependencies.map(({ name }) => name),
      ["ok"],
    );
    assert.deepEqual(skipped[0], skip(SkippedKind.InvalidVersion, "odd", "github:user/repo"));
    assert.equal(skipped[0] && skipReason(skipped[0]), "version `github:user/repo` isn't a version number we can check");
    assert.equal(skipped.length, 2);
    assert.equal(logger.warnings.length, 2);
    assert.match(logger.warnings[0] ?? "", /odd/);
    assert.match(logger.warnings[1] ?? "", /none/);
  });
});

describe("Requirement: A log line holds no control characters from outside", () => {
  test("Scenario: Forged log line", () => {
    const logger = new RecordingLogger();
    read(lock({ "": {}, "node_modules/evil": { name: "evil\u001b[2J\nFAKE", version: "1.0\u001b]0;x\u0007\r\nINFO forged" } }), logger);
    assert.equal(logger.warnings.length, 1);
    assert.doesNotMatch(logger.warnings[0] ?? "", /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
    assert.match(logger.warnings[0] ?? "", /evil\[2JFAKE/);
  });
});

// Each way as "name@version range" hops, a hop without a version as "name@-".
function waysOf(dependencies: readonly Dependency[], name: string) {
  const found = dependencies.find((dependency) => dependency.name === name);
  assert.ok(found, name);
  return { ways: found.ways.map((way) => way.map((hop) => `${hop.name}@${hop.version?.value ?? "-"} ${hop.range}`)), wanted: [...found.wanted].sort() };
}

describe("Requirement: The lockfile keeps ways and declared ranges", () => {
  test("Scenario: Two ways in", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { express: "^4.16.0", superagent: "^3.8.0" } },
        "node_modules/express": { version: "4.16.4", dependencies: { "body-parser": "1.18.3" } },
        "node_modules/body-parser": { version: "1.18.3", dependencies: { qs: "6.5.2" } },
        "node_modules/superagent": { version: "3.8.3", dependencies: { qs: "^6.5.1" } },
        "node_modules/qs": { version: "6.5.2" },
      }),
    );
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
    const { dependencies } = read(
      lock({
        "": { workspaces: ["packages/app"] },
        "node_modules/app": { resolved: "packages/app", link: true },
        "packages/app": { version: "1.0.0", dependencies: { express: "~4.0.0" } },
        "node_modules/express": { version: "4.0.0", optionalDependencies: { qs: "6" } },
        "node_modules/qs": { version: "6.0.0" },
      }),
    );
    assert.deepEqual(waysOf(dependencies, "qs"), { ways: [["express@4.0.0 ~4.0.0", "qs@6.0.0 6"]], wanted: ["6"] });
  });

  test("a way through a skipped entry has a hop without a version", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { foo: "github:u/foo" } },
        "node_modules/foo": { version: "1.0.0", resolved: "git+ssh://git@github.com/u/foo.git#abc", dependencies: { lodash: "4" } },
        "node_modules/lodash": { version: "4.17.15" },
      }),
    );
    assert.deepEqual(waysOf(dependencies, "lodash"), { ways: [["foo@- github:u/foo", "lodash@4.17.15 4"]], wanted: ["4"] });
  });

  test("the declared ranges cover every key of a name and version, and one way per direct dependency is its shortest", () => {
    const { dependencies } = read(
      lock({
        "": { dependencies: { a: "1", c: "1" } },
        "node_modules/a": { version: "1.0.0", dependencies: { b: "1", qs: "~6.5.0" } },
        "node_modules/b": { version: "1.0.0", dependencies: { qs: "6.5.2" } },
        "node_modules/b/node_modules/qs": { version: "6.5.2" },
        "node_modules/c": { version: "1.0.0", dependencies: { qs: "^6.0.0" } },
        "node_modules/qs": { version: "6.5.2" },
      }),
    );
    assert.deepEqual(waysOf(dependencies, "qs"), {
      ways: [
        ["a@1.0.0 1", "qs@6.5.2 ~6.5.0"],
        ["c@1.0.0 1", "qs@6.5.2 ^6.0.0"],
      ],
      wanted: ["6.5.2", "^6.0.0", "~6.5.0"],
    });
  });

  test("a direct dependency's own range is declared, and its ways are empty", () => {
    const { dependencies } = read(lock({ "": { dependencies: { qs: "^6.5.0" } }, "node_modules/qs": { version: "6.5.2" } }));
    assert.deepEqual(waysOf(dependencies, "qs"), { ways: [], wanted: ["^6.5.0"] });
  });
});
