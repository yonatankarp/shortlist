import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { RecordingLogger } from "../../../../test/application-support.ts";
import { registryTarball, summary } from "../../../../test/lockfile-support.ts";
import { ScanFailure } from "../../../application/scan-failure.ts";
import { FailureKind } from "../../../domain/failure.ts";
import { skip, SkippedKind } from "../../../domain/skipped.ts";
import { skipReason } from "../../skip-reason.ts";
import { readPackageLock } from "./package-lock.ts";

// A lockfile as npm writes it: `packages` keyed by install path, "" being the root package.
function lock(packages: Record<string, object>, lockfileVersion = 3): string {
  return JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion, requires: true, packages });
}

function read(text: string, logger = new RecordingLogger()) {
  return readPackageLock(text, logger);
}

describe("Requirement: The lockfile is read into dependencies", () => {
  // npm writes a linked folder as a link entry with no dependencies, and the folder itself as a key outside
  // node_modules that lists them: what that folder declares counts as direct, as a workspace member's does.
  test("a lockfile v2 entry is read once, from packages only", () => {
    const text = JSON.stringify({
      lockfileVersion: 2,
      packages: { "": { dependencies: { ms: "^2.1.3" } }, "node_modules/ms": { version: "2.1.3", resolved: registryTarball("ms", "2.1.3") } },
      dependencies: { ms: { version: "2.1.3", resolved: registryTarball("ms", "2.1.3") } },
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
        "node_modules/@scope/kept": { version: "1.0.0", resolved: registryTarball("@scope/kept", "1.0.0") },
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
        "node_modules/none": { resolved: registryTarball("none", "1.0.0") },
        "node_modules/ok": { version: "1.0.0", resolved: registryTarball("ok", "1.0.0") },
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

