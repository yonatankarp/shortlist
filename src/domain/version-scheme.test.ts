import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { npmVersionScheme } from "../adapters/outbound/npm/version-scheme.ts";
import { type AnyVersion, OtherVersion, SemverVersion, VersionKind } from "./version-scheme.ts";

describe("a version is a SemverVersion or an OtherVersion, like a sealed class", () => {
  test("parse answers a SemverVersion for a version, and an OtherVersion for any other text", () => {
    const version = npmVersionScheme.parse("1.2.3");
    const link = npmVersionScheme.parse("file:../lib");
    assert.ok(version instanceof SemverVersion);
    assert.equal(version.kind, VersionKind.Semver);
    assert.ok(link instanceof OtherVersion);
    assert.equal(link.kind, VersionKind.Other);
  });

  test("a version gives itself as a SemverVersion when the scheme reads it, and none for other text", () => {
    const version = npmVersionScheme.parse("1.2.3");
    assert.equal(version.semver, version);
    assert.equal(npmVersionScheme.parse("github:user/repo").semver, undefined);
  });

  test("cannot be changed", () => {
    assert.ok(Object.isFrozen(npmVersionScheme.parse("1.2.3")) && Object.isFrozen(npmVersionScheme.parse("latest")));
  });

  test("a switch over a version's kind must name every kind", () => {
    const word = (version: AnyVersion): string => {
      switch (version.kind) {
        case VersionKind.Semver:
          return version.kind;
        default: {
          // @ts-expect-error: an OtherVersion reaches the default, so it is not `never`
          const missed: never = version;
          return `no case for ${(missed as AnyVersion).kind}`;
        }
      }
    };
    assert.equal(word(npmVersionScheme.parse("latest")), "no case for other");
  });
});
