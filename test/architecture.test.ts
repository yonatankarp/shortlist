import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

// Hexagonal rule: dependencies point inward (adapters -> application -> domain).
// The inner layers stay pure: they may only import their own code, never packages or node builtins.
// A const object instead of an enum: erasableSyntaxOnly forbids enums.
const Layer = {
  Domain: "domain",
  Application: "application",
  Adapters: "adapters",
} as const;
type Layer = (typeof Layer)[keyof typeof Layer];

const LAYERS: readonly Layer[] = Object.values(Layer);

const MAY_IMPORT: Record<Layer, readonly Layer[]> = {
  [Layer.Domain]: [Layer.Domain],
  [Layer.Application]: [Layer.Application, Layer.Domain],
  [Layer.Adapters]: [Layer.Adapters, Layer.Application, Layer.Domain],
};
const PURE_LAYERS: readonly Layer[] = [Layer.Domain, Layer.Application];

type SourceFile = { path: string; source: string }; // path is relative to src/

// Captures the specifier of `import ... from "x"`, `export ... from "x"`, `import "x"`, `import("x")`
// and `/// <reference types|path|lib="x" />` (a reference directive pulls in types just like an import).
// A regex is enough because the project is ESM-only (no require()), and its one blind spot, an import
// written inside a comment or string, can only raise a false alarm; it never hides a real violation.
const IMPORT_PATTERN =
  /(?:import|export)\s[^;]*?from\s*["']([^"']+)["']|import\s*\(?\s*["']([^"']+)["']|\/\/\/\s*<reference\s+(?:types|path|lib)\s*=\s*["']([^"']+)["']/g;

function layerOf(path: string): Layer | undefined {
  const top = path.split("/")[0];
  return LAYERS.find((layer) => layer === top);
}

function importsOf(source: string): string[] {
  return [...source.matchAll(IMPORT_PATTERN)].map((match) => (match[1] ?? match[2] ?? match[3]) as string);
}

function findViolations(files: SourceFile[]): string[] {
  return files.flatMap(({ path, source }) => {
    const layer = layerOf(path);
    return layer ? importsOf(source).flatMap((specifier) => violationOf(path, layer, specifier) ?? []) : [];
  });
}

// What is wrong with one import of a file in `layer`, if anything.
function violationOf(path: string, layer: Layer, specifier: string): string | undefined {
  if (!specifier.startsWith(".")) {
    return PURE_LAYERS.includes(layer) ? `${path} imports external "${specifier}"` : undefined;
  }
  const targetLayer = layerOf(join(dirname(path), specifier));
  if (targetLayer && MAY_IMPORT[layer].includes(targetLayer)) return undefined;
  return `${path} imports "${specifier}" (${targetLayer ?? "outside the layers"})`;
}

function readSources(root: string): SourceFile[] {
  return globSync("**/*.{ts,tsx}", { cwd: root, exclude: ["**/*.test.ts", "**/*.test.tsx"] }).map((path) => ({
    path,
    source: readFileSync(join(root, path), "utf8"),
  }));
}

describe("layer dependency rules", () => {
  test("domain must not import application or adapters", () => {
    const files = [
      { path: `${Layer.Domain}/scan.ts`, source: `import { x } from "../${Layer.Application}/run-scan.ts";` },
      { path: `${Layer.Domain}/report.ts`, source: `import type { y } from "../${Layer.Adapters}/osv/client.ts";` },
    ];
    assert.equal(findViolations(files).length, 2);
  });

  test("application must not import adapters", () => {
    const files = [
      { path: `${Layer.Application}/run-scan.ts`, source: `import { db } from "../${Layer.Adapters}/sqlite/store.ts";` },
    ];
    assert.equal(findViolations(files).length, 1);
  });

  test("inner layers must not import packages or node builtins", () => {
    const files = [
      { path: `${Layer.Domain}/scan.ts`, source: `import { z } from "zod";` },
      { path: `${Layer.Application}/run-scan.ts`, source: `import { readFile } from "node:fs/promises";` },
    ];
    assert.equal(findViolations(files).length, 2);
  });

  test("inner layers must not use reference directives", () => {
    const files = [
      { path: `${Layer.Domain}/scan.ts`, source: `/// <reference types="node" />\nexport const x = 1;` },
      { path: `${Layer.Application}/run-scan.ts`, source: `/// <reference path="../${Layer.Adapters}/globals.d.ts" />` },
    ];
    assert.equal(findViolations(files).length, 2);
  });

  test("nothing in the layers may import the composition root", () => {
    const files = [{ path: `${Layer.Adapters}/http/routes.ts`, source: `import { app } from "../../main.ts";` }];
    assert.equal(findViolations(files).length, 1);
  });

  test("inward imports are allowed", () => {
    const files = [
      { path: `${Layer.Domain}/scan.ts`, source: `import { RepoRef } from "./repo-ref.ts";` },
      { path: `${Layer.Application}/run-scan.ts`, source: `import { Scan } from "../${Layer.Domain}/scan.ts";` },
      {
        path: `${Layer.Adapters}/http/routes.ts`,
        source: `import Fastify from "fastify";\nimport { StartScan } from "../../${Layer.Application}/start-scan.ts";`,
      },
    ];
    assert.deepEqual(findViolations(files), []);
  });

  test("the source tree follows the rules", () => {
    const files = readSources(join(import.meta.dirname, "..", "src"));
    // Without this, a renamed or empty src/ would make the check pass without checking anything.
    assert.ok(files.length > 0, "found no source files under src/");
    assert.deepEqual(findViolations(files), []);
  });
});
