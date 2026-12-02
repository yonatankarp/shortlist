import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "vite";

const web = join(import.meta.dirname, "..", "web");
const scenarioNames = Object.keys(JSON.parse(readFileSync(join(web, "src", "mock", "scenarios.json"), "utf8")) as object);
// The toolbar's class and its words, which only the mock module holds.
const toolbarMarks = ["mockbar", "mock-speed", "Jump to"];

// Built into a folder of its own, so web/dist, which a running server may serve, is left alone.
test("the production build holds none of the mock scenarios and no mock toolbar", async () => {
  const outDir = mkdtempSync(join(tmpdir(), "page-build-"));
  try {
    await build({ root: web, configFile: join(web, "vite.config.ts"), logLevel: "silent", build: { outDir, emptyOutDir: true } });
    const files = readdirSync(outDir, { recursive: true, encoding: "utf8" }).filter((path) => /\.(?:html|js|css)$/.test(path));
    assert.ok(files.includes("index.html") && files.some((path) => path.endsWith(".js")), "the build wrote no page");
    assert.ok(scenarioNames.length > 0);
    for (const path of files) {
      const text = readFileSync(join(outDir, path), "utf8");
      const leaked = [...scenarioNames, ...toolbarMarks].filter((name) => text.includes(name));
      assert.deepEqual(leaked, [], `${path} holds mock code`);
    }
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});
