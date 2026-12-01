import { existsSync, readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, sep } from "node:path";

export type BuiltFile = { readonly body: Buffer; readonly type: string };
// Route path to file, with index.html at each of the page's own addresses.
export type BuiltPage = ReadonlyMap<string, BuiltFile>;

const INDEX = "index.html";
const INDEX_ROUTE = `/${INDEX}`;

const TYPES: Readonly<Record<string, string>> = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
});
const UNKNOWN_TYPE = "application/octet-stream";

// The page's own addresses, as route paths: the start screen and a scan. Each serves index.html.
const PAGE_PATHS: readonly string[] = Object.freeze(["/", "/scans/:id"]);

// Reads the built page once, at startup. The server then answers only these exact paths, so no request path
// ever reaches the file system. Nothing is served without index.html.
export function readBuiltPage(dir: string): BuiltPage | undefined {
  if (!existsSync(join(dir, INDEX))) return undefined;
  const page = new Map<string, BuiltFile>();
  for (const path of filesUnder(dir)) {
    const file = builtFile(path);
    for (const route of routesOf(routeOf(dir, path))) page.set(route, file);
  }
  return page;
}

// Every file under dir, at any depth.
function filesUnder(dir: string): string[] {
  const entries = readdirSync(dir, { recursive: true, withFileTypes: true });
  return entries.filter((entry) => entry.isFile()).map((entry) => join(entry.parentPath, entry.name));
}

const builtFile = (path: string): BuiltFile =>
  Object.freeze({ body: readFileSync(path), type: TYPES[extname(path)] ?? UNKNOWN_TYPE });

// A file's route path: its path under dir, with forward slashes.
const routeOf = (dir: string, path: string): string => `/${relative(dir, path).split(sep).join("/")}`;

// index.html is served at each of the page's own addresses, and every other file at its own path.
const routesOf = (route: string): readonly string[] => (route === INDEX_ROUTE ? PAGE_PATHS : [route]);
