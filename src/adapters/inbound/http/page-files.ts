import type { FastifyInstance } from "fastify";
import type { BuiltPage } from "./built-page.ts";
import { NO_CACHE } from "./http-protocol.ts";

// The page loads only its own files.
const PAGE_POLICY = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const HTML = "text/html";
const HASHED_FILES = "/assets/"; // Vite puts a content hash in every name under this folder
const HASHED = "public, max-age=31536000, immutable";

// One exact route per built file, from the same origin as the API, so there is no CORS.
export function pageFiles(app: FastifyInstance, page: BuiltPage | undefined): void {
  for (const [path, file] of page ?? []) {
    app.get(path, (_request, reply) => {
      if (file.type.startsWith(HTML)) reply.header("content-security-policy", PAGE_POLICY);
      const cacheControl = path.startsWith(HASHED_FILES) ? HASHED : NO_CACHE;
      return reply.type(file.type).header("cache-control", cacheControl).send(file.body);
    });
  }
}
