import Fastify, { type FastifyInstance } from "fastify";
import type { Logger } from "../../../application/ports.ts";
import type { ScanService } from "../../../application/scan-service.ts";
import type { RepoAddressScheme } from "../../../domain/repo-ref.ts";
import type { BuiltPage } from "./built-page.ts";
import { errorAnswers } from "./error-answers.ts";
import { eventStream } from "./event-stream.ts";
import { localOnly } from "./local-only.ts";
import { pageFiles } from "./page-files.ts";
import { scanRoutes } from "./scan-routes.ts";

// The default of the port config.ts reads from PORT.
export const DEFAULT_PORT = 3000;
// The API has no authentication, so it listens on this machine only.
export const LISTEN_HOST = "127.0.0.1";

const BODY_LIMIT = 4 * 1024; // a URL of at most MAX_URL_LENGTH characters, as JSON

type ServerOptions = {
  readonly service: ScanService;
  readonly logger: Logger;
  readonly addresses: RepoAddressScheme; // how a pasted repository address is read, and written back in each answer
  readonly page?: BuiltPage | undefined; // the built page, served from the same origin; none serves the API alone
};

// The HTTP routes over ScanService, each part installed on the one instance in this order. A part is a function of
// the instance, not a plugin: a plugin's error handler and hooks would cover only its own routes.
export function buildServer({ service, logger, addresses, page }: ServerOptions): FastifyInstance {
  // Without coercion, a URL that is not a string fails the schema instead of being turned into one. Without
  // removeAdditional, an extra key fails it instead of being dropped.
  const app = Fastify({
    bodyLimit: BODY_LIMIT,
    ajv: { customOptions: { coerceTypes: false, removeAdditional: false } },
  });
  errorAnswers(app, logger, addresses);
  localOnly(app, LISTEN_HOST);
  scanRoutes(app, service, addresses);
  eventStream(app, service, addresses);
  pageFiles(app, page);
  return app;
}
