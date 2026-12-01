import Fastify, { type FastifyError, type FastifyInstance } from "fastify";
import type { Logger } from "../../../application/ports.ts";
import { ScanNotFound, type ScanService, StartOutcome } from "../../../application/scan-service.ts";
import { InvalidRepoRef, type RepoAddressScheme } from "../../../domain/repo-ref.ts";
import type { AnyScan } from "../../../domain/scan.ts";
import type { BuiltPage } from "./built-page.ts";
import { presentScan } from "./present.ts";

// The default of the port config.ts reads from PORT.
export const DEFAULT_PORT = 3000;
// The API has no authentication, so it listens on this machine only.
export const LISTEN_HOST = "127.0.0.1";

const MAX_URL_LENGTH = 2048; // longer than any repository URL, and what browsers and servers commonly accept
const BODY_LIMIT = 4 * 1024; // a URL of at most MAX_URL_LENGTH characters, as JSON

const Message = {
  // The example is the address scheme's, so the answer asks for an address in the form it reads.
  UrlRequired: (example: string) =>
    `A repository URL is required, at most ${MAX_URL_LENGTH.toLocaleString("en-US")} characters: ` +
    `send {"url": "${example}"}.`,
  NotFound: "Not found.",
  Unreadable: "The request could not be read.",
  TooLarge: "The request body is too large.",
  NotJson: "Send the request body as JSON.",
  Generic: "Something went wrong on our side. Try again.",
  WrongHost: "This server answers only requests addressed to 127.0.0.1 or localhost.",
} as const;

// The HTTP status codes this server answers with.
const Status = {
  Ok: 200,
  Accepted: 202,
  BadRequest: 400,
  Forbidden: 403,
  NotFound: 404,
  TooLarge: 413,
  UnsupportedType: 415,
  ServerError: 500,
} as const;

// This machine's own names. A page elsewhere can point its host name at 127.0.0.1 (DNS rebinding), but its
// requests still carry that name in Host.
const LOCAL_HOSTS = Object.freeze([LISTEN_HOST, "localhost", "[::1]"]);

// Messages for the 4xx errors Fastify raises itself, used instead of Fastify's own.
const CLIENT_ERROR: Readonly<Record<number, string>> = Object.freeze({
  [Status.TooLarge]: Message.TooLarge,
  [Status.UnsupportedType]: Message.NotJson,
});

const CREATE_BODY = {
  type: "object",
  required: ["url"],
  properties: { url: { type: "string", maxLength: MAX_URL_LENGTH } },
  additionalProperties: false,
} as const;

// A new scan is accepted to run later; a reused one is already under way.
const START_STATUS: Readonly<Record<StartOutcome, number>> = Object.freeze({
  [StartOutcome.Created]: Status.Accepted,
  [StartOutcome.Reused]: Status.Ok,
});

type StartBody = { readonly url: string };
type StartRequest = { Body: StartBody };
type ScanIdParams = { readonly id: string };
type ScanRequest = { Params: ScanIdParams };

// The page loads only its own files.
const PAGE_POLICY = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const HTML = "text/html";
const HASHED_FILES = "/assets/"; // Vite puts a content hash in every name under this folder
const HASHED = "public, max-age=31536000, immutable";
const NO_CACHE = "no-cache";

// A server-sent event: a data line, then the blank line that ends it.
const EVENT_STREAM = "text/event-stream";
const DATA_FIELD = "data: ";
const EVENT_END = "\n\n";

const event = (scan: AnyScan, addresses: RepoAddressScheme): string =>
  `${DATA_FIELD}${JSON.stringify(presentScan(scan, addresses))}${EVENT_END}`;

type ServerOptions = {
  readonly service: ScanService;
  readonly logger: Logger;
  readonly addresses: RepoAddressScheme; // how a pasted repository address is read, and written back in each answer
  readonly page?: BuiltPage | undefined; // the built page, served from the same origin; none serves the API alone
};

// Every error answer's body.
type ErrorBody = { readonly message: string };

const errorBody = (message: string): ErrorBody => Object.freeze({ message });

// How one kind of error is answered.
type ErrorAnswer = { readonly status: number; readonly body: ErrorBody };

type ErrorRule = {
  readonly matches: (error: FastifyError) => boolean;
  readonly answerOf: (error: FastifyError, addresses: RepoAddressScheme) => ErrorAnswer;
};

const answer = (status: number, message: string): ErrorAnswer => Object.freeze({ status, body: errorBody(message) });

// A 4xx that Fastify raised itself, such as a body too large or not JSON.
const isClientError = ({ statusCode }: FastifyError): boolean =>
  statusCode !== undefined && statusCode >= Status.BadRequest && statusCode < Status.ServerError;

// How an error is answered, checked in this order; the first that matches answers. Our own errors carry words meant
// for the client; Fastify's are answered with ours.
const ERROR_RULES: readonly ErrorRule[] = Object.freeze([
  {
    matches: (error) => error instanceof InvalidRepoRef,
    answerOf: (error) => answer(Status.BadRequest, error.message),
  },
  { matches: (error) => error instanceof ScanNotFound, answerOf: (error) => answer(Status.NotFound, error.message) },
  {
    matches: (error) => Boolean(error.validation),
    answerOf: (_error, { example }) => answer(Status.BadRequest, Message.UrlRequired(example)),
  },
  {
    matches: isClientError,
    // statusCode is set, as isClientError checked; the default only satisfies the type.
    answerOf: ({ statusCode = Status.BadRequest }) =>
      answer(statusCode, CLIENT_ERROR[statusCode] ?? Message.Unreadable),
  },
]);

// Errors go through one handler, so no error message reaches a client unless it is one of ours. An error no rule
// matches is unexpected: it is logged, and answered with a generic message.
function handleErrors(app: FastifyInstance, logger: Logger, addresses: RepoAddressScheme): void {
  const unexpected = (error: FastifyError): ErrorAnswer => {
    logger.error("A request failed unexpectedly.", error);
    return answer(Status.ServerError, Message.Generic);
  };
  app.setErrorHandler((error: FastifyError, _request, reply) => {
    const { status, body } = ERROR_RULES.find(({ matches }) => matches(error))?.answerOf(error, addresses) ?? unexpected(error);
    return reply.code(status).send(body);
  });
  app.setNotFoundHandler((_request, reply) => reply.code(Status.NotFound).send(errorBody(Message.NotFound)));
}

// Refuses a request addressed to any name but this machine's own. Only on a socket: fastify.inject() sends no
// network request, so there is nothing to rebind.
function refuseOtherHosts(app: FastifyInstance): void {
  app.addHook("onRequest", async (request, reply) => {
    const address = app.server.address();
    if (address === null || typeof address === "string") return;
    const host = request.headers.host?.toLowerCase();
    if (!LOCAL_HOSTS.some((name) => host === `${name}:${address.port}`)) {
      return reply.code(Status.Forbidden).send(errorBody(Message.WrongHost));
    }
  });
}

function startScanRoute(app: FastifyInstance, service: ScanService, addresses: RepoAddressScheme): void {
  app.post<StartRequest>("/api/scans", { schema: { body: CREATE_BODY } }, (request, reply) => {
    const { scan, outcome } = service.start(addresses.parse(request.body.url));
    return reply.code(START_STATUS[outcome]).header("location", `/api/scans/${scan.id.value}`).send(presentScan(scan, addresses));
  });
}

function getScanRoute(app: FastifyInstance, service: ScanService, addresses: RepoAddressScheme): void {
  app.get<ScanRequest>("/api/scans/:id", (request) => presentScan(service.get(request.params.id), addresses));
}

// The current state at once, then every change, ending with the scan. The get comes first, so an unknown id
// goes through the error handler; there is no await between it and watch, so no change slips in between.
function scanEventsRoute(app: FastifyInstance, service: ScanService, addresses: RepoAddressScheme): void {
  app.get<ScanRequest>("/api/scans/:id/events", (request, reply) => {
    const { id } = request.params;
    const current = service.get(id);
    reply.hijack();
    const stream = reply.raw;
    stream.writeHead(Status.Ok, { "content-type": EVENT_STREAM, "cache-control": NO_CACHE });
    stream.write(event(current, addresses));
    if (current.ended) return void stream.end();
    const stop = service.watch(id, (scan) => {
      stream.write(event(scan, addresses));
      if (!scan.ended) return;
      stop();
      stream.end();
    });
    request.raw.on("close", stop);
  });
}

// One exact route per built file, from the same origin as the API, so there is no CORS.
function pageRoutes(app: FastifyInstance, page: BuiltPage | undefined): void {
  for (const [path, file] of page ?? []) {
    app.get(path, (_request, reply) => {
      if (file.type.startsWith(HTML)) reply.header("content-security-policy", PAGE_POLICY);
      const cacheControl = path.startsWith(HASHED_FILES) ? HASHED : NO_CACHE;
      return reply.type(file.type).header("cache-control", cacheControl).send(file.body);
    });
  }
}

// The HTTP routes over ScanService, each part registered on the one instance in this order.
export function buildServer({ service, logger, addresses, page }: ServerOptions): FastifyInstance {
  // Without coercion, a URL that is not a string fails the schema instead of being turned into one. Without
  // removeAdditional, an extra key fails it instead of being dropped.
  const app = Fastify({
    bodyLimit: BODY_LIMIT,
    ajv: { customOptions: { coerceTypes: false, removeAdditional: false } },
  });
  handleErrors(app, logger, addresses);
  refuseOtherHosts(app);
  startScanRoute(app, service, addresses);
  getScanRoute(app, service, addresses);
  scanEventsRoute(app, service, addresses);
  pageRoutes(app, page);
  return app;
}
