import type { FastifyError, FastifyInstance } from "fastify";
import type { Logger } from "../../../application/ports.ts";
import { ScanNotFound } from "../../../application/scan-service.ts";
import { InvalidRepoRef, type RepoAddressScheme } from "../../../domain/repo-ref.ts";
import { Status } from "./http-protocol.ts";
import { MAX_URL_LENGTH } from "./scan-request.ts";

// Every error answer's body.
export type ErrorBody = { readonly message: string };

export const errorBody = (message: string): ErrorBody => Object.freeze({ message });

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
} as const;

// Messages for the 4xx errors Fastify raises itself, used instead of Fastify's own.
const CLIENT_ERROR: Readonly<Record<number, string>> = Object.freeze({
  [Status.TooLarge]: Message.TooLarge,
  [Status.UnsupportedType]: Message.NotJson,
});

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
// matches is unexpected: it is logged, and answered with a generic message. Set on the instance itself, they answer
// for every route on it, and for every path it has no route for.
export function errorAnswers(app: FastifyInstance, logger: Logger, addresses: RepoAddressScheme): void {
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
