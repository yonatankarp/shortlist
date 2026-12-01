import type { FastifyInstance } from "fastify";
import { errorBody } from "./error-answers.ts";
import { Status } from "./http-protocol.ts";

// The refusal names the host the server listens on, so its words follow the host the guard checks.
const wrongHost = (listenHost: string): string => `This server answers only requests addressed to ${listenHost} or localhost.`;

// This machine's other names. A page elsewhere can point its host name at 127.0.0.1 (DNS rebinding), but its
// requests still carry that name in Host.
const OTHER_LOCAL_HOSTS = Object.freeze(["localhost", "[::1]"]);

// Refuses a request addressed to any name but this machine's own: the host the server listens on, and its other
// names. Only on a socket: fastify.inject() sends no network request, so there is nothing to rebind.
export function localOnly(app: FastifyInstance, listenHost: string): void {
  const localHosts = Object.freeze([listenHost, ...OTHER_LOCAL_HOSTS]);
  app.addHook("onRequest", async (request, reply) => {
    const address = app.server.address();
    if (address === null || typeof address === "string") return;
    const host = request.headers.host?.toLowerCase();
    if (!localHosts.some((name) => host === `${name}:${address.port}`)) {
      return reply.code(Status.Forbidden).send(errorBody(wrongHost(listenHost)));
    }
  });
}
