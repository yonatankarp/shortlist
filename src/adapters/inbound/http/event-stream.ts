import type { FastifyInstance } from "fastify";
import type { ScanService } from "../../../application/scan-service.ts";
import type { RepoAddressScheme } from "../../../domain/repo-ref.ts";
import type { AnyScan } from "../../../domain/scan.ts";
import { presentScan } from "./present.ts";
import { NO_CACHE, Status } from "./http-protocol.ts";
import type { ScanRequest } from "./scan-request.ts";

// A server-sent event: a data line, then the blank line that ends it.
const EVENT_STREAM = "text/event-stream";
const DATA_FIELD = "data: ";
const EVENT_END = "\n\n";

const event = (scan: AnyScan, addresses: RepoAddressScheme): string =>
  `${DATA_FIELD}${JSON.stringify(presentScan(scan, addresses))}${EVENT_END}`;

// The current state at once, then every change, ending with the scan. The get comes first, so an unknown id
// goes through the error handler; there is no await between it and watch, so no change slips in between.
export function eventStream(app: FastifyInstance, service: ScanService, addresses: RepoAddressScheme): void {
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
