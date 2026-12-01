import type { FastifyInstance } from "fastify";
import { type ScanService, StartOutcome } from "../../../application/scan-service.ts";
import type { RepoAddressScheme } from "../../../domain/repo-ref.ts";
import { presentScan } from "./present.ts";
import { MAX_URL_LENGTH, type ScanRequest, Status } from "./shared.ts";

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

// The scan API: start a scan, and get one by its id.
export function scanRoutes(app: FastifyInstance, service: ScanService, addresses: RepoAddressScheme): void {
  startScanRoute(app, service, addresses);
  getScanRoute(app, service, addresses);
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
