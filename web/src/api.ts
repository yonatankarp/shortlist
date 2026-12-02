import type { ScanView } from "../../src/adapters/inbound/http/present.ts";

export type ScanApi = {
  // Rejects with the API's own message, or with NO_MESSAGE when the server could not be reached or sent none.
  start(url: string): Promise<ScanView>;
  // Calls onScan with each state, and onGone when the scan is unknown or is lost before it ends. Returns the way to stop.
  watch(id: string, onScan: (scan: ScanView) => void, onGone: () => void): () => void;
};

// What the API answers when it refuses a scan, as far as the page reads it.
type Refusal = { readonly message?: unknown };

const SCANS = "/api/scans";
const NO_MESSAGE = "Couldn't reach the server. Try again.";

// The API on the page's own origin, under /api; in development the Vite server forwards /api to it.
export const httpScanApi: ScanApi = {
  async start(url) {
    const response = await fetch(SCANS, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url }) }).catch(() => {
      throw new Error(NO_MESSAGE);
    });
    const body: unknown = await response.json().catch(() => undefined);
    if (response.ok) return body as ScanView;
    const message = (body as Refusal | undefined)?.message;
    throw new Error(typeof message === "string" ? message : NO_MESSAGE);
  },

  watch(id, onScan, onGone) {
    const source = new EventSource(`${SCANS}/${encodeURIComponent(id)}/events`);
    let ended = false;
    source.onmessage = (event) => {
      const scan = JSON.parse(event.data) as ScanView;
      // Closed here, or EventSource reconnects after the server ends the stream.
      if (scan.ended) {
        ended = true;
        source.close();
      }
      onScan(scan);
    };
    // The browser gives up, instead of reconnecting, when the answer is not a stream: a 404 for an unknown scan,
    // also on a reconnect after a restart lost a running scan.
    source.onerror = () => {
      if (!ended && source.readyState === EventSource.CLOSED) onGone();
    };
    return () => source.close();
  },
};
