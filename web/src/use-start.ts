import { useState } from "react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "./api.ts";

// What starts a scan: the API, and what the page does with the scan once it started.
export type Starts = { readonly api: ScanApi; readonly onStarted: (scan: ScanView) => void };

// While a scan starts: busy until the page follows it, or the error it was refused with.
export type Starting = { readonly error: string | undefined; readonly busy: boolean; readonly start: (url: string) => Promise<void> };

export function useStart({ api, onStarted }: Starts): Starting {
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const start = async (url: string) => {
    setBusy(true);
    setError(undefined);
    try {
      onStarted(await api.start(url));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
      setBusy(false);
    }
  };
  return { error, busy, start };
}
