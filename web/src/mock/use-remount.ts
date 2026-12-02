import { useEffect, useState } from "react";
import { addressOf, read, type View } from "./mock-address.ts";

// Development only. Each toolbar choice writes the address, then remounts the page, which starts over from it; back
// and forward start it over too.

// How a choice writes the address: in place, or as a new entry that back returns from.
export type HistoryWrite = "pushState" | "replaceState";

export type Go = (next: View, how?: HistoryWrite) => void;

// `run` counts the remounts, as the page's key; `go` writes a view's address and remounts.
export type Remount = { readonly run: number; readonly go: Go };

// A link to a scenario is written over as mock mode writes it, so the address shows where the page is.
function rewritten(): number {
  if (read().name) history.replaceState(null, "", addressOf(read()));
  return 0;
}

export function useRemount(): Remount {
  const [run, setRun] = useState(rewritten);
  const again = () => setRun((count) => count + 1);
  const go: Go = (next, how = "replaceState") => {
    history[how](null, "", addressOf(next));
    again();
  };

  useEffect(() => {
    addEventListener("popstate", again);
    return () => removeEventListener("popstate", again);
  }, []);

  return { run, go };
}
