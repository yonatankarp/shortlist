import { type Dispatch, type SetStateAction, useEffect, useState } from "react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "./api.ts";
import { goToScan, goToStart, scanIdInUrl } from "./routes.ts";

// The scan the page follows: its id, from the URL, and the last state its stream sent. `watched` is set once a
// state before the end arrived, so the page saw it finish; `revealed` once the review replaced the finished screen.
export type Followed = { readonly id: string; readonly scan?: ScanView; readonly gone?: boolean; readonly watched?: boolean; readonly revealed?: boolean };

export const BEAT = 1500; // milliseconds the finished screen shows before the review: long enough to see the check drawn

// The scan in the page's address, if any.
const followedInUrl = (): Followed | undefined => {
  const id = scanIdInUrl();
  return id ? { id } : undefined;
};

// The scan the page follows, and what changes it: starting one, a new scan, and showing the review.
type Following = {
  readonly followed: Followed | undefined;
  readonly follow: (scan: ScanView) => void;
  readonly newScan: () => void;
  readonly reveal: () => void;
};

type SetFollowed = Dispatch<SetStateAction<Followed | undefined>>;
type Patch = (patch: (current: Followed) => Partial<Followed>) => void;

// The scan the page follows: from the address, then from its stream.
export function useFollowed(api: ScanApi): Following {
  const [followed, setFollowed] = useState(followedInUrl);
  useBackAndForward(setFollowed);
  const id = followed?.id;
  const update: Patch = (patch) => setFollowed((current) => (current && current.id === id ? { ...current, ...patch(current) } : current));
  useStream(api, id, update);
  const reveal = () => update(() => ({ revealed: true }));
  useBeat(followed !== undefined && isFinishing(followed), reveal);

  const follow = (scan: ScanView) => {
    goToScan(scan.id);
    setFollowed({ id: scan.id, scan, watched: true });
  };
  const newScan = () => {
    goToStart();
    setFollowed(undefined);
  };
  return { followed, follow, newScan, reveal };
}

// Back and forward follow the scan in the address they lead to.
function useBackAndForward(setFollowed: SetFollowed): void {
  useEffect(() => {
    const onBackOrForward = () => setFollowed(followedInUrl());
    addEventListener("popstate", onBackOrForward);
    return () => removeEventListener("popstate", onBackOrForward);
  }, []);
}

// Each state the scan's stream sends, and the scan being gone.
function useStream(api: ScanApi, id: string | undefined, update: Patch): void {
  useEffect(() => {
    if (!id) return;
    return api.watch(
      id,
      (scan) => update((current) => ({ scan, watched: current.watched || !scan.ended })),
      () => update(() => ({ gone: true })),
    );
  }, [id, api]);
}

// A scan the page watched finish shows Scan complete for a beat, then the review.
function useBeat(showsComplete: boolean, reveal: () => void): void {
  useEffect(() => {
    if (!showsComplete) return;
    const timer = setTimeout(reveal, BEAT);
    return () => clearTimeout(timer);
  }, [showsComplete]);
}

// The page saw the scan finish and still shows Scan complete, before the review. Only a completed scan has a report.
export const isFinishing = ({ scan, watched, revealed }: Followed): boolean => scan?.report !== undefined && watched === true && !revealed;
