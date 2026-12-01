import { type Dispatch, type ReactElement, type SetStateAction, useEffect, useState } from "react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "./api.ts";
import { Review } from "./Review.tsx";
import { Run, RunKind } from "./Run.tsx";
import { Start, type Starts } from "./Start.tsx";

// The scan the page follows: its id, from the URL, and the last state its stream sent. `watched` is set once a
// state before the end arrived, so the page saw it finish; `revealed` once the review replaced the finished screen.
type Followed = { readonly id: string; readonly scan?: ScanView; readonly gone?: boolean; readonly watched?: boolean; readonly revealed?: boolean };

export const BEAT = 1500; // milliseconds the finished screen shows before the review: long enough to see the check drawn

// The id in the page's address, /scans/<id>. It stays encoded: decoding a malformed escape would throw.
const followedInUrl = (): Followed | undefined => {
  const id = /^\/scans\/(?<id>[^/]+)$/.exec(location.pathname)?.groups?.id;
  return id ? { id } : undefined;
};

// Development only: mock mode's ?mock and ?speed stay on every address the page moves to, so a reload or
// back and forward stay in the scenario.
const KEPT = import.meta.env.DEV ? ["mock", "speed"] : [];
function address(path: string): string {
  const current = new URLSearchParams(location.search);
  const kept = new URLSearchParams();
  for (const name of KEPT) {
    const value = current.get(name);
    if (value !== null) kept.set(name, value);
  }
  return kept.size > 0 ? `${path}?${kept}` : path;
}

type AppProps = { readonly api: ScanApi };

export function App({ api }: AppProps) {
  const { followed, follow, newScan, reveal } = useFollowed(api);
  return (
    <>
      <header className="bar">
        <div className="wrap">
          <span className="brand">Shortlist</span>
          {followed && (
            <button type="button" className="btn" onClick={newScan}>
              New scan
            </button>
          )}
        </div>
      </header>
      <Screen followed={followed} api={api} onStarted={follow} onReveal={reveal} />
    </>
  );
}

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
function useFollowed(api: ScanApi): Following {
  const [followed, setFollowed] = useState(followedInUrl);
  useBackAndForward(setFollowed);
  const id = followed?.id;
  const update: Patch = (patch) => setFollowed((current) => (current && current.id === id ? { ...current, ...patch(current) } : current));
  useStream(api, id, update);
  const reveal = () => update(() => ({ revealed: true }));
  useBeat(followed !== undefined && isFinishing(followed), reveal);

  const follow = (scan: ScanView) => {
    history.pushState(null, "", address(`/scans/${encodeURIComponent(scan.id)}`));
    setFollowed({ id: scan.id, scan, watched: true });
  };
  const newScan = () => {
    history.pushState(null, "", address("/"));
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
const isFinishing = ({ scan, watched, revealed }: Followed): boolean => scan?.report !== undefined && watched === true && !revealed;

// How the run of a scan in each status shows; a completed one shows it only while it is finishing.
const RUN_KIND: Readonly<Record<ScanView["status"], RunKind>> = { queued: RunKind.Progress, running: RunKind.Progress, completed: RunKind.Finished, failed: RunKind.Failed };

// A rule for the screen of a followed scan: that screen when the rule applies, or else undefined.
type ScreenRule = (followed: Followed, starts: Starts, onReveal: () => void) => ReactElement | undefined;

// The server lost the scan, or never had it: what the page saw of it, if anything.
const lost: ScreenRule = ({ gone, scan }, starts) => (gone ? <Run kind={RunKind.Gone} scan={scan} {...starts} /> : undefined);

// No state of the scan has arrived yet.
const loading: ScreenRule = ({ scan }) => (scan ? undefined : <Loading />);

// The page saw the scan finish: Scan complete for a beat, before the review.
const finishing: ScreenRule = (followed, starts, onReveal) =>
  isFinishing(followed) ? <Run kind={RunKind.Finished} scan={followed.scan} onReveal={onReveal} {...starts} /> : undefined;

const reviewed: ScreenRule = ({ scan }) => (scan?.report ? <Review scan={scan} /> : undefined);

// A scan that is queued, running or failed.
const running: ScreenRule = ({ scan }, starts) => (scan ? <Run kind={RUN_KIND[scan.status]} scan={scan} {...starts} /> : undefined);

// In order, the first that applies wins; loading and running between them cover every followed scan.
const SCREEN_RULES: readonly ScreenRule[] = [lost, loading, finishing, reviewed, running];

type ScreenProps = Starts & { readonly followed: Followed | undefined; readonly onReveal: () => void };

function Screen({ followed, onReveal, ...starts }: ScreenProps) {
  if (!followed) return <Start {...starts} />;
  for (const rule of SCREEN_RULES) {
    const screen = rule(followed, starts, onReveal);
    if (screen) return screen;
  }
  return null;
}

function Loading() {
  return (
    <main className="wrap work-plain">
      <p className="lede">Loading…</p>
    </main>
  );
}
