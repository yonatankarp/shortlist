import type { ReactElement } from "react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import { Review } from "./Review.tsx";
import { Run, RunKind } from "./Run.tsx";
import { Start } from "./Start.tsx";
import { type Followed, isFinishing } from "./use-followed.ts";
import type { Starts } from "./use-start.ts";

// How the run of a scan in each status shows; a completed one shows it only while it is finishing.
const RUN_KIND: Readonly<Record<ScanView["status"], RunKind>> = Object.freeze({
  queued: RunKind.Progress,
  running: RunKind.Progress,
  completed: RunKind.Finished,
  failed: RunKind.Failed,
});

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
const SCREEN_RULES: readonly ScreenRule[] = Object.freeze([lost, loading, finishing, reviewed, running]);

type ScreenProps = Starts & { readonly followed: Followed | undefined; readonly onReveal: () => void };

export function Screen({ followed, onReveal, ...starts }: ScreenProps) {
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
