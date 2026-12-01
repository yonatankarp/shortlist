import type { ReactNode } from "react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import { type Starts, useStart } from "./use-start.ts";
import { CHECK, CROSS, Icon, Seal, Title } from "./ui.tsx";

// How a run shows: while it runs, once it finished, once it failed, or once it was lost.
export const RunKind = { Progress: "progress", Finished: "finished", Failed: "failed", Gone: "gone" } as const;
export type RunKind = (typeof RunKind)[keyof typeof RunKind];

const StepState = { Done: "done", Now: "now", Fail: "fail", Todo: "todo" } as const;
type StepState = (typeof StepState)[keyof typeof StepState];

// How a step in each state shows: its mark, its part of the meter, what a screen reader hears, and its aria-current.
type StepLook = { readonly mark: ReactNode; readonly segment: string; readonly spoken: string; readonly current: "step" | undefined };

const STEP: Readonly<Record<StepState, StepLook>> = {
  [StepState.Done]: { mark: <Icon d={CHECK} />, segment: "on", spoken: "done", current: undefined },
  [StepState.Now]: { mark: null, segment: "half", spoken: "current", current: "step" },
  [StepState.Fail]: { mark: <Icon d={CROSS} />, segment: "bad", spoken: "failed", current: undefined },
  [StepState.Todo]: { mark: null, segment: "", spoken: "not started", current: undefined },
};

// The state of the step at `index` in a run that is at step `at`, none before its first step.
type StepRule = (at: number | undefined, index: number) => StepState;

// The steps before the one the run is at are done, those after it not started, and the one it is at is `current`.
const atStep =
  (current: StepState): StepRule =>
  (at, index) => {
    if (at === undefined || index > at) return StepState.Todo;
    return index < at ? StepState.Done : current;
  };

const allDone: StepRule = () => StepState.Done;

// People count steps from 1.
const stepNumber = (index: number): number => index + 1;

type Count = (at: number | undefined, total: number) => ReactNode;

const progressCount: Count = (at, total) => (
  <p className="count" role="status">
    {at === undefined ? "Waiting to start" : `Step ${stepNumber(at)} of ${total}`}
  </p>
);

const stoppedCount: Count = (at, total) =>
  at === undefined ? null : (
    <p className="count">
      Stopped at step {stepNumber(at)} of {total}
    </p>
  );

type ScanWords = (scan: ScanView | undefined) => string | undefined;

// How a run of each kind shows: its seal, its title, its meter, its steps, which step it is at, what it says under
// the steps, and why it stopped, for a run that stopped.
type RunLook = {
  readonly seal: ReactNode;
  readonly title: ScanWords;
  readonly meter: string;
  readonly stateOf: StepRule;
  readonly count: Count;
  readonly foot: ReactNode;
  readonly stopped: ScanWords | undefined;
};

const STOPPED_SEAL = <Seal ok={false} />;

const RUN: Readonly<Record<RunKind, RunLook>> = {
  [RunKind.Progress]: {
    seal: null,
    title: (scan) => `Scanning ${scan?.repo.name}`,
    meter: "meter",
    stateOf: atStep(StepState.Now),
    count: progressCount,
    foot: <p className="foot">The review opens here when it's ready.</p>,
    stopped: undefined,
  },
  [RunKind.Finished]: { seal: <Seal ok />, title: () => "Scan complete", meter: "meter ok", stateOf: allDone, count: () => null, foot: null, stopped: undefined },
  [RunKind.Failed]: {
    seal: STOPPED_SEAL,
    title: () => "The scan didn't finish",
    meter: "meter",
    stateOf: atStep(StepState.Fail),
    count: stoppedCount,
    foot: null,
    stopped: (scan) => scan?.reason,
  },
  [RunKind.Gone]: {
    seal: STOPPED_SEAL,
    title: () => "We couldn't find this scan",
    meter: "meter",
    stateOf: atStep(StepState.Fail),
    count: stoppedCount,
    foot: null,
    stopped: () => "Scans are kept until the server restarts.",
  },
};

type StateOf = (index: number) => StepState;
type RunProps = Starts & { readonly kind: RunKind; readonly scan: ScanView | undefined; readonly onReveal?: () => void };

// A scan's run: the band with a meter and the step list. A lost scan the page never saw has no steps to show.
export function Run({ kind, scan, onReveal, ...starts }: RunProps) {
  const look = RUN[kind];
  const stateOf: StateOf = (index) => look.stateOf(scan?.stepIndex, index);
  return (
    <>
      <RunBand kind={kind} scan={scan} stateOf={stateOf} onReveal={onReveal} />
      <main className="wrap work-plain">
        {scan && <Steps scan={scan} stateOf={stateOf} />}
        {look.foot}
        {look.stopped && <Stopped reason={look.stopped(scan)} scan={scan} {...starts} />}
      </main>
    </>
  );
}

type RunBandProps = { readonly kind: RunKind; readonly scan: ScanView | undefined; readonly stateOf: StateOf; readonly onReveal?: (() => void) | undefined };

function RunBand({ kind, scan, stateOf, onReveal }: RunBandProps) {
  const look = RUN[kind];
  return (
    <section className="band" aria-labelledby="run-title">
      <div className="wrap">
        <div className="head">
          <div className="title">
            {look.seal}
            <div>
              {scan && (
                <p className="eyebrow">
                  {scan.repo.owner}/{scan.repo.name}
                </p>
              )}
              <Title key={kind} id="run-title">
                {look.title(scan)}
              </Title>
            </div>
          </div>
          {look.count(scan?.stepIndex, scan?.steps.length ?? 0)}
          {onReveal && (
            <button type="button" className="btn primary big" onClick={onReveal}>
              Show what to fix first
            </button>
          )}
        </div>
        {scan && <Meter className={look.meter} scan={scan} stateOf={stateOf} />}
      </div>
    </section>
  );
}

type StepsProps = { readonly scan: ScanView; readonly stateOf: StateOf };
type MeterProps = StepsProps & { readonly className: string };

// One part per step, filled as the steps are done.
function Meter({ className, scan, stateOf }: MeterProps) {
  return (
    <div className={className} aria-hidden="true">
      {scan.steps.map(({ step }, index) => (
        <span key={step} className={STEP[stateOf(index)].segment} />
      ))}
    </div>
  );
}

function Steps({ scan, stateOf }: StepsProps) {
  return (
    <>
      <h2 className="label">Steps</h2>
      <ol className="list steps" aria-label="Steps">
        {scan.steps.map(({ step, label }, index) => {
          const state = stateOf(index);
          const { mark, spoken, current } = STEP[state];
          return (
            <li key={step} className={`is-${state}`} aria-current={current}>
              <span className={`mark ${state}`}>{mark}</span>
              {label}
              <span className="sr-only">, {spoken}</span>
            </li>
          );
        })}
      </ol>
    </>
  );
}

// Why the scan stopped, and Scan again, which scans the same repository when the page knows which one it was.
type StoppedProps = Starts & { readonly reason: string | undefined; readonly scan: ScanView | undefined };

function Stopped({ reason, scan, ...starts }: StoppedProps) {
  const { error, busy, start } = useStart(starts);
  return (
    <>
      <p className="reason" role="alert">
        {reason}
      </p>
      {scan && (
        <p className="actions">
          <button type="button" className="btn primary big" disabled={busy} onClick={() => void start(scan.repo.url)}>
            Scan again
          </button>
        </p>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </>
  );
}
