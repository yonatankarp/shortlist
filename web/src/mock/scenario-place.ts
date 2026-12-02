import type { ScanView } from "../../../src/adapters/inbound/http/present.ts";
import { isRefused } from "./scenario-catalog.ts";
import type { Scenario } from "./scenario.ts";

// Development only: where the page is in a scenario, the places an address can hold.

// The page's step count while the scan is queued, before its first step.
export const QUEUED = 0;

// A state before the last that an address can hold: `count` is the page's own step count, `index` the state's place
// in the stream.
export type Step = { readonly count: number; readonly index: number; readonly status: ScanView["status"] };

const countOf = ({ stepIndex }: ScanView): number => (stepIndex === undefined ? QUEUED : stepIndex + 1);

// Each state before the last, by the count the page shows: the step with count 3 is the page's "Step 3 of 6".
export function stepsOf({ states }: Scenario): readonly Step[] {
  return states.slice(0, -1).flatMap((each, index) => ("scan" in each ? [{ count: countOf(each.scan), index, status: each.scan.status }] : []));
}

export const AtKind = { Start: "start", Play: "play", End: "end", Step: "step" } as const;
export type AtKind = (typeof AtKind)[keyof typeof AtKind];

// Where the page is in a scenario. Like a sealed class: one final class per kind, AnyAt is every one of them.
export abstract class At<K extends AtKind = AtKind> {
  readonly kind: K;

  protected constructor(kind: K) {
    this.kind = kind;
  }

  // The place as `at` and the jump picker write it.
  abstract get text(): string;

  // Whether the address names the place with `at`; without it a scan address plays and any other is at the start.
  get named(): boolean {
    return true;
  }

  // Whether the place is on the scan's page; only the start is on the start page.
  get onScanPage(): boolean {
    return true;
  }

  // The index in the stream of the state the place holds, or none to play.
  heldIn(_scenario: Scenario): number | undefined {
    return undefined;
  }

  // Where the page shows the place in the scenario.
  shownIn(_scenario: Scenario): At {
    return this;
  }

  // Whether the page sends the start page's form here, which only a refused start's end needs.
  sendsForm(_scenario: Scenario): boolean {
    return false;
  }
}

// The start page.
export class AtStart extends At<typeof AtKind.Start> {
  private constructor() {
    super(AtKind.Start);
  }

  static of(): AtStart {
    return Object.freeze(new AtStart());
  }

  get text(): string {
    return AtKind.Start;
  }

  override get named(): boolean {
    return false;
  }

  override get onScanPage(): boolean {
    return false;
  }
}

// The scan's page, playing the scenario from its first state.
export class AtPlay extends At<typeof AtKind.Play> {
  private constructor() {
    super(AtKind.Play);
  }

  static of(): AtPlay {
    return Object.freeze(new AtPlay());
  }

  get text(): string {
    return AtKind.Play;
  }

  override get named(): boolean {
    return false;
  }

  // A refused start has no scan to play: it shows its end, the refusal on the start page.
  override shownIn(scenario: Scenario): At {
    return isRefused(scenario) ? AtEnd.of() : this;
  }
}

// The scenario's last state, held.
export class AtEnd extends At<typeof AtKind.End> {
  private constructor() {
    super(AtKind.End);
  }

  static of(): AtEnd {
    return Object.freeze(new AtEnd());
  }

  get text(): string {
    return AtKind.End;
  }

  override heldIn({ states }: Scenario): number {
    return states.length - 1;
  }

  // A refused start shows on the start page once the form is sent; the fake answers whatever it holds.
  override sendsForm(scenario: Scenario): boolean {
    return isRefused(scenario);
  }
}

// The state the page shows as step `count`, held.
export class AtStep extends At<typeof AtKind.Step> {
  readonly count: number;

  private constructor(count: number) {
    super(AtKind.Step);
    this.count = count;
  }

  static of(count: number): AtStep {
    return Object.freeze(new AtStep(count));
  }

  get text(): string {
    return String(this.count);
  }

  override heldIn(scenario: Scenario): number | undefined {
    return stepsOf(scenario).find(({ count }) => count === this.count)?.index;
  }
}

export type AnyAt = AtStart | AtPlay | AtEnd | AtStep;
