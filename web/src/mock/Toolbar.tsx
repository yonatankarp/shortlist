import { type RefObject, useId, useRef, useState } from "react";
import type { ScanView } from "../../../src/adapters/inbound/http/present.ts";
import { atIn, type View } from "./mock-address.ts";
import type { Scenario } from "./scenario.ts";
import { NAMES, scenarioOf } from "./scenario-catalog.ts";
import { AtEnd, AtPlay, AtStart, QUEUED, type Step, stepsOf } from "./scenario-place.ts";
import type { Go } from "./use-remount.ts";
import { useRoomBelow } from "./use-room-below.ts";

// Development only: the toolbar over the page, to pick a scenario, set the pace and jump.

const SPEEDS: readonly number[] = Object.freeze([1, 2, 4]);

// On a phone it would sit on the screen it shows, so there it opens only to pick the first scenario.
const PHONE = "(max-width: 600px)";

const Group = { Finished: "Finished", Failed: "Failed", Other: "Other" } as const;
type Group = (typeof Group)[keyof typeof Group];

// A rule for a scenario's group in the picker, by its last scan: the group when the rule applies.
type GroupRule = { readonly group: Group; readonly applies: (scan: ScanView | undefined) => boolean };

// In order, the first that applies wins: finished with a report, or failed with a reason. Any other scenario is Other.
const GROUP_RULES: readonly GroupRule[] = Object.freeze([
  { group: Group.Finished, applies: (scan) => Boolean(scan?.report) },
  { group: Group.Failed, applies: (scan) => Boolean(scan?.reason) },
]);

function lastScanOf({ states }: Scenario): ScanView | undefined {
  const last = states.at(-1);
  return last && "scan" in last ? last.scan : undefined;
}

const groupOf = (scenario: Scenario): Group => GROUP_RULES.find(({ applies }) => applies(lastScanOf(scenario)))?.group ?? Group.Other;

// A jump option's words: "Step 3 · running" is the page's "Step 3 of 6".
const labelOf = ({ count, status }: Step): string => `${count === QUEUED ? "Waiting" : `Step ${count}`} · ${status}`;

type ToolbarProps = { readonly view: View; readonly go: Go; readonly refocus: RefObject<HTMLElement | null> };

export function Toolbar({ view, go, refocus }: ToolbarProps) {
  const [open, setOpen] = useState(() => !view.name || !matchMedia(PHONE).matches);
  const id = useId();
  const bar = useRef<HTMLElement>(null);
  useRoomBelow(bar);
  const scenario = view.name ? scenarioOf(view.name) : undefined;
  const choose = (next: View) => {
    refocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    go(next);
  };

  return (
    <aside ref={bar} className="mockbar" aria-label="Mock · dev">
      <button type="button" className="mockbar-toggle" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => setOpen(!open)}>
        Mock · dev
      </button>
      {open && (
        <div id={id} className="mockbar-tools">
          <ScenarioPicker id={`${id}-scenario`} view={view} choose={choose} />
          <SpeedPicker view={view} choose={choose} />
          <JumpPicker id={`${id}-jump`} scenario={scenario} view={view} choose={choose} />
          <button type="button" className="btn" disabled={!scenario} onClick={() => choose({ ...view, at: AtPlay.of() })}>
            Replay
          </button>
          <button type="button" className="btn" onClick={() => location.assign("/")}>
            Off
          </button>
        </div>
      )}
    </aside>
  );
}

type Picker = { readonly view: View; readonly choose: (next: View) => void };

type ScenarioPickerProps = Picker & { readonly id: string };

function ScenarioPicker({ id, view, choose }: ScenarioPickerProps) {
  return (
    <span className="mockbar-pair">
      <label htmlFor={id}>Scenario</label>
      <select id={id} value={view.name ?? ""} onChange={(event) => choose({ ...view, name: event.target.value, at: AtPlay.of() })}>
        {!view.name && (
          <option value="" disabled>
            Choose one
          </option>
        )}
        {Object.values(Group).map((group) => (
          <optgroup key={group} label={group}>
            {NAMES.filter((name) => groupOf(scenarioOf(name)) === group).map((name) => (
              <option key={name} value={name}>
                {scenarioOf(name).about}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
    </span>
  );
}

function SpeedPicker({ view, choose }: Picker) {
  return (
    <fieldset className="speed">
      <legend className="sr-only">Speed</legend>
      {SPEEDS.map((each) => (
        <label key={each}>
          <input type="radio" name="mock-speed" checked={view.speed === each} onChange={() => choose({ ...view, speed: each })} />
          {each}×
        </label>
      ))}
    </fieldset>
  );
}

type JumpPickerProps = Picker & { readonly id: string; readonly scenario: Scenario | undefined };

function JumpPicker({ id, scenario, view, choose }: JumpPickerProps) {
  return (
    <span className="mockbar-pair">
      <label htmlFor={id}>Jump to</label>
      {/* A command, not a setting: it shows no choice, so choosing the same place again still jumps. */}
      <select id={id} value="" disabled={!scenario} onChange={({ target: { value } }) => scenario && choose({ ...view, at: atIn(scenario, value) })}>
        <option value="" disabled>
          Choose
        </option>
        <option value={AtStart.of().text}>Start</option>
        {scenario &&
          stepsOf(scenario).map((step) => (
            <option key={step.count} value={step.count}>
              {labelOf(step)}
            </option>
          ))}
        <option value={AtEnd.of().text}>End</option>
      </select>
    </span>
  );
}
