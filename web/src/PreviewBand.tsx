import { MIN_PART_WIDTH } from "./ui.tsx";

// A part of the example's bar and its legend item; `step` is its place in the build, which its classes name.
type PreviewPart = { readonly step: number; readonly part: string; readonly count: number; readonly label: string };

const PARTS: readonly PreviewPart[] = [
  { step: 1, part: "remove", count: 1, label: "remove" },
  { step: 2, part: "urgent", count: 19, label: "urgent updates" },
  { step: 3, part: "can-wait", count: 60, label: "can wait" },
  { step: 4, part: "skipped", count: 1, label: "skipped" },
];

// The headline, the repository, and the bar with its legend.
export function PreviewBand() {
  return (
    <div className="mband">
      <div className="mtop">
        <p className="mh">Remove 1 malicious package, then make 19 updates</p>
        <p className="repo">OWASP/NodeGoat</p>
      </div>
      <div className="split">
        <div className="track">
          {PARTS.map(({ step, part, count }) => (
            <i key={part} className={`g${step}`} data-part={part} style={{ flexGrow: count, minWidth: MIN_PART_WIDTH }} />
          ))}
        </div>
        <p className="legend">
          {PARTS.map(({ step, part, count, label }) => (
            <span key={part} className={`l${step}`} data-part={part}>
              <b>{count}</b> {label}
            </span>
          ))}
        </p>
      </div>
    </div>
  );
}
