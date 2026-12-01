import type { BarPart } from "../../src/adapters/inbound/http/phrase.ts";
import type { PlanView, ReportView, ScanView } from "../../src/adapters/inbound/http/present.ts";
import { Fragment } from "react";
import { Commands } from "./Changes.tsx";
import { Disclosure, MIN_PART_WIDTH, Title } from "./ui.tsx";

type Verdict = ReportView["verdict"];

// The verdicts with no proportion bar: a clean scan has none, even with skipped items.
const NO_BAR: ReadonlySet<Verdict> = new Set<Verdict>(["clean"]);

type ReviewBandProps = { readonly scan: ScanView; readonly report: ReportView };

// The verdict: the headline, its context and note, the plan, and the split of the updates.
export function ReviewBand({ scan, report }: ReviewBandProps) {
  return (
    <section className="band" aria-labelledby="review-title" data-verdict={report.verdict}>
      <div className="wrap">
        <p className="eyebrow">
          {scan.repo.owner}/{scan.repo.name}
        </p>
        <Title id="review-title">{report.headline}</Title>
        {report.context && <Context parts={report.context} />}
        {report.note && <p className="note">{report.note}</p>}
        <Plan plan={report.plan} />
        {!NO_BAR.has(report.verdict) && <Split parts={report.bar} />}
      </div>
    </section>
  );
}

type ContextProps = { readonly parts: readonly string[] };

function Context({ parts }: ContextProps) {
  return (
    <p className="context">
      {parts.map((part, index) => (
        <Fragment key={part}>
          {index > 0 && " · "}
          <span>{part}</span>
        </Fragment>
      ))}
    </p>
  );
}

type PlanProps = { readonly plan: PlanView };

// The plan's lines behind a disclosure, marked when a model wrote them.
function Plan({ plan }: PlanProps) {
  return (
    <Disclosure className="sumbox" label={<>Plan {plan.byModel && <span className="badge">AI-written</span>}</>}>
      <ul className="sumtext plan">
        {plan.lines.map((line, index) => (
          <li key={index}>
            <Commands text={line} />
          </li>
        ))}
      </ul>
    </Disclosure>
  );
}

type SplitProps = { readonly parts: readonly BarPart[] };

// One thin bar of updates split by count, and the counts under it; a part with nothing in it is left out.
function Split({ parts }: SplitProps) {
  const shown = parts.filter(({ count }) => count > 0);
  return (
    <div className="split">
      <div className="track" role="img" aria-label={shown.map(({ count, label }) => `${count} ${label}`).join(", ")}>
        {shown.map(({ part, count }) => (
          <i key={part} data-part={part} style={{ flexGrow: count, minWidth: MIN_PART_WIDTH }} />
        ))}
      </div>
      <p className="legend">
        {shown.map(({ part, count, label }) => (
          <span key={part} data-part={part}>
            <b>{count}</b> {label}
          </span>
        ))}
      </p>
    </div>
  );
}
