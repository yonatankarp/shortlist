import type { ChangeView, ReportView, ScanView, SkippedGroupView } from "../../src/adapters/inbound/http/present.ts";
import type { ReactNode } from "react";
import { ChangeRows, Packages } from "./Changes.tsx";
import { Commands } from "./Commands.tsx";
import { ReviewBand } from "./ReviewBand.tsx";
import { Disclosure, Seal, Warn } from "./ui.tsx";

const DO_NOW = 7; // rows under Do now; the rest are folded, so the review fits a 1280 × 900 window

type ReviewProps = { readonly scan: ScanView };

// Every word about the report comes from the API's presenter; the page adds only its own labels and counts.
export function Review({ scan }: ReviewProps) {
  const report = scan.report;
  if (!report) return null;
  return (
    <>
      <ReviewBand scan={scan} report={report} />
      <main className="wrap work">
        {report.start ? <StartHere change={report.start} /> : <Calm text={report.calm} />}
        <div className="stack">
          <DoNow report={report} />
          <Folds report={report} />
          {report.pastCap && <p className="note">{report.pastCap}</p>}
        </div>
      </main>
    </>
  );
}

type ReportProps = { readonly report: ReportView };

// The first DO_NOW Do now changes, under a heading that counts them all.
function DoNow({ report }: ReportProps) {
  const rows = report.doNow.slice(0, DO_NOW);
  if (rows.length === 0) return null;
  return (
    <section aria-labelledby="now-label">
      <h2 className="label head" id="now-label">
        <span>Do now · {report.doNow.length}</span> {report.doNowNote && <span className="meta">{report.doNowNote}</span>}
      </h2>
      <ChangeRows changes={rows} />
    </section>
  );
}

type StartHereProps = { readonly change: ChangeView };

// The first change: how hard it is, what to type, and what else it fixes.
function StartHere({ change }: StartHereProps) {
  return (
    <section aria-labelledby="start-label">
      <h2 className="label" id="start-label">
        Start here
      </h2>
      <article className="start">
        <div className="body">
          <span className="tag" data-difficulty={change.difficulty}>
            {change.tag}
          </span>
          <h3>{change.title}</h3>
          <p className="how">
            <Commands text={change.how} />
          </p>
          {change.more && <p className="win">{change.more}</p>}
          <Disclosure className="details" label="Details">
            <Packages change={change} />
          </Disclosure>
        </div>
        {change.warning && (
          <p className="warn">
            <Warn />
            <span>{change.warning}</span>
          </p>
        )}
      </article>
    </section>
  );
}

type CalmProps = { readonly text: string | undefined };

function Calm({ text }: CalmProps) {
  return (
    <section className="calm" aria-label="Result">
      <Seal ok />
      <p>{text}</p>
    </section>
  );
}

// A folded row: what its button says, and what it opens to. `count` is how many it holds.
type FoldItem = { readonly key: string; readonly count: number; readonly label: ReactNode; readonly content: ReactNode };

// "N more to do now", "This week · N updates", "N can wait" and "N skipped · Why", in that order.
function foldsOf(report: ReportView): readonly FoldItem[] {
  const more = report.doNow.slice(DO_NOW);
  const { thisWeek, waiting, skippedCount } = report;
  return [
    { key: "more", count: more.length, label: <span className="t">{more.length} more to do now</span>, content: <ChangeRows changes={more} /> },
    { key: "week", count: thisWeek.length, label: <ThisWeekLabel week={thisWeek} note={report.thisWeekNote} />, content: <ChangeRows changes={thisWeek} /> },
    { key: "waiting", count: waiting.length, label: <span className="t">{waiting.length} can wait</span>, content: <ChangeRows changes={waiting} /> },
    { key: "skipped", count: skippedCount, label: <SkippedLabel count={skippedCount} />, content: <Skipped groups={report.skipped} /> },
  ];
}

// Each fold, folded; a fold with nothing in it is left out, and so is the list when every fold is.
function Folds({ report }: ReportProps) {
  const folds = foldsOf(report).filter(({ count }) => count > 0);
  if (folds.length === 0) return null;
  return (
    <section aria-label="Everything else">
      <ul className="list fold">
        {folds.map(({ key, label, content }) => (
          <li key={key}>
            <Disclosure className="row" label={label}>
              {content}
            </Disclosure>
          </li>
        ))}
      </ul>
    </section>
  );
}

type ThisWeekLabelProps = { readonly week: readonly ChangeView[]; readonly note: string | undefined };

function ThisWeekLabel({ week, note }: ThisWeekLabelProps) {
  return (
    <>
      <span className="t">
        This week · {week.length} {week.length === 1 ? "update" : "updates"}
      </span>{" "}
      {note && <span className="side">{note}</span>}
    </>
  );
}

type SkippedLabelProps = { readonly count: number };

function SkippedLabel({ count }: SkippedLabelProps) {
  return (
    <>
      <span className="t">{count} skipped</span> <span className="side">Why</span>
    </>
  );
}

type SkippedProps = { readonly groups: readonly SkippedGroupView[] };

function Skipped({ groups }: SkippedProps) {
  return (
    <div className="more skipped">
      {groups.map(({ kind, items }) => (
        <div key={kind}>
          <h3>{kind}</h3>
          <ul>
            {items.map(({ subject, reason }, index) => (
              // the same name and reason can be listed twice, e.g. a git dependency at two lockfile keys
              <li key={index}>
                <strong>{subject}</strong> {reason}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}
