import type { Advisory } from "../../../domain/finding.ts";
import { type AnyChange, type ChangeItem, type Difficulty, Group } from "../../../domain/change.ts";
import { type AnyScan, type FailedStep, NotStarted, ScanKind, type ScanStep, STEPS } from "../../../domain/scan.ts";
import type { RepoAddressScheme } from "../../../domain/repo-ref.ts";
import type { ScanReport, Verdict } from "../../../domain/scan-report.ts";
import type { Skipped } from "../../../domain/skipped.ts";
import { Summary } from "../../../domain/summary.ts";
import { unreachable } from "../../../domain/unreachable.ts";
import {
  changeNote,
  changeTitle,
  codeChangesText,
  DIFFICULTY,
  dropInsText,
  fixesText,
  howText,
  itemPath,
  moreText,
  NO_FIX,
  plainWords,
  shortReasonText,
  type Tone,
  tone,
  warningOf,
} from "./change-phrase.ts";
import { type BarPart, barParts } from "./bar-parts.ts";
import { failureReasons, STEP_LABEL } from "./run-phrase.ts";
import { calmText, contextParts, headline, pastCapText, SKIPPED_HEADING, verdictNote } from "./report-phrase.ts";
import { planText } from "./plan-phrase.ts";
import { skipReason } from "../../skip-reason.ts";

// What GET /api/scans/:id answers and the event stream sends, as the page reads it. Plain frozen objects built field
// by field: JSON.stringify of a domain object drops its getters and prints a Version as an object. A value that does
// not exist is undefined, so it is left out of the JSON. Each object's keys are built in the order its type lists them.

export type AdvisoryView = {
  readonly id: string;
  readonly summary: string;
  readonly plain: string | undefined;
  readonly nofix: string | undefined;
};

export type PackageView = {
  readonly name: string;
  readonly from: string;
  readonly to: string | undefined;
  readonly path: string | undefined;
  readonly advisories: readonly AdvisoryView[];
};

export type ChangeView = {
  readonly key: string;
  readonly title: string;
  readonly risk: string;
  readonly tone: Tone;
  readonly fixes: string;
  readonly difficulty: Difficulty;
  readonly tag: string;
  readonly tagShort: string;
  readonly how: string;
  readonly more: string | undefined;
  readonly note: string | undefined;
  readonly warning: string | undefined;
  readonly packages: readonly PackageView[];
};

// Start here, the rest of Do now with how many drop in, and This week with how many may need code changes.
type ChangeListsView = {
  readonly start: ChangeView | undefined;
  readonly doNow: readonly ChangeView[];
  readonly doNowNote: string | undefined;
  readonly thisWeek: readonly ChangeView[];
  readonly thisWeekNote: string | undefined;
};

export type SkippedItemView = { readonly subject: string; readonly reason: string };
export type SkippedGroupView = { readonly kind: string; readonly items: readonly SkippedItemView[] };
export type PlanView = { readonly lines: readonly string[]; readonly byModel: boolean };

export type ReportView = {
  readonly verdict: Verdict;
  readonly headline: string;
  readonly context: readonly string[] | undefined;
  readonly note: string | undefined;
  readonly calm: string | undefined;
  readonly plan: PlanView;
  readonly bar: readonly BarPart[];
  readonly skippedCount: number;
  readonly pastCap: string | undefined;
} & ChangeListsView & {
    readonly waiting: readonly ChangeView[];
    readonly skipped: readonly SkippedGroupView[];
  };

export type RepoView = { readonly owner: string; readonly name: string; readonly url: string };
export type StepView = { readonly step: ScanStep; readonly label: string };

// What a scan's status adds, every key present, so the JSON has the same keys for every status.
type ProgressView = {
  readonly stepIndex: number | undefined;
  readonly reason: string | undefined;
  readonly report: ReportView | undefined;
};

export type ScanView = {
  readonly id: string;
  readonly repo: RepoView;
  readonly status: ScanKind;
  readonly ended: boolean;
  readonly steps: readonly StepView[];
} & ProgressView;

const explained = ({ id, summary, cweIds }: Advisory, nofix?: string): AdvisoryView =>
  Object.freeze({ id, summary, plain: plainWords(cweIds), nofix });

// A package in a change's Details: its versions, how it came in, and its advisories, unfixed ones marked.
const presentItem = (item: ChangeItem): PackageView =>
  Object.freeze({
    name: item.action.name,
    from: item.action.from.value,
    to: item.action.to?.value,
    path: itemPath(item),
    advisories: Object.freeze([
      ...item.action.advisoriesResolved.map((advisory) => explained(advisory)),
      ...item.action.unfixed.map((advisory) => explained(advisory, NO_FIX)),
    ]),
  });

function presentChange(change: AnyChange): ChangeView {
  const { tag, short } = DIFFICULTY[change.difficulty];
  return Object.freeze({
    key: change.key,
    title: changeTitle(change),
    risk: shortReasonText(change.top),
    tone: tone(change.top),
    fixes: fixesText(change),
    difficulty: change.difficulty,
    tag,
    tagShort: short,
    how: howText(change),
    more: moreText(change),
    note: changeNote(change),
    warning: warningOf(change),
    packages: Object.freeze(change.items.map(presentItem)),
  });
}

const presentAll = (changes: readonly AnyChange[]): readonly ChangeView[] => Object.freeze(changes.map(presentChange));

// Start here holds the first urgent change: the first to do now, or else the first of this week. The urgent changes
// list Do now first, so the rest split by their group.
function presentChanges({ changes }: ScanReport): ChangeListsView {
  const [start, ...rest] = changes;
  const doNow = rest.filter(({ group }) => group === Group.DoNow);
  const thisWeek = rest.filter(({ group }) => group === Group.ThisWeek);
  return {
    start: start && presentChange(start),
    doNow: presentAll(doNow),
    doNowNote: dropInsText(doNow),
    thisWeek: presentAll(thisWeek),
    thisWeekNote: codeChangesText(thisWeek),
  };
}

const presentSkippedItem = (skipped: Skipped): SkippedItemView =>
  Object.freeze({ subject: skipped.subject, reason: skipReason(skipped) });

// Grouped by kind, in the order each kind first appears.
function presentSkipped({ skipped }: ScanReport): readonly SkippedGroupView[] {
  const groups = [...Map.groupBy(skipped, ({ kind }) => kind)].map(([kind, items]) =>
    Object.freeze({ kind: SKIPPED_HEADING[kind], items: Object.freeze(items.map(presentSkippedItem)) }),
  );
  return Object.freeze(groups);
}

// The plan is the model's lines when it wrote them, or else the lines built from the plan's facts.
const presentPlan = (report: ScanReport, { byModel, lines }: Summary): PlanView =>
  Object.freeze({ lines: byModel ? lines : planText(report), byModel });

export function presentReport(report: ScanReport, summary: Summary = Summary.plan()): ReportView {
  return Object.freeze({
    verdict: report.verdict,
    headline: headline(report),
    context: contextParts(report),
    note: verdictNote(report),
    calm: calmText(report),
    plan: presentPlan(report, summary),
    bar: barParts(report),
    skippedCount: report.skipped.length,
    pastCap: pastCapText(report),
    ...presentChanges(report),
    waiting: presentAll(report.canWaitChanges),
    skipped: presentSkipped(report),
  });
}

const presentStep = (step: ScanStep): StepView => Object.freeze({ step, label: STEP_LABEL[step] });

export function presentScan(scan: AnyScan, addresses: RepoAddressScheme): ScanView {
  const { owner, name } = scan.repo;
  return Object.freeze({
    id: scan.id.value,
    repo: Object.freeze({ owner, name, url: addresses.addressOf(scan.repo) }),
    status: scan.kind,
    ended: scan.ended,
    steps: Object.freeze(STEPS.map(presentStep)),
    ...presentProgress(scan, addresses),
  });
}

// An adapter's own format: each status adds its own keys, so the switch narrows the scan to its kind.
function presentProgress(scan: AnyScan, addresses: RepoAddressScheme): ProgressView {
  switch (scan.kind) {
    case ScanKind.Queued:
      return { stepIndex: undefined, reason: undefined, report: undefined };
    case ScanKind.Running:
      return { stepIndex: stepIndexOf(scan.step), reason: undefined, report: undefined };
    case ScanKind.Completed:
      return { stepIndex: stepIndexOf(scan.step), reason: undefined, report: presentReport(scan.report, scan.summary) };
    case ScanKind.Failed:
      return { stepIndex: stepIndexOf(scan.step), reason: scan.failure.match(failureReasons(scan.repo, addresses)), report: undefined };
    default:
      return unreachable(scan);
  }
}

// The index into `steps` the page marks; none for a scan that failed before its first step.
function stepIndexOf(step: FailedStep): number | undefined {
  return step === NotStarted ? undefined : STEPS.indexOf(step);
}
