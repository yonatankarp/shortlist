import type { ReactNode } from "react";
import { PreviewBand } from "./PreviewBand.tsx";

const FOLDS: readonly string[] = ["6 more to do now", "This week · 6", "60 can wait", "1 skipped"];

// The start page's example: a small copy of the review screen that builds itself once and rests on its last frame.
// Its content is fixed, the review a scan of OWASP/NodeGoat gives. Decorative: screen readers hear one sentence.
export function StartPreview() {
  return (
    <div className="preview">
      <p className="sr-only">Example result for OWASP/NodeGoat: remove 1 malicious package, then make 19 updates.</p>
      <div className="frame" aria-hidden="true">
        <PreviewBand />
        <div className="mplan">
          <PreviewStart />
          <div>
            <p className="lab a-do">
              Do now · 13<span className="meta">7 drop-in</span>
            </p>
            <PreviewRows />
            <PreviewFolds />
          </div>
        </div>
      </div>
    </div>
  );
}

function PreviewStart() {
  return (
    <div>
      <p className="lab a-start">Start here</p>
      <div className="mcard a-start">
        <span className="tag a-tag0" data-difficulty="remove">
          Remove
        </span>
        <b>Remove fsevents 1.2.9</b>
        <p>
          Refresh package-lock.json with <code>npm update</code>.
        </p>
        <p className="win">The same refresh fixes 13 more urgent packages.</p>
      </div>
    </div>
  );
}

function PreviewRows() {
  return (
    <ul className="mlist a-do">
      <PreviewRow className="a-r1" title="Update underscore to 1.13.8" fixes="2 issues">
        <span className="tag a-t1" data-difficulty="drop-in">
          Drop-in
        </span>
      </PreviewRow>
      <PreviewRow className="a-r2" title="Update mongodb to 3.1.13" fixes="fixes bson · 3 issues">
        <span className="tag a-t2" data-difficulty="code-changes">
          <span className="long">May need code changes</span>
          <span className="short">Code changes</span>
        </span>
      </PreviewRow>
      <PreviewRow className="a-r3" title="Replace swig 1.4.2" fixes="fixes minimist, uglify-js · 4 issues">
        <span className="tag a-t3">No fix yet</span>
      </PreviewRow>
    </ul>
  );
}

// A row of the example's Do now: its title, what it fixes, and its tag, the children.
type PreviewRowProps = { readonly className: string; readonly title: string; readonly fixes: string; readonly children: ReactNode };

function PreviewRow({ className, title, fixes, children }: PreviewRowProps) {
  return (
    <li className={className}>
      <div className="mrow">
        <i className="dot critical" />
        <span className="t">{title}</span>
        <span className="fx">{fixes}</span>
        {children}
      </div>
    </li>
  );
}

function PreviewFolds() {
  return (
    <ul className="mlist mfold a-fold">
      {FOLDS.map((fold) => (
        <li key={fold}>
          <div className="mrow">
            {fold}
            <span className="chv">›</span>
          </div>
        </li>
      ))}
    </ul>
  );
}
