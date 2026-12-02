import type { AdvisoryView, ChangeView, PackageView } from "../../src/adapters/inbound/http/present.ts";
import { Disclosure } from "./ui.tsx";

type ChangeRowsProps = { readonly changes: readonly ChangeView[] };

// One line per change, each opening its Details.
export function ChangeRows({ changes }: ChangeRowsProps) {
  return (
    <ul className="list changes">
      {changes.map((change) => (
        <li key={change.key}>
          <Disclosure className="row" label={<RowLabel change={change} />}>
            <Packages change={change} warning />
          </Disclosure>
        </li>
      ))}
    </ul>
  );
}

type ChangeProps = { readonly change: ChangeView };

// A change's risk, title, what it fixes and how hard it is. When the list is narrow the risk is only its dot and the
// difficulty its short form; screen readers always hear the words.
function RowLabel({ change }: ChangeProps) {
  return (
    <>
      <span className="risk">
        <i className={`dot ${change.tone}`} />
        <span>{change.risk}</span>
      </span>
      <span className="t">{change.title}</span>
      <span className="fx">{change.fixes}</span>
      <span className="tag" data-difficulty={change.difficulty}>
        <span className="long">{change.tag}</span>
        <span className="short" aria-hidden="true">
          {change.tagShort}
        </span>
      </span>
    </>
  );
}

type PackagesProps = ChangeProps & { readonly warning?: boolean };

// A change's Details: its note, its warning when asked for, and each package it fixes.
export function Packages({ change, warning = false }: PackagesProps) {
  return (
    <div className="more">
      {change.note && <p>{change.note}</p>}
      {warning && change.warning && <p className="warning">{change.warning}</p>}
      <ul className="pkgs">
        {change.packages.map((pkg) => (
          <Package key={`${pkg.name}@${pkg.from}`} pkg={pkg} />
        ))}
      </ul>
    </div>
  );
}

type PackageProps = { readonly pkg: PackageView };

// A package: its versions, how it came in when it has a way in, and each advisory in plain words and its own.
function Package({ pkg }: PackageProps) {
  return (
    <li className="pkg">
      <p className="pn">
        <b>{pkg.name}</b> <span>{pkg.to ? `${pkg.from} → ${pkg.to}` : pkg.from}</span>
      </p>
      {pkg.path && <p className="via">{pkg.path}</p>}
      <ul className="advisories">
        {pkg.advisories.map((advisory) => (
          <Advisory key={advisory.id} advisory={advisory} />
        ))}
      </ul>
    </li>
  );
}

type AdvisoryProps = { readonly advisory: AdvisoryView };

function Advisory({ advisory: { id, plain, summary, nofix } }: AdvisoryProps) {
  return (
    <li>
      <span className="id">{id}</span>
      <span className="sum">
        {plain && <span className="plain">{plain}</span>} <span>{summary}</span> {nofix && <span className="nofix">{nofix}</span>}
      </span>
    </li>
  );
}
