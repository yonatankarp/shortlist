import { type ReactNode, useEffect, useId, useRef, useState } from "react";

type TitleProps = { readonly id: string; readonly children: ReactNode };

// A screen's heading, focused when the screen appears, so a screen reader announces where the customer is.
export function Title({ id, children }: TitleProps) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => ref.current?.focus(), []);
  return (
    <h1 id={id} ref={ref} tabIndex={-1}>
      {children}
    </h1>
  );
}

type DisclosureProps = { readonly label: ReactNode; readonly className: string; readonly children: ReactNode };

// A button that shows its content below it. The content is rendered only while open, so a long list costs nothing
// until it is asked for.
export function Disclosure({ label, className, children }: DisclosureProps) {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <>
      <button type="button" className={className} aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => setOpen(!open)}>
        {label}
        <Icon className="icon chev" d={CHEVRON} />
      </button>
      {open && <div id={id}>{children}</div>}
    </>
  );
}

// Each icon is a path drawn on the same 24 by 24 grid.
const VIEW_BOX = "0 0 24 24";
export const CHECK = "M5 12.5l4.5 4.5L19 7.5";
export const CROSS = "M7 7l10 10M17 7 7 17";
export const WARN = "M12 3.8 2.6 20h18.8L12 3.8zM12 10v4.4M12 17.4v.2";
const CHEVRON = "M9 5.5 15.5 12 9 18.5";

// The least width of a part of a proportion bar, so one skipped item still shows beside hundreds of the others.
export const MIN_PART_WIDTH = "4px";

type IconProps = { readonly d: string; readonly className?: string };

export function Icon({ d, className = "icon" }: IconProps) {
  return (
    <svg className={className} viewBox={VIEW_BOX} aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

export const Warn = () => <Icon d={WARN} />;

type SealProps = { readonly ok: boolean };

// The end of a scan: a check or an X in a circle that draws itself once.
export function Seal({ ok }: SealProps) {
  return (
    <span className={`seal ${ok ? "ok" : "fail"}`} aria-hidden="true">
      <svg viewBox={VIEW_BOX}>
        <path d={ok ? CHECK : CROSS} />
      </svg>
    </span>
  );
}
