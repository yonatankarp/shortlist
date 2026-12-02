import { type RefObject, useEffect, useRef } from "react";

// Development only. Each new screen focuses its heading. After a toolbar choice, which sets the element to go back
// to, the focus goes back to the toolbar, until the next key or click.
export function useRefocus(): RefObject<HTMLElement | null> {
  const refocus = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const back = ({ target }: FocusEvent) => {
      if (target instanceof HTMLHeadingElement) refocus.current?.focus();
    };
    const done = () => {
      refocus.current = null;
    };
    addEventListener("focusin", back);
    addEventListener("keydown", done, true);
    addEventListener("pointerdown", done, true);
    return () => {
      removeEventListener("focusin", back);
      removeEventListener("keydown", done, true);
      removeEventListener("pointerdown", done, true);
    };
  }, []);
  return refocus;
}
