import { type RefObject, useEffect } from "react";

// Development only: room below every screen, so its end can always scroll clear of the toolbar.

const ROOM_BELOW_PX = 32; // between the end of a screen and the toolbar

// Pads the page below by the toolbar's height and ROOM_BELOW_PX as the toolbar resizes, and takes the padding back
// when the toolbar goes.
export function useRoomBelow(bar: RefObject<HTMLElement | null>): void {
  useEffect(() => {
    const aside = bar.current;
    if (!aside) return;
    const fit = new ResizeObserver(() => {
      document.body.style.paddingBottom = `${aside.offsetHeight + ROOM_BELOW_PX}px`;
    });
    fit.observe(aside);
    return () => {
      fit.disconnect();
      document.body.style.paddingBottom = "";
    };
  }, []);
}
