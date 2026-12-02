import { useEffect, useState } from "react";
import { App } from "../App.tsx";
import { read } from "./mock-address.ts";
import { mockApi } from "./mock-api.ts";
import { scenarioOf } from "./scenario-catalog.ts";
import { AtPlay } from "./scenario-place.ts";
import { Toolbar } from "./Toolbar.tsx";
import { useRefocus } from "./use-refocus.ts";
import { useRemount } from "./use-remount.ts";
import "./mock.css";

// Development only: the real page over a recorded scenario instead of the API, with a toolbar to pick one, set the
// pace and jump. The address holds the whole state, so a link or a reload lands on the same screen.
export function MockMode() {
  const { run, go } = useRemount();
  const [api] = useState(() => mockApi((name) => go({ ...read(), name, at: AtPlay.of() }, "pushState")));
  const refocus = useRefocus();
  const view = read();

  useEffect(() => {
    if (view.at.sendsForm(scenarioOf(view.name))) document.querySelector<HTMLFormElement>("main form")?.requestSubmit();
  }, [run]);

  return (
    <>
      <App key={run} api={api} />
      <Toolbar view={view} go={go} refocus={refocus} />
    </>
  );
}
