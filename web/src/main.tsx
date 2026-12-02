import { type ReactNode, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { httpScanApi } from "./api.ts";
import { App } from "./App.tsx";
import "./styles.css";

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no #root element.");
const show = (page: ReactNode) => createRoot(root).render(<StrictMode>{page}</StrictMode>);

function showPage(): void {
  // Development only: ?mock plays recorded scans instead of calling the API, with a toolbar over the page. The build
  // drops this branch, and the mock module, its toolbar and its scenarios with it.
  if (import.meta.env.DEV && new URLSearchParams(location.search).has("mock")) {
    void import("./mock/mock-mode.tsx").then(({ MockMode }) => show(<MockMode />));
    return;
  }
  show(<App api={httpScanApi} />);
}

showPage();
