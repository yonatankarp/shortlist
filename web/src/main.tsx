import { type ReactNode, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { httpScanApi } from "./api.ts";
import { App } from "./App.tsx";
import "./styles.css";

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no #root element.");
const show = (page: ReactNode) => createRoot(root).render(<StrictMode>{page}</StrictMode>);

function showPage(): void {
  show(<App api={httpScanApi} />);
}

showPage();
