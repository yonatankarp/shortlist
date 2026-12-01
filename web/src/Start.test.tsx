import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import { queued } from "../../test/page-fixtures.ts";
import { Start } from "./Start.tsx";
import { FakeScanApi, submitUrl } from "./test-support.ts";

afterEach(cleanup);

// A start that never answers.
const pending = (): Promise<ScanView> => new Promise(() => {});

const field = () => screen.getByLabelText("GitHub repository URL");
const scanButton = () => screen.getByRole("button", { name: "Scan" }) as HTMLButtonElement;

describe("the start page", () => {
  test("starts a scan of the URL typed, and hands the started scan on", async () => {
    const started = queued();
    const urls: string[] = [];
    const handed: ScanView[] = [];
    const api = new FakeScanApi(async (url) => {
      urls.push(url);
      return started;
    });
    render(<Start api={api} onStarted={(scan) => handed.push(scan)} />);
    submitUrl("github.com/expressjs/express");
    await waitFor(() => expect(handed).toEqual([started]));
    expect(urls).toEqual(["github.com/expressjs/express"]);
  });

  test("Scan is disabled while the scan starts", () => {
    render(<Start api={new FakeScanApi(pending)} onStarted={() => {}} />);
    submitUrl("github.com/expressjs/express");
    expect(scanButton().disabled).toBe(true);
  });

  test("a refused URL shows the API's message, marks the field invalid, and Scan works again", async () => {
    const message = "Only github.com repositories can be scanned.";
    render(<Start api={new FakeScanApi(() => Promise.reject(new Error(message)))} onStarted={() => {}} />);
    expect(field().getAttribute("aria-invalid")).toBe("false");
    submitUrl("example.com/a/b");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(message);
    expect(field().getAttribute("aria-invalid")).toBe("true");
    expect(field().getAttribute("aria-describedby")).toBe(alert.id);
    expect(scanButton().disabled).toBe(false);
  });

  test("shows the example review under the field", () => {
    render(<Start api={new FakeScanApi(pending)} onStarted={() => {}} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Which dependency updates come first?");
    expect(document.querySelector("main .preview")).toBeTruthy();
  });
});
