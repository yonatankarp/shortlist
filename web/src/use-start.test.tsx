import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, test } from "vitest";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import { queued } from "../../test/page-fixtures.ts";
import { FakeScanApi } from "./test-support.ts";
import { useStart } from "./use-start.ts";

afterEach(cleanup);

describe("useStart", () => {
  test("starts a scan of the URL given and hands the started scan on, staying busy until the page follows it", async () => {
    const started = queued();
    const urls: string[] = [];
    const handed: ScanView[] = [];
    const api = new FakeScanApi(async (url) => {
      urls.push(url);
      return started;
    });
    const { result } = renderHook(() => useStart({ api, onStarted: (scan) => handed.push(scan) }));
    expect([result.current.busy, result.current.error]).toEqual([false, undefined]);
    await act(() => result.current.start("github.com/expressjs/express"));
    expect([urls, handed]).toEqual([["github.com/expressjs/express"], [started]]);
    expect(result.current.busy).toBe(true);
  });

  test("a refused start gives the API's message and is no longer busy; the next start clears it", async () => {
    const answers = [Promise.reject(new Error("Only github.com repositories can be scanned.")), new Promise<ScanView>(() => {})];
    const { result } = renderHook(() => useStart({ api: new FakeScanApi(() => answers.shift() as Promise<ScanView>), onStarted: () => {} }));
    await act(() => result.current.start("example.com/a/b"));
    expect([result.current.busy, result.current.error]).toEqual([false, "Only github.com repositories can be scanned."]);
    act(() => void result.current.start("github.com/expressjs/express"));
    expect([result.current.busy, result.current.error]).toEqual([true, undefined]);
  });
});
