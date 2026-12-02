import type { ScanView } from "../../../src/adapters/inbound/http/present.ts";

// Development only. A scenario is the answer to the start and the states the stream sends, written by
// `npm run mock:scenarios` from the real presenter. `after` counts ticks before a state; `gone` is the stream
// closing before the scan ended. Types only, so the generator, which runs in Node, can share them.
export type Played = { readonly after: number; readonly scan: ScanView } | { readonly after: number; readonly gone: true };
export type Scenario = { readonly about: string; readonly refused?: string; readonly states: readonly Played[] };
