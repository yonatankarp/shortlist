import type { AnyChange } from "./change.ts";
import type { ScanReport } from "./scan-report.ts";

// A change a model's line may name, and the marker it names it by.
export type MarkedChange = { readonly marker: string; readonly name: string; readonly change: AnyChange };

// The Fix first changes that change a package, in the report's order, marked "[1]", "[2]" and so on. A refresh changes
// no one package, so it has no marker. The model is sent each marker with its change, and a line's markers become the
// package names, so every name a model's line shows is the report's own.
export function markedChanges({ changes }: ScanReport): readonly MarkedChange[] {
  const named = changes.flatMap((change) => (change.name === undefined ? [] : [{ name: change.name, change }]));
  return Object.freeze(named.map(({ name, change }, at) => Object.freeze({ marker: `[${at + 1}]`, name, change })));
}
