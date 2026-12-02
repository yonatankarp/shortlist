// The page's addresses: / starts a scan, /scans/<id> follows one.

// The id in the page's address, /scans/<id>. It stays encoded: decoding a malformed escape would throw.
export const scanIdInUrl = (): string | undefined => /^\/scans\/(?<id>[^/]+)$/.exec(location.pathname)?.groups?.id;

// Development only: mock mode's ?mock and ?speed stay on every address the page goes to, so a reload or
// back and forward stay in the scenario.
const KEPT: readonly string[] = Object.freeze(import.meta.env.DEV ? ["mock", "speed"] : []);

// The address of `path`, with the query parameters the page keeps.
export function address(path: string): string {
  const current = new URLSearchParams(location.search);
  const kept = new URLSearchParams();
  for (const name of KEPT) {
    const value = current.get(name);
    if (value !== null) kept.set(name, value);
  }
  return kept.size > 0 ? `${path}?${kept}` : path;
}

// Takes the page to the start page, or to the scan with this id, as a new entry in its history.
export const goToStart = (): void => history.pushState(null, "", address("/"));
export const goToScan = (id: string): void => history.pushState(null, "", address(`/scans/${encodeURIComponent(id)}`));
