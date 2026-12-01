import type { ScanApi } from "./api.ts";
import { Screen } from "./Screen.tsx";
import { useFollowed } from "./use-followed.ts";

// The page: its bar, and the screen of the scan it follows.
type AppProps = { readonly api: ScanApi };

export function App({ api }: AppProps) {
  const { followed, follow, newScan, reveal } = useFollowed(api);
  return (
    <>
      <header className="bar">
        <div className="wrap">
          <span className="brand">Shortlist</span>
          {followed && (
            <button type="button" className="btn" onClick={newScan}>
              New scan
            </button>
          )}
        </div>
      </header>
      <Screen followed={followed} api={api} onStarted={follow} onReveal={reveal} />
    </>
  );
}
