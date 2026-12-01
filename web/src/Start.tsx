import { type FormEvent, useState } from "react";
import type { ScanView } from "../../src/adapters/inbound/http/present.ts";
import type { ScanApi } from "./api.ts";
import { StartPreview } from "./StartPreview.tsx";

// What starts a scan: the API, and what the page does with the scan once it started.
export type Starts = { readonly api: ScanApi; readonly onStarted: (scan: ScanView) => void };

// While a scan starts: busy until the page follows it, or the error it was refused with.
type Starting = { readonly error: string | undefined; readonly busy: boolean; readonly start: (url: string) => Promise<void> };

export function useStart({ api, onStarted }: Starts): Starting {
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const start = async (url: string) => {
    setBusy(true);
    setError(undefined);
    try {
      onStarted(await api.start(url));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
      setBusy(false);
    }
  };
  return { error, busy, start };
}

const URL_FIELD = "repository-url";
const URL_ERROR = "repository-url-error";

export function Start(starts: Starts) {
  const starting = useStart(starts);
  return (
    <main className="wrap hero" aria-labelledby="start-title">
      <h1 id="start-title">Which dependency updates come first?</h1>
      <p className="lede">Paste a public GitHub repository. We check its npm packages and list the updates to make first, and why.</p>
      <UrlForm starting={starting} />
      {starting.error && (
        <p id={URL_ERROR} className="error" role="alert">
          {starting.error}
        </p>
      )}
      <StartPreview />
    </main>
  );
}

type UrlFormProps = { readonly starting: Starting };

// The repository URL and Scan; the field is marked invalid while the last start's error shows.
function UrlForm({ starting: { error, busy, start } }: UrlFormProps) {
  const [url, setUrl] = useState("");
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    await start(url);
  };
  return (
    <form onSubmit={submit}>
      <label className="sr-only" htmlFor={URL_FIELD}>
        GitHub repository URL
      </label>
      <div className="field">
        <input
          id={URL_FIELD}
          type="text"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="github.com/owner/name"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          aria-invalid={error !== undefined}
          aria-describedby={error ? URL_ERROR : undefined}
        />
        <button type="submit" className="btn primary" disabled={busy}>
          Scan
        </button>
      </div>
    </form>
  );
}
