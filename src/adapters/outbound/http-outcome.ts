import { discard, type Fetch, initOf, type RequestOptions } from "./http.ts";
import { parseJson } from "./json.ts";

export const HttpOutcomeKind = {
  Json: "json",
  TimedOut: "timed out",
  Unreachable: "unreachable",
  Refused: "refused",
  Unreadable: "unreadable",
} as const;
export type HttpOutcomeKind = (typeof HttpOutcomeKind)[keyof typeof HttpOutcomeKind];

// What a reader does with each outcome: the JSON of an ok answer, or a failure.
export type OutcomeReader<T> = {
  readonly json: (body: unknown) => T;
  readonly failed: (failure: AnyHttpFailure) => T;
};

// How one request for JSON ended, for a source that must never fail the scan: the caller words each failure itself.
// Like a sealed class: one final class per kind, AnyHttpOutcome is every one of them. Each final class's `of` freezes
// it, since JsonOutcome and RefusedOutcome add a field after this constructor.
export abstract class HttpOutcome<K extends HttpOutcomeKind = HttpOutcomeKind> {
  readonly kind: K;

  protected constructor(kind: K) {
    this.kind = kind;
  }

  abstract read<T>(reader: OutcomeReader<T>): T;
}

// An ok answer, and the JSON it held.
export class JsonOutcome extends HttpOutcome<typeof HttpOutcomeKind.Json> {
  readonly body: unknown;

  private constructor(body: unknown) {
    super(HttpOutcomeKind.Json);
    this.body = body;
  }

  static of(body: unknown): JsonOutcome {
    return Object.freeze(new JsonOutcome(body));
  }

  read<T>(reader: OutcomeReader<T>): T {
    return reader.json(this.body);
  }
}

// A failure reads as itself, whatever its kind.
abstract class HttpFailure<K extends HttpOutcomeKind> extends HttpOutcome<K> {
  read<T>(this: AnyHttpFailure, reader: OutcomeReader<T>): T {
    return reader.failed(this);
  }
}

// No answer came before the timeout.
export class TimedOutOutcome extends HttpFailure<typeof HttpOutcomeKind.TimedOut> {
  private constructor() {
    super(HttpOutcomeKind.TimedOut);
  }

  static of(): TimedOutOutcome {
    return Object.freeze(new TimedOutOutcome());
  }
}

// The request failed before any answer, as a network error does.
export class UnreachableOutcome extends HttpFailure<typeof HttpOutcomeKind.Unreachable> {
  private constructor() {
    super(HttpOutcomeKind.Unreachable);
  }

  static of(): UnreachableOutcome {
    return Object.freeze(new UnreachableOutcome());
  }
}

// An answer that is not ok, a server error included, with its status.
export class RefusedOutcome extends HttpFailure<typeof HttpOutcomeKind.Refused> {
  readonly status: number;

  private constructor(status: number) {
    super(HttpOutcomeKind.Refused);
    this.status = status;
  }

  static of(status: number): RefusedOutcome {
    return Object.freeze(new RefusedOutcome(status));
  }
}

// An ok answer whose body is not JSON, or breaks off while it is read.
export class UnreadableOutcome extends HttpFailure<typeof HttpOutcomeKind.Unreadable> {
  private constructor() {
    super(HttpOutcomeKind.Unreadable);
  }

  static of(): UnreadableOutcome {
    return Object.freeze(new UnreadableOutcome());
  }
}

// Every kind of failure. A switch over it whose default takes `never` stops compiling when a kind is added.
export type AnyHttpFailure = TimedOutOutcome | UnreachableOutcome | RefusedOutcome | UnreadableOutcome;
export type AnyHttpOutcome = JsonOutcome | AnyHttpFailure;

// One request for JSON within the timeout, for a source that must never fail the scan. Nothing is thrown for the
// ways it can fail: they come back as outcomes. The upstream error and body never reach an outcome.
export function fetchJson(fetchFn: Fetch, url: string, options: RequestOptions): Promise<AnyHttpOutcome> {
  const signal = AbortSignal.timeout(options.timeoutMs);
  return fetchFn(url, initOf(options, signal)).then(
    (response) => jsonOutcomeOf(response, signal),
    () => noAnswer(signal),
  );
}

// Our own timeout aborted the request, or else it failed on the way.
const noAnswer = (signal: AbortSignal): AnyHttpFailure => (signal.aborted ? TimedOutOutcome.of() : UnreachableOutcome.of());

// Refused unless ok; else the JSON the body holds. A body that breaks off has timed out when our own timeout aborted
// it, and is unreadable otherwise, as a body that is not JSON is.
async function jsonOutcomeOf(response: Response, signal: AbortSignal): Promise<AnyHttpOutcome> {
  if (!response.ok) {
    await discard(response);
    return RefusedOutcome.of(response.status);
  }
  const text = await response.text().catch(() => undefined);
  if (text === undefined) return brokenOff(signal);
  const body = parseJson(text);
  return body === undefined ? UnreadableOutcome.of() : JsonOutcome.of(body);
}

// A body that broke off: our own timeout aborted it, or else it could not be read.
const brokenOff = (signal: AbortSignal): AnyHttpFailure => (signal.aborted ? TimedOutOutcome.of() : UnreadableOutcome.of());
