import { type AnyFailure, UnexpectedFailure } from "../domain/failure.ts";

// Why a scan cannot go on, in terms the customer can act on. Adapters throw it with safe fields only: its message is
// the kind, never anything an upstream sent.
export class ScanFailure extends Error {
  readonly failure: AnyFailure;

  constructor(failure: AnyFailure) {
    super(failure.kind);
    this.name = "ScanFailure";
    this.failure = failure;
    Object.freeze(this);
  }
}

// What a thrown error means for the scan: a ScanFailure's failure, anything else unexpected.
export const failureOf = (error: unknown): AnyFailure =>
  error instanceof ScanFailure ? error.failure : UnexpectedFailure.of();
