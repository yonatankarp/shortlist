// What more than one part of the server uses: the status codes, the error body, a cache header, the URL limit and
// the scan routes' request type.

// The HTTP status codes this server answers with.
export const Status = {
  Ok: 200,
  Accepted: 202,
  BadRequest: 400,
  Forbidden: 403,
  NotFound: 404,
  TooLarge: 413,
  UnsupportedType: 415,
  ServerError: 500,
} as const;

export const NO_CACHE = "no-cache";

export const MAX_URL_LENGTH = 2048; // longer than any repository URL, and what browsers and servers commonly accept

// Every error answer's body.
export type ErrorBody = { readonly message: string };

export const errorBody = (message: string): ErrorBody => Object.freeze({ message });

type ScanIdParams = { readonly id: string };
export type ScanRequest = { Params: ScanIdParams };
