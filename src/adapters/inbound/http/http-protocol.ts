// The HTTP facts more than one part of the server answers with.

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
