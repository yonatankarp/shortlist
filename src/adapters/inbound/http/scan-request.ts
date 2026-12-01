// What a request to the scan API looks like: the body that starts a scan, and the id that names one.

export const MAX_URL_LENGTH = 2048; // longer than any repository URL, and what browsers and servers commonly accept
export const BODY_LIMIT = 4 * 1024; // a URL of at most MAX_URL_LENGTH characters, as JSON

export const CREATE_BODY = {
  type: "object",
  required: ["url"],
  properties: { url: { type: "string", maxLength: MAX_URL_LENGTH } },
  additionalProperties: false,
} as const;

type StartBody = { readonly url: string };
export type StartRequest = { Body: StartBody };

type ScanIdParams = { readonly id: string };
export type ScanRequest = { Params: ScanIdParams };
