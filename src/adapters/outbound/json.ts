// For reading JSON from outside, whose shape is checked before use.
export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

// The JSON value in the text; undefined, which no JSON text holds, when it is not JSON.
export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
