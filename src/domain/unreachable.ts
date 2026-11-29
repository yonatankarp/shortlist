// The default of a switch over a closed set of values. Its parameter is `never`, so a case left out is a type error.
export function unreachable(value: never): never {
  throw new Error(`No case for ${String(value)}.`);
}
