// Text from a lockfile or an advisory source, made safe for one log line: no control characters (terminal escapes
// and line breaks included), so it cannot forge or hide a line.
export const printable = (text: string): string => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, "");
