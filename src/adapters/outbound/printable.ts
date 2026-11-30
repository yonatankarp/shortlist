// Text from a lockfile or an advisory source, without control characters (terminal escapes and line breaks
// included): one log line it cannot forge or hide, and an advisory summary a model reads as one plain line.
export const printable = (text: string): string => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, "");
