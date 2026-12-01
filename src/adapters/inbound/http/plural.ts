// A count and its noun: "1 package", "2 packages".
export const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;
