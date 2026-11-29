// What an advisory's weakness lets an attacker do, from the CWE ids it names. The presenter words each one.
export const Weakness = {
  Objects: "objects",
  Code: "code",
  Commands: "commands",
  Deserialization: "deserialization",
  Database: "database",
  Browser: "browser",
  Files: "files",
  Requests: "requests",
  Redirect: "redirect",
  Access: "access",
  CrossSite: "cross-site",
  Leak: "leak",
  Guessable: "guessable",
  Types: "types",
  Freeze: "freeze",
  Crash: "crash",
} as const;
export type Weakness = (typeof Weakness)[keyof typeof Weakness];

// Specific weaknesses before generic ones, so an advisory naming both gets the specific one.
const IDS: readonly (readonly [Weakness, readonly string[]])[] = [
  [Weakness.Objects, ["CWE-1321", "CWE-915"]],
  [Weakness.Code, ["CWE-94", "CWE-95", "CWE-1336"]],
  [Weakness.Commands, ["CWE-78", "CWE-77", "CWE-88"]],
  [Weakness.Deserialization, ["CWE-502"]],
  [Weakness.Database, ["CWE-89"]],
  [Weakness.Browser, ["CWE-79"]],
  [Weakness.Files, ["CWE-22", "CWE-23", "CWE-59", "CWE-61"]],
  [Weakness.Requests, ["CWE-918"]],
  [Weakness.Redirect, ["CWE-601"]],
  [Weakness.Access, ["CWE-287", "CWE-290", "CWE-285", "CWE-306", "CWE-863"]],
  [Weakness.CrossSite, ["CWE-352"]],
  [Weakness.Leak, ["CWE-200", "CWE-201", "CWE-209", "CWE-532"]],
  [Weakness.Guessable, ["CWE-330", "CWE-338"]],
  [Weakness.Types, ["CWE-843"]],
  [
    Weakness.Freeze,
    ["CWE-1333", "CWE-400", "CWE-405", "CWE-407", "CWE-409", "CWE-770", "CWE-789", "CWE-835", "CWE-1050"],
  ],
  [Weakness.Crash, ["CWE-248", "CWE-674", "CWE-703", "CWE-754"]],
];

// The first weakness the table knows, by its order; none for ids it does not know.
export const weaknessOf = (cweIds: readonly string[]): Weakness | undefined =>
  IDS.find(([, ids]) => ids.some((id) => cweIds.includes(id)))?.[0];

// The few themes a plan names, each grouping weaknesses that do the same harm.
export const Theme = {
  Outage: "outage",
  RunCode: "run code",
  Files: "files",
  Objects: "objects",
  Browser: "browser",
} as const;
export type Theme = (typeof Theme)[keyof typeof Theme];

const THEME: Partial<Readonly<Record<Weakness, Theme>>> = {
  [Weakness.Freeze]: Theme.Outage,
  [Weakness.Crash]: Theme.Outage,
  [Weakness.Code]: Theme.RunCode,
  [Weakness.Commands]: Theme.RunCode,
  [Weakness.Deserialization]: Theme.RunCode,
  [Weakness.Files]: Theme.Files,
  [Weakness.Objects]: Theme.Objects,
  [Weakness.Browser]: Theme.Browser,
};

export const themeOf = (cweIds: readonly string[]): Theme | undefined => {
  const weakness = weaknessOf(cweIds);
  return weakness && THEME[weakness];
};
