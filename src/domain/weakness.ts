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

// A weakness and the CWE ids that name it.
type WeaknessRule = { readonly weakness: Weakness; readonly cweIds: readonly string[] };

// An advisory gets the weakness of the first rule naming one of its ids, so specific weaknesses come before generic
// ones: an advisory naming both gets the specific one.
const WEAKNESSES: readonly WeaknessRule[] = [
  { weakness: Weakness.Objects, cweIds: ["CWE-1321", "CWE-915"] },
  { weakness: Weakness.Code, cweIds: ["CWE-94", "CWE-95", "CWE-1336"] },
  { weakness: Weakness.Commands, cweIds: ["CWE-78", "CWE-77", "CWE-88"] },
  { weakness: Weakness.Deserialization, cweIds: ["CWE-502"] },
  { weakness: Weakness.Database, cweIds: ["CWE-89"] },
  { weakness: Weakness.Browser, cweIds: ["CWE-79"] },
  { weakness: Weakness.Files, cweIds: ["CWE-22", "CWE-23", "CWE-59", "CWE-61"] },
  { weakness: Weakness.Requests, cweIds: ["CWE-918"] },
  { weakness: Weakness.Redirect, cweIds: ["CWE-601"] },
  { weakness: Weakness.Access, cweIds: ["CWE-287", "CWE-290", "CWE-285", "CWE-306", "CWE-863"] },
  { weakness: Weakness.CrossSite, cweIds: ["CWE-352"] },
  { weakness: Weakness.Leak, cweIds: ["CWE-200", "CWE-201", "CWE-209", "CWE-532"] },
  { weakness: Weakness.Guessable, cweIds: ["CWE-330", "CWE-338"] },
  { weakness: Weakness.Types, cweIds: ["CWE-843"] },
  {
    weakness: Weakness.Freeze,
    cweIds: ["CWE-1333", "CWE-400", "CWE-405", "CWE-407", "CWE-409", "CWE-770", "CWE-789", "CWE-835", "CWE-1050"],
  },
  { weakness: Weakness.Crash, cweIds: ["CWE-248", "CWE-674", "CWE-703", "CWE-754"] },
];

// The weakness of the first rule naming one of the ids; none for ids no rule names.
export const weaknessOf = (cweIds: readonly string[]): Weakness | undefined =>
  WEAKNESSES.find((rule) => rule.cweIds.some((id) => cweIds.includes(id)))?.weakness;

// The few themes a plan names, each grouping weaknesses that do the same harm.
export const Theme = {
  Outage: "outage",
  RunCode: "run code",
  Files: "files",
  Objects: "objects",
  Browser: "browser",
} as const;
export type Theme = (typeof Theme)[keyof typeof Theme];

// A theme and the weaknesses it groups.
type ThemeRule = { readonly theme: Theme; readonly weaknesses: readonly Weakness[] };

// A weakness gets the theme of the first rule grouping it; the other weaknesses have none.
const THEMES: readonly ThemeRule[] = [
  { theme: Theme.Outage, weaknesses: [Weakness.Freeze, Weakness.Crash] },
  { theme: Theme.RunCode, weaknesses: [Weakness.Code, Weakness.Commands, Weakness.Deserialization] },
  { theme: Theme.Files, weaknesses: [Weakness.Files] },
  { theme: Theme.Objects, weaknesses: [Weakness.Objects] },
  { theme: Theme.Browser, weaknesses: [Weakness.Browser] },
];

export const themeOf = (cweIds: readonly string[]): Theme | undefined => {
  const weakness = weaknessOf(cweIds);
  return weakness && THEMES.find(({ weaknesses }) => weaknesses.includes(weakness))?.theme;
};
