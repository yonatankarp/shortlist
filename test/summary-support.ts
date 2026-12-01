// The reports and the model's line the tests of the summary, its line check, its markers and the model's facts share.
import { Severity } from "../src/domain/severity.ts";
import { ejsTemplateInjection } from "./domain-fixtures.ts";
import { finding, fixedIn, way } from "./domain-support.ts";
import { reportOf } from "./presenter-support.ts";

// ejs 1.0.0 → 3.1.7, resolving GHSA-phwq-j96m-2c2q, whose CVE alias is CVE-2022-29078.
export const EJS = reportOf([ejsTemplateInjection()]);

// A line a model may write about EJS, grounded in its report, and the same line as the page shows it.
export const GROUNDED = "Update [1] from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";
export const GROUNDED_SHOWN = "Update ejs from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";

// minimist through mkdirp, which a refresh fixes, then marked, a direct update: the refresh comes first and changes no
// one package, so marked's update is the first change a marker names, "[1]".
export const REFRESH_FIRST = reportOf([
  finding({ name: "minimist", version: "1.2.5", severity: Severity.Critical, direct: false, ways: [way("mkdirp@0.5.5 ^0.5.0", "minimist@1.2.5 ^1.2.5")], wanted: ["^1.2.5"], ranges: fixedIn("1.2.6") }),
  finding({ name: "marked", version: "0.3.5", ranges: fixedIn("4.0.10") }),
]);
