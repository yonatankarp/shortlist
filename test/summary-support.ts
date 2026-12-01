// The report and the model's line the tests of the summary and of its line check share.
import { ejsTemplateInjection } from "./domain-fixtures.ts";
import { reportOf } from "./presenter-support.ts";

// ejs 1.0.0 → 3.1.7, resolving GHSA-phwq-j96m-2c2q, whose CVE alias is CVE-2022-29078.
export const EJS = reportOf([ejsTemplateInjection()]);

// A line a model may write about EJS, grounded in its report, and the same line as the page shows it.
export const GROUNDED = "Update [1] from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";
export const GROUNDED_SHOWN = "Update ejs from 1.0.0 to 3.1.7 first: it closes GHSA-phwq-j96m-2c2q, a critical issue in runtime code.";
