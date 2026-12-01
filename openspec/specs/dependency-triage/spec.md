# dependency-triage Specification

## Purpose

For a public GitHub repository, answer one question: which npm dependency updates to make first, and why, with each urgent update's one plain reason and, for a package the repository did not add itself, the direct dependency it comes in through.

## Requirements

### Requirement: A scan starts from a public GitHub repository URL
`POST /api/scans` with `{ "url": "<repository URL>" }` SHALL accept a github.com repository URL. On success it SHALL answer 202 with a `Location` header of `/api/scans/<id>` and the scan's current state. A URL that is not a github.com repository, or one that carries credentials, SHALL be refused with 400 and a message saying what to paste instead.

#### Scenario: Scan accepted
- **WHEN** `https://github.com/expressjs/express` is posted
- **THEN** the answer is 202, `Location` is `/api/scans/<id>`, and the scan is queued or running

#### Scenario: Not a repository
- **WHEN** `https://github.com/expressjs` is posted
- **THEN** the answer is 400 with a message asking for the repository's own URL

#### Scenario: Credentials in the URL
- **WHEN** `https://user:token@github.com/expressjs/express` is posted
- **THEN** the answer is 400, and the message does not repeat any part of the URL

### Requirement: A repository's unfinished scan is reused
Starting a scan of a repository that already has one queued or running SHALL return that scan instead of starting another, so a double click or a page refresh scans the repository once. `POST /api/scans` SHALL then answer 200 instead of 202, with the same `Location` header and the scan's current state. Owner and name SHALL match ignoring case, as on GitHub. A completed or failed scan SHALL NOT be reused, and another repository's scan SHALL NOT be affected.

#### Scenario: Started again while unfinished
- **WHEN** `https://github.com/expressjs/express` is posted twice, and the first scan is still queued or running
- **THEN** the first answer is 202, the second is 200 with the same `Location`, and both name the same scan

#### Scenario: Earlier scan ended
- **WHEN** the repository's last scan completed or failed, and its URL is posted again
- **THEN** the answer is 202 with a new scan

### Requirement: A scan's progress is shown in named steps
`GET /api/scans/:id` SHALL return the scan's status: queued, running, completed or failed. A running scan SHALL also return its step, each step a stable code with its words: "Reading package-lock.json", "Looking up advisories", "Checking known exploited", "Finding the right updates", "Ranking" or "Writing the summary". The scan SHALL also say whether it has ended. A failed scan SHALL return a reason the customer can act on, naming OSV.dev or the KEV catalog when that source cannot be reached, times out, or refuses (a 429 included).

#### Scenario: Running
- **WHEN** a scan is looking up advisories
- **THEN** its status is running and its step is "Looking up advisories"

#### Scenario: No npm lockfile
- **WHEN** the repository has no `package-lock.json` at its root
- **THEN** the scan fails, and its reason says only npm's `package-lock.json` is read

#### Scenario: Rate limited
- **WHEN** GitHub answers 429, or 403 with `x-ratelimit-remaining: 0` or a `retry-after` header
- **THEN** the scan fails with the reason "GitHub is rate-limiting requests. Setting GITHUB_TOKEN raises the limit; try again in an hour."

### Requirement: A failed scan keeps its step
A failed scan SHALL still return the index of the step it stopped at, when it had started, so the page can mark that step.

#### Scenario: Failed at a step
- **WHEN** a scan fails while looking up advisories
- **THEN** its status is failed and its step index is 1

### Requirement: Progress is streamed as server-sent events
`GET /api/scans/:id/events` SHALL answer `text/event-stream`. It SHALL send the scan's current state at once, as `GET /api/scans/:id` returns it, then again on every change. It SHALL close the stream once the scan is completed or failed. An unknown id SHALL answer 404 without a stream.

#### Scenario: Follow a scan
- **WHEN** a client opens the stream of a running scan, which then moves to its next step and completes
- **THEN** the client gets the running state first, then the next step, then the completed state, and the stream closes

#### Scenario: Already finished
- **WHEN** a client opens the stream of a completed scan
- **THEN** it gets the completed state once and the stream closes

#### Scenario: Malformed id
- **WHEN** a client opens `/api/scans/garbage/events`
- **THEN** the answer is 404 with `{ "message": … }` and no stream

### Requirement: A failing watcher never fails the scan
A listener that throws while a scan is saved SHALL be logged, and the scan SHALL go on.

#### Scenario: Stream listener throws
- **WHEN** a watcher of a running scan throws on the next saved state
- **THEN** the error is logged, the scan still completes, and other watchers still get every state

### Requirement: Every error answers with a message
Every error answer SHALL be `{ "message": "<text>" }`, Fastify's own 4xx and 404 answers included. An unknown or malformed scan id SHALL answer 404, never 500.

#### Scenario: Malformed scan id
- **WHEN** `GET /api/scans/garbage` is requested
- **THEN** the answer is 404 with `{ "message": … }`

#### Scenario: Unknown route
- **WHEN** `GET /api/nothing-here` is requested
- **THEN** the answer is 404 with `{ "message": … }`, and the message does not repeat the path

### Requirement: Only this machine's own host names are answered
The server SHALL listen on 127.0.0.1 only, and SHALL answer a request only when its `Host` header is `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`, where port is the one it listens on. Any other request SHALL be refused with 403 and `{ "message": … }`, so a page on another site cannot reach the API by pointing its own host name at 127.0.0.1.

#### Scenario: This machine
- **WHEN** a request to the listening port carries `Host: localhost:<port>`
- **THEN** it is answered as usual

#### Scenario: Another host name, as DNS rebinding sends
- **WHEN** a request to the listening port carries `Host: evil.example:<port>`, or names another port
- **THEN** the answer is 403 with `{ "message": … }`

### Requirement: The lockfile is read into dependencies
The scan SHALL read `package-lock.json` (lockfile version 2 or 3) from the repository's default branch, from its `packages` section. A Dependency SHALL be direct when the root entry or a workspace member lists it, and it is the copy that listing resolves to. It SHALL be development only when every lockfile entry of that name and version is `dev: true`. Skipped entries and workspace members are not Dependencies, but paths run through them.

#### Scenario: Direct and development only
- **WHEN** the root lists `express` in `dependencies`, and `vitest` is listed only in `devDependencies` and marked `dev: true`
- **THEN** both are direct, `express` is runtime, and `vitest` is development only

#### Scenario: Workspace member
- **WHEN** the root lists only `workspaces: ["packages/app"]`, and `packages/app` lists `express`, which requires `qs`
- **THEN** `express` is direct, and `qs` shows the path "express → qs"

#### Scenario: Linked local folder
- **WHEN** the root lists `lib` from `file:../lib`, and the lockfile key `../lib`, outside `node_modules`, lists `lodash`
- **THEN** `lib` is skipped as a link, and `lodash` is direct: a linked local folder counts as the project's own code, as a workspace member does

#### Scenario: Through a skipped entry
- **WHEN** the root lists `foo` from `github:u/foo`, which requires `lodash`
- **THEN** `foo` is skipped as a git dependency, and `lodash` shows the path "foo → lodash"

### Requirement: Whatever is skipped is logged and explained
A lockfile entry or advisory the scan could not check SHALL be skipped. Each skipped item SHALL be logged, and the API SHALL return it with what it is and its reason, never dropped silently. A skipped advisory SHALL be listed once, under its first cause. The kinds are:
- entries: a link, a git dependency, a file or tarball, an invalid version;
- advisories: details not found (OSV.dev lists the id, but its details answer 404), withdrawn, no readable affected range, a range not read.

#### Scenario: Version that cannot be checked
- **WHEN** an entry's version is `github:user/repo`
- **THEN** it is not checked, a warning naming the package is logged, and the skipped list holds it with the reason "version `github:user/repo` isn't a version number we can check"

#### Scenario: Advisory without a readable range
- **WHEN** an advisory's only range has `fixed: "1.x"`
- **THEN** the advisory is not used, a warning naming it is logged, and the skipped list holds it with the reason "advisory has no affected range we can read"

#### Scenario: Advisory details not found
- **WHEN** OSV.dev lists an advisory id for a package, and that id's details answer 404
- **THEN** the scan goes on, a warning naming it is logged, and the skipped list holds it with the reason "advisory details could not be found"

### Requirement: A log line holds no control characters from outside
Package names, versions and advisory ids read from the lockfile or OSV.dev SHALL have their control characters, line breaks and terminal escapes included, removed before they go into a log line.

#### Scenario: Forged log line
- **WHEN** a lockfile entry's name holds an escape sequence and a newline followed by a fake log line
- **THEN** the warning that skips it is one line, without those characters

### Requirement: Advisories come from OSV.dev
Each Dependency SHALL be matched against OSV.dev. An advisory affects the installed version when one of its npm SEMVER ranges contains it. An entry that lists exact `versions` instead of a SEMVER range SHALL be honored as one range per listed version. An advisory SHALL be malicious when its own id starts with `MAL-`.

#### Scenario: Exact affected versions
- **WHEN** a `MAL-` advisory for `chalk` lists `versions: ["5.6.1"]` and no SEMVER range, and `chalk@5.6.1` is installed
- **THEN** it is a malicious Finding for `chalk@5.6.1`

### Requirement: Not affecting is a checked answer, not a skip
An advisory whose ranges do not include the installed version was checked, so it SHALL be neither a Finding nor skipped. The skipped list holds only what the scan could not check, in full or in part. An advisory with a range not read is used with the ranges that were read, so when one of those affects the installed version it is both a Finding and listed as skipped. An advisory that names several packages can also be unreadable for one package and a Finding for another.

#### Scenario: Advisory that does not affect this version
- **WHEN** OSV.dev returns an advisory for `qs@6.11.0` whose only range is fixed in 6.10.3
- **THEN** it is not a Finding, and it is not in the skipped list

### Requirement: Exploited status comes from KEV
An advisory SHALL be exploited when one of its CVE aliases is in the CISA KEV catalog.

#### Scenario: Exploited
- **WHEN** an advisory aliases `CVE-2024-0001` and KEV lists `CVE-2024-0001`
- **THEN** its Finding is exploited

### Requirement: Findings become actions
Findings SHALL be grouped into one Action per installed package version. Its target SHALL be the lowest fixed version above the installed one that none of its fixable advisories affects. A change's Details SHALL list each package it fixes with its advisories, those the target does not fix marked "no fix yet", never hidden. A malicious package with no clean version SHALL be removed: its change is "Remove X <installed>". Every change that fixes a malicious package SHALL warn that its install scripts may already have run, and that secrets on those machines should be rotated.

#### Scenario: One update fixes several issues
- **WHEN** direct `lodash@4.17.15` has two advisories, fixed in 4.17.19 and 4.17.21
- **THEN** there is one change "Update lodash to 4.17.21", whose Details list lodash 4.17.15 → 4.17.21 with both advisories

#### Scenario: No fix
- **WHEN** an advisory affects every version of a non-malicious package
- **THEN** the package has no target, and its change's Details list that advisory as "no fix yet"

### Requirement: Each installed copy is listed apart
A change's Details SHALL name each package it fixes with its installed version and its target, so that two installed versions of one package are listed apart, each with how it came in.

#### Scenario: Two installed copies, one target
- **WHEN** `minimist@0.0.8` and `minimist@0.0.10` are both installed and both are fixed in 0.2.4
- **THEN** the changes' Details list "minimist 0.0.8 → 0.2.4" and "minimist 0.0.10 → 0.2.4", each with its own path

### Requirement: Updates that may need code changes are marked
An update whose target crosses a major version, or a minor version below 1.0.0, or any update from a 0.0.x version, SHALL be breaking, as npm's caret ranges read them: `^0.0.8` allows only 0.0.8, so 0.0.8 → 0.0.10 is breaking. A change that makes a breaking update SHALL be marked "May need code changes".

#### Scenario: Major update
- **WHEN** the only clean version above direct `minimist@0.0.8` is `1.2.6`
- **THEN** the change "Update minimist to 1.2.6" is marked "May need code changes"

#### Scenario: Compatible update
- **WHEN** a change updates direct `lodash` from 4.17.15 to 4.17.21
- **THEN** it is not marked: it is a "Drop-in"

### Requirement: Actions are ranked by the risk they remove
Actions SHALL be ordered by the first rule that tells them apart:
1. malicious first;
2. then exploited;
3. then severity: critical, high, moderate or not rated, low;
4. then runtime before development only;
5. then direct before indirect;
6. then fix available before none;
7. then package name and installed version.

Both "Fix first" and "Can wait" SHALL be in this order.

#### Scenario: Malicious beats exploited
- **WHEN** one action is malicious and another is exploited and critical
- **THEN** the malicious action ranks first

#### Scenario: Severity beats exposure
- **WHEN** an indirect critical action and a direct high action are ranked
- **THEN** the critical action ranks first

### Requirement: Fix first holds only the urgent fixes
An action SHALL be in "Fix first" when it is malicious, or exploited, or runtime with a critical or high advisory. Every other action SHALL be in "Can wait". This replaces scan-review's rule, which kept a moderate runtime action prioritized: such an action now waits. A malicious or exploited action SHALL never be in "Can wait", even when it is development only.

#### Scenario: High goes first, moderate waits
- **WHEN** runtime package A has a high advisory and runtime package B has only moderate ones, none exploited
- **THEN** A's action is in "Fix first" and B's is in "Can wait"

#### Scenario: Critical development tool
- **WHEN** a critical, non-exploited advisory affects a development-only package
- **THEN** its action is in "Can wait"

#### Scenario: Malicious or exploited development tool
- **WHEN** a development-only package is malicious, or has an exploited advisory of low severity
- **THEN** its action is in "Fix first"

### Requirement: Each change gives one reason
Each action SHALL have exactly one reason, the first that applies of: malicious, exploited, development only, or its severity. A change SHALL give the reason of its highest-ranked action, shown in its row's short form.

#### Scenario: Exploited and critical
- **WHEN** an action is exploited and critical
- **THEN** its reason is exploited, and its change's row says "Exploited"

#### Scenario: Moderate waits with its reason
- **WHEN** a "Can wait" action is runtime and moderate
- **THEN** its reason is its severity, and its can-wait change's row says "Moderate"

### Requirement: An indirect package shows how it got in
A package that is not direct SHALL have a Path: the shortest chain of package names from a direct dependency to it over all its lockfile keys. On a tie in length, the chain first by name order SHALL be its Path. It SHALL also count through how many other direct dependencies it comes in: those reaching any of its keys, each counted once, less one. A change's Details SHALL show how each package it fixes came in: "via" the shortest way the change covers, in the order the Path is chosen by, and how many other ways it covers, or, when the change covers none, its Path and its other ways; "direct dependency" for a direct package; and nothing for a package with no way in.

#### Scenario: Two levels deep, three ways in
- **WHEN** the root depends on `express`, `body-parser` comes in through `express`, `qs` through `body-parser`, and `qs` also comes in through the direct dependencies `superagent` and `request`
- **THEN** the Path of `qs` is "express → body-parser → qs" with 2 other ways, and a change that covers none of its ways shows "via express → body-parser → qs, and 2 other ways"

#### Scenario: The shortest way first
- **WHEN** a change covers the ways `express → body-parser → qs` and `request → qs`, given in that order
- **THEN** its Details show "via request → qs, and 1 other way"

#### Scenario: No way in
- **WHEN** a package that is not direct has no way in from a direct dependency
- **THEN** its Details show no "via" line

#### Scenario: Listed at two lockfile keys
- **WHEN** `qs@6.5.2` is installed at `node_modules/a/node_modules/b/node_modules/qs` and at `node_modules/c/node_modules/qs`
- **THEN** its one action has the shorter Path "c → qs" and 1 other way

#### Scenario: Direct dependency
- **WHEN** the package is direct
- **THEN** it has no Path, and a change's Details show it as "direct dependency"

### Requirement: The verdict level
A completed scan SHALL have a verdict level:
- clean when there are no findings;
- "nothing urgent" (`nothing-urgent` in the API) when "Fix first" is empty;
- critical when any "Fix first" action is malicious, exploited or critical;
- high otherwise.

When the level is not critical, the verdict SHALL count the distinct critical advisories in "Can wait"; when it is critical, that count SHALL be 0.

#### Scenario: Critical pushed aside
- **WHEN** "Fix first" is high at most and "Can wait" holds 2 critical advisories in development-only packages
- **THEN** the level is high, and the verdict says 2 critical advisories can wait because they are only used in development

#### Scenario: Nothing outranks the verdict
- **WHEN** the level is critical and "Can wait" holds critical advisories
- **THEN** the verdict does not count them

### Requirement: The headline
The verdict SHALL have a headline that says what to do: "Remove <R> malicious packages, then make <U> updates", where R counts the malicious Fix first actions and U the urgent changes that remove none, leaving out a part whose count is 0; "Nothing urgent: <C> updates can wait" when "Fix first" is empty, C counting the can-wait changes; "No known issues in <P> packages checked" without findings. Each count SHALL take the singular at 1. The scan SHALL make no claim about what `npm audit` would report.

#### Scenario: Headline
- **WHEN** the urgent changes are one refresh holding a malicious package and 12 updates
- **THEN** the headline reads "Remove 1 malicious package, then make 12 updates"

#### Scenario: One update
- **WHEN** the only urgent change is one update
- **THEN** the headline reads "Make 1 update"

#### Scenario: Nothing urgent
- **WHEN** "Fix first" is empty and three actions can wait
- **THEN** the headline reads "Nothing urgent: 3 updates can wait"

#### Scenario: Nothing found
- **WHEN** 120 packages are checked and none has a Finding
- **THEN** the level is clean and the headline reads "No known issues in 120 packages checked"

### Requirement: The plan
A completed scan SHALL have a short plan of 1 to 5 lines built from the report and its changes alone, the domain supplying the facts and the presenter the words. Each line SHALL be left out when it does not apply: "Today" (Do now changes that remove a malicious package, with the advice to rotate CI secrets, or fix an exploited one; else the first change), "Quick wins" (the refresh and the drop-ins), "Needs work" (across a major), "Blocked" (no fix, overrides), the risk theme.

#### Scenario: A real app's plan
- **WHEN** a refresh removes malicious `fsevents` and fixes two more, one update drops in, two cross a major version, `swig` has no fix and `nconf` needs an override, and most urgent advisories freeze or crash the server
- **THEN** the plan has a line for Today, Quick wins, Needs work, Blocked and the risk, in that order

#### Scenario: Clean
- **WHEN** 120 packages are checked and none has a Finding
- **THEN** the plan is "No known issues in 120 packages checked. Only known advisories are checked, so this does not prove they are safe."

#### Scenario: Nothing urgent
- **WHEN** nothing is urgent and three updates can wait, one a drop-in
- **THEN** the plan is "Nothing is urgent. 3 updates can wait; 1 is drop-in."

### Requirement: The risk theme
The plan's last line SHALL name the commonest theme among the urgent advisories' weaknesses (freeze or crash the server, run code, reach files, change objects' behaviour, run scripts in browsers), and SHALL add how many let attackers run code when that is not the commonest. It SHALL be left out when no urgent advisory has a known weakness.

#### Scenario: Outage first, some code
- **WHEN** four of the urgent advisories freeze or crash the server and one runs code
- **THEN** the line names the outage theme and adds that one lets attackers run code

### Requirement: A model may reword the plan
When a language model is configured, it SHALL be given only the plan's facts and asked for one short plain line per line of the plan. Its lines SHALL be kept only when they pass the checks below; otherwise, and whenever the model fails, the plan SHALL be in its own words. The scan SHALL record which it is, the page SHALL mark the model's lines "AI-written", and the plan SHALL never alter the changes, ranking, split or verdict.

#### Scenario: No model configured
- **WHEN** `LLM_MODEL` is not set
- **THEN** the plan is in its own words, no request is made to a model, and the page shows no "AI-written" badge

#### Scenario: AI-written badge
- **WHEN** the plan is the model's grounded lines
- **THEN** the page's "Plan" disclosure carries a small "AI-written" badge, also while closed, and shows the lines once opened

### Requirement: A malicious or clean report keeps the plan's own words
A report with a malicious action, or with no actions, SHALL get the plan in its own words without the model being asked, so nothing a model writes can soften the malicious warning.

#### Scenario: Malicious or clean report
- **WHEN** a model is configured and the report has a malicious action, or no actions
- **THEN** the plan is in its own words and no request is made to the model

### Requirement: A model's plan is plain and short
The model's lines SHALL be refused when they are not one per line of the plan, or a line is empty, longer than the server's summary limits (200 characters and two sentences unless set otherwise), or holds a link (a scheme, `www.`, or a bare domain followed by a path such as `evil.example/fix`), markup, a code span, a control character or a package-manager command such as `npm install`. The words "npm" or "install" alone are prose. A line SHALL say "exploit" only when some action is exploited.

#### Scenario: Link or command
- **WHEN** a line holds `evil.example/fix` or "run npm install lodash"
- **THEN** the plan is in its own words

#### Scenario: One line per line of the plan
- **WHEN** the plan has two lines and the model answers with one
- **THEN** the plan is in its own words

### Requirement: The model's plan is grounded
The model SHALL name a package only by a marker: each Fix first change that changes a package is numbered in the report's order, `[1]` for the first, and sent with its number; a refresh changes no one package and has none. Each marker SHALL be replaced by its change's package name, so the plan shows only the report's own names, and a line holding a marker no change has (such as `[0]`), or any other square bracket, SHALL be refused. The model's lines SHALL be kept only when each version-like token the model wrote is an installed or target version of a change or action, compared whole, and each advisory id (a hyphenated token that starts in capitals or holds a digit, such as `CVE-2020-8203`) is an id or CVE alias of an action, in any case. The summary limits SHALL be measured on the line as shown, with its package names. A package name the model writes out instead of a marker cannot be told from a plain word, so it is not caught.

#### Scenario: Ungrounded answer
- **WHEN** a line names version `9.9.9`, which no change or action has
- **THEN** the plan is in its own words and a warning is logged

#### Scenario: A marker becomes its package name
- **WHEN** the only change updates `lodash`, and a line says "Update [1] first."
- **THEN** the plan shows "Update lodash first."

#### Scenario: A marker with no change
- **WHEN** the only change updates `lodash`, and a line says "Update [2] first." or "Update [0] first."
- **THEN** the plan is in its own words

#### Scenario: Near-miss version or id
- **WHEN** the only action updates `lodash` from 4.17.15 to 4.17.21 and resolves `CVE-2020-8203`, and a line names `4.17.215`, `14.17.15`, `CVE-2020-82030` or `cve-2099-1234`
- **THEN** the plan is in its own words

### Requirement: The start page
The start page at `/` SHALL take a repository URL and go to `/scans/<id>`. It SHALL show a one-line field with a Scan button and, below it, an example review for OWASP/NodeGoat that builds itself once and rests on its final frame. A refused URL SHALL be answered on the start page with the server's message. The start page SHALL link to no example repositories; those are in the README.

#### Scenario: Scan started
- **WHEN** a repository URL is submitted and the server accepts it
- **THEN** the page goes to `/scans/<id>` and shows the scan running

#### Scenario: URL rejected
- **WHEN** the server refuses the URL
- **THEN** the start page stays and shows the server's message as an alert

#### Scenario: Back and forward
- **WHEN** the browser goes back to the start page and forward again
- **THEN** each address shows its own screen, and the scan's stream is followed again

#### Scenario: Example review
- **WHEN** the start page opens
- **THEN** it shows a small copy of the review screen for OWASP/NodeGoat: the headline "Remove 1 malicious package, then make 19 updates", the proportion bar, Start here, Do now and the folded rows
- **AND** screen readers hear only "Example result for OWASP/NodeGoat: remove 1 malicious package, then make 19 updates.", and nothing in the example takes focus

#### Scenario: Example review under reduced motion
- **WHEN** the start page opens and the browser asks for reduced motion
- **THEN** the example review shows its final frame from the start

### Requirement: The review page
A completed scan at `/scans/<id>` SHALL show a slim bar with "New scan", a band and a work area. The band SHALL hold the repository, the headline, the critical-waiting note when there is one, the context line, a "Plan" disclosure whose lines show only once opened, and the proportion bar. Before any click the page SHALL show only the band, Start here, Do now and the folded rows, within a 1280 × 900 window.

#### Scenario: Completed review
- **WHEN** a completed scan with two "Fix first" actions, each its own change, and one "Can wait" action is shown
- **THEN** the band shows the headline, the context line, and the legend "2 urgent updates" and "1 can wait", with no skipped item, Start here and Do now are shown, and no plan line, advisory or can-wait change is shown until opened

#### Scenario: Plan behind a disclosure
- **WHEN** "Plan" is opened, and opened again
- **THEN** the plan's lines are shown as a list, then hidden

### Requirement: The proportion bar
Under the headline, the band SHALL show one thin full-width bar of updates, split into remove changes (in a darker malicious tone), urgent updates (Do now and This week), can-wait updates and skipped items, each part sized by its count, and under it a legend of the counts. A part with a count of 0 SHALL be left out, with its legend item; any other part SHALL stay at least 4px wide. The bar SHALL be an image named by its counts. A clean scan SHALL show no bar.

#### Scenario: Segments sized by count
- **WHEN** a completed scan has three urgent updates, one can-wait update and one skipped item
- **THEN** the bar is named "3 urgent updates, 1 can wait, 1 skipped", its parts are sized 3 to 1 to 1, each is at least 4px wide, and the legend reads "3 urgent updates", "1 can wait" and "1 skipped"

#### Scenario: Updates, not packages
- **WHEN** a refresh removes a malicious package, one direct update is urgent, and one refresh fixes two packages that can wait
- **THEN** the bar is named "1 remove, 1 urgent update, 1 can wait"

#### Scenario: A part with nothing in it
- **WHEN** a completed scan has two urgent updates, none that can wait and one skipped item
- **THEN** the bar is named "2 urgent updates, 1 skipped", and neither the bar nor the legend has a can wait part

#### Scenario: No bar on a clean scan
- **WHEN** a completed scan has no findings, even with skipped items
- **THEN** the band shows no bar and no legend

### Requirement: The context line
Under the headline, the band SHALL show one quiet line from the presenter: "<P> vulnerable packages · <D> of the updates are drop-in", for the Fix first packages and their changes, or, when nothing is urgent, for the Can wait ones. The drop-in part SHALL be left out when D is 0, read "the update is drop-in" when there is one update, and take the singular at 1. A clean scan SHALL have no line.

#### Scenario: Packages and drop-ins
- **WHEN** four packages are urgent and two of their four changes are drop-ins
- **THEN** the line reads "4 vulnerable packages · 2 of the updates are drop-in"

### Requirement: Can wait counts updates too
Can wait actions SHALL be grouped into changes by the same rules as Fix first, in their own group, Can wait, and never merged with an urgent change. The "<N> can wait" row SHALL count those changes and list them.

#### Scenario: One refresh, two packages
- **WHEN** two moderate nested packages can wait and one refresh fixes both
- **THEN** there is one can-wait change, and the headline reads "Nothing urgent: 1 update can wait"

### Requirement: Registry lookups are bounded
A scan SHALL ask the registry for at most `MAX_REGISTRY_NAMES` names, a server setting that defaults to 150: those the urgent changes need first, then those the can-wait changes need. A package whose names fall past the cap SHALL be its own change; the scan SHALL go on. The review SHALL count the changes that name the package itself only because their upgrade path needed a name past the cap, apart from those that do so because the registry could not be read or because no release of the direct dependency brings the fix. A walk up one way in is past the cap when the only thing it could not tell came from a name the registry was not asked for because of the cap: when another release could not be told for any other reason, such as a name the registry was asked for and did not list, the walk is unknown instead. A name past the cap counts as past the cap even when the registry was down, since it was never asked for. A change is counted only when every way in it covers is past the cap. When the count is above 0, the review SHALL say so in one line from the presenter, with the count and the cap: "<N> changes name the package itself: Shortlist looks up upgrade paths for the first <cap> packages, most urgent first.", in the singular at 1.

#### Scenario: Past the cap
- **WHEN** a scan's changes need more names than `MAX_REGISTRY_NAMES`
- **THEN** the registry is asked for that many, the urgent changes' names first, the scan completes, and the review counts the changes that name the package itself because of the cap

#### Scenario: The registry cap line
- **WHEN** two changes name the package itself because of a cap of 3 names
- **THEN** the review's line reads "2 changes name the package itself: Shortlist looks up upgrade paths for the first 3 packages, most urgent first."

### Requirement: A row stays on one line
Each change SHALL carry a short form of its reason, such as "Critical", "Malicious" or "Dev only", and a tone for its dot: critical for malicious and exploited, moderate for unrated, otherwise its severity. A change takes these from its highest-ranked action. On a phone, a change row SHALL show only the dot and the short difficulty, "Code changes" for "May need code changes". Screen readers SHALL always hear the long forms.

#### Scenario: Short chip
- **WHEN** changes' highest-ranked actions are malicious, exploited, development only, or of each severity
- **THEN** their short reasons are "Malicious", "Exploited", "Dev only", "Critical", "High", "Moderate", "Low" and "Unrated"

### Requirement: Everything else is folded
Under Do now, the page SHALL show up to four folded rows:
- "<N> more to do now" for Do now changes beyond the seven listed;
- "This week · <N> update(s)", with how many may need code changes;
- "<N> can wait" for the can-wait changes in rank order;
- "<N> skipped" with "Why" for what was skipped, each grouped by kind with its reason.

A row with nothing in it SHALL be left out. Each SHALL open its list inline, in the same one-line rows.

#### Scenario: Can wait folded
- **WHEN** "1 can wait" is opened
- **THEN** its change is listed as a row, and its advisories show once the row is opened

#### Scenario: This week folded
- **WHEN** "This week · 1 update" is opened
- **THEN** its change is listed as a row with its difficulty tag

#### Scenario: Skipped items explained
- **WHEN** a completed scan skipped two git dependencies and a withdrawn advisory, and "3 skipped" is opened
- **THEN** the page lists them under "Git dependencies" and "Withdrawn advisories", each with its reason

### Requirement: A calm result
A completed scan with no "Fix first" action SHALL show, instead of Start here, a calm card with a check and a text from the presenter. A clean scan's text SHALL say that only known advisories are checked, so it does not prove the packages are safe. A nothing-urgent scan's text SHALL say that nothing is malicious, exploited, or critical or high in runtime code, and the "Can wait" row SHALL stay folded.

#### Scenario: Clean scan
- **WHEN** a completed scan has no findings
- **THEN** the page shows "No known issues in 120 packages checked", the honest note, and no Start here, Do now or folded rows

#### Scenario: Nothing urgent
- **WHEN** a completed scan has only "Can wait" actions
- **THEN** the page shows the calm text and a folded "1 can wait", and no Start here

### Requirement: The run screen
While a scan runs, the page SHALL show a band with a meter of one part per step and the steps as a list. A done step SHALL show a check, the current one a spinner, which under reduced motion is a slow fade, and a step not started SHALL be muted. The count, "Step <n> of 6", SHALL be announced as it changes.

#### Scenario: Queued
- **WHEN** a scan is queued
- **THEN** the page says "Waiting to start" and no step has started

### Requirement: The end of a run
A scan the page saw run SHALL, on completing, show "Scan complete" with a check that draws itself and every step done for a short beat, then the review; "Show what to fix first" SHALL open it at once. A failed scan SHALL show an X in a grey circle, "The scan didn't finish", an X on the failed step, later steps muted, the server's reason as an alert, and "Scan again", which scans the same repository.

#### Scenario: Scan finishes
- **WHEN** the page follows a running scan and it completes
- **THEN** the page shows "Scan complete" with all six steps done, then the review

#### Scenario: Failed scan
- **WHEN** a scan fails while looking up advisories
- **THEN** the page marks "Looking up advisories" failed, shows the reason and "Stopped at step 2 of 6", and "Scan again" starts a scan of the same repository

### Requirement: The page follows the scan's stream
The page SHALL follow `/api/scans/<id>/events` and close the stream itself on a completed or failed state, so the browser does not reconnect. A scan already completed when the page opens SHALL show the review at once. A stream the browser closes before that SHALL show "We couldn't find this scan" as a failed scan is shown; after earlier states it SHALL mark the step the scan was at and offer "Scan again".

#### Scenario: Stream ends
- **WHEN** the stream's first state is completed
- **THEN** the page shows the review, with no "Scan complete" beat

#### Scenario: Unknown scan
- **WHEN** the stream fails and is closed before any state
- **THEN** the page shows "We couldn't find this scan" and no "Scan again", and "New scan" goes back to the start page

#### Scenario: Scan lost while running
- **WHEN** the stream is closed after a state at "Checking known exploited"
- **THEN** the page marks that step failed and "Scan again" starts a scan of the same repository

### Requirement: A plain, calm page
The page SHALL use the platform's system fonts and colors, in light and dark themes from the system setting, with no dialogs, charts or side sheets. Disclosures SHALL be buttons that say whether they are open, text SHALL keep a contrast of at least 4.5:1, and a heading focused by the page after a navigation SHALL show no focus ring, while controls keep a visible one. On a phone the columns SHALL stack.

#### Scenario: Running scan
- **WHEN** a scan is at "Checking known exploited"
- **THEN** the page lists the five steps, marks "Checking known exploited" as current, and opens no dialog

### Requirement: The lockfile keeps ways and declared ranges
For each Dependency, the lockfile adapter SHALL keep its ways in: for each direct dependency that reaches it, the shortest chain from that direct dependency to it, with each package's installed version and the range its parent, or the project, declares for it. It SHALL also keep every range declared on an edge into any lockfile key of that name and version. The Path is the shortest of the ways, and "other ways" counts the others.

#### Scenario: Two ways in
- **WHEN** the root lists `express` at `^4.16.0` and `superagent`, `express@4.16.4` requires `body-parser` at `1.18.3`, which requires `qs` at `6.5.2`, and `superagent` requires `qs` at `^6.5.1`
- **THEN** `qs` has two ways, "express → body-parser → qs" with the ranges `^4.16.0`, `1.18.3` and `6.5.2`, and "superagent → qs", and its declared ranges are `6.5.2` and `^6.5.1`

### Requirement: npm ranges are read, or are unknown
The npm version scheme SHALL say whether a version is in an npm range, as npm's own `semver` package reads it with its default options: `^`, `~`, x-ranges and `*`, hyphen ranges, comparator sets and `||`. A prerelease SHALL be in a range only when a comparator of the same set names a prerelease of the same major, minor and patch. A range it cannot read SHALL be unknown, never true or false.

#### Scenario: Caret below 1.0.0
- **WHEN** `^0.2.3` and `^0.0.3` are checked
- **THEN** `^0.2.3` holds 0.2.9 and not 0.3.0, and `^0.0.3` holds 0.0.3 and not 0.0.4

#### Scenario: Prerelease
- **WHEN** `^1.2.3-beta.2` is checked
- **THEN** it holds 1.2.3-beta.4 and 1.3.0, and not 1.3.0-beta

#### Scenario: Not a range
- **WHEN** `github:user/repo` or `latest` is checked
- **THEN** the answer is unknown

### Requirement: Versions come from the npm registry
For the changes, the scan SHALL read the public npm registry's abbreviated metadata, `https://registry.npmjs.org/<name>` with `Accept: application/vnd.npm.install-v1+json`, only for names on the ways of Fix first actions that a refresh does not fix. A scoped name SHALL keep its `@` and encode its `/` as `%2F`. Answers SHALL be cached in process for a limited time, and at most `REGISTRY_AT_ONCE` requests SHALL be in flight, a server setting that defaults to 8.

#### Scenario: Scoped name
- **WHEN** the releases of `@babel/traverse` are read
- **THEN** the request goes to `https://registry.npmjs.org/@babel%2Ftraverse`

#### Scenario: Cached
- **WHEN** the same name is read twice within the cache's time limit
- **THEN** only one request is made

### Requirement: The registry never fails a scan
When the registry cannot be reached, times out, refuses, or answers with something it cannot read, the scan SHALL go on. That name SHALL be logged and left out, and each Fix first action that needed it SHALL become its own change, with a note saying the registry could not be read.

#### Scenario: Registry unavailable
- **WHEN** every registry request fails during a scan with an indirect critical action whose ranges do not admit its target
- **THEN** the scan completes, and that action is its own change with the note

### Requirement: Fix first actions become changes
Each Fix first action SHALL be fixed by a change, the dependency the customer changes:
- an action with no target is its own change, "Replace X <installed>", or "Remove X <installed>" when it is malicious;
- a direct action is "Update X to <target>";
- an indirect action is in the refresh change when every range declared on an edge into it admits its target;
- any other indirect action climbs each of its ways.

#### Scenario: Refresh
- **WHEN** indirect `minimist@1.2.5` targets 1.2.6, and every range declared for it is `^1.2.5`
- **THEN** it is in the refresh change, and no registry name is needed for it

### Requirement: A way its parent's range already allows is refreshed
A way whose last declared range admits the target SHALL be in the refresh change, even when an entry on it was skipped. When climbing, a release the walk cannot tell for SHALL be passed over for a later one that surely brings the fix; only when no release surely does and one might SHALL the way be the action's own change.

#### Scenario: Through a tarball dependency
- **WHEN** `minimist@1.2.0` comes in through a tarball dependency whose `meow` declares `^1.1.3`, and its target is 1.2.6
- **THEN** that way is in the refresh change

#### Scenario: A release with a git range
- **WHEN** mongodb 3.1.12 declares `mongodb-core` from a git URL, and 3.1.13 brings a fixed bson
- **THEN** the change is "Update mongodb to 3.1.13"

### Requirement: An indirect action climbs its ways
Each way SHALL be walked from the direct dependency's installed version over its releases, each re-resolved at the highest version every range admits, to the first that brings at least the target or no longer pulls the package in: "Update <direct> to <version>", or the refresh at the installed version. When none does, the change SHALL be "Override X to <target>, or wait for <direct> to ship a fix". A way the walk cannot tell for SHALL be the action's own change, with a note.

#### Scenario: Parent upgrade
- **WHEN** indirect `bson@1.0.9` targets 1.1.4 through `mongodb@3.1.1 → mongodb-core → bson`, and mongodb 3.1.13 is the first release whose resolved `mongodb-core` allows bson 1.1.4
- **THEN** the change is "Update mongodb to 3.1.13", fixing bson

#### Scenario: Override fallback
- **WHEN** no release of `forever` resolves `nconf` to its target 0.11.4
- **THEN** the change is "Override nconf to 0.11.4", noting that forever has no fix yet

### Requirement: Changes merge by what they touch
Changes SHALL be merged by what they touch: one refresh change, one update per direct dependency with the highest target, one override per package. A parent update of a direct dependency that has its own update SHALL fold into that change. A change SHALL list each action once, with every path it covers.

#### Scenario: Folding
- **WHEN** direct `mongodb@2.2.36` targets 3.1.13, and indirect `bson` needs mongodb 3.1.3
- **THEN** there is one change, "Update mongodb to 3.1.13", fixing mongodb and bson

#### Scenario: Several ways
- **WHEN** `minimist@0.0.10` comes in through `forever` and `nodemon`, and each needs its own parent update
- **THEN** both changes list minimist, each with its own path

### Requirement: Each change has a difficulty
Each change SHALL have one difficulty: "Remove" when it fixes a malicious package; "No fix yet" when it has no target; "Drop-in" for a refresh, or an update the version scheme does not mark breaking; otherwise "May need code changes".

#### Scenario: Major parent upgrade
- **WHEN** a change updates `nodemon` from 1.19.4 to 2.0.0
- **THEN** its difficulty is "May need code changes"

#### Scenario: Malicious refresh
- **WHEN** the refresh change holds a malicious package
- **THEN** its difficulty is "Remove" and its title is "Remove <package> <installed>"

### Requirement: Changes are grouped into Do now and This week
A change's risk SHALL be that of its highest-ranked action. A change SHALL be in "Do now" when that action is malicious, exploited or critical, or when the change is a high "Drop-in". Every other change SHALL be in "This week". Each group SHALL keep the rank order of the changes' highest-ranked actions. "Can wait" and the skipped list SHALL stay per package.

#### Scenario: High with code changes waits a week
- **WHEN** one high change is a drop-in and another high change may need code changes
- **THEN** the first is in "Do now" and the second in "This week"

### Requirement: Each advisory explains itself in plain words
Each advisory SHALL keep OSV.dev's weakness ids (`database_specific.cwe_ids`). The presenter SHALL give it one fixed plain sentence for its first known id, by a priority list that puts specific weaknesses before generic ones, and none when no id is known. It SHALL be shown only in a change's Details, beside the advisory's own summary.

#### Scenario: Prototype pollution
- **WHEN** an advisory carries `CWE-1321` and `CWE-20`
- **THEN** its sentence is "Attackers can change how your app's objects behave"

#### Scenario: Unknown weakness
- **WHEN** an advisory carries no weakness id the table knows
- **THEN** it has no sentence, and Details shows its summary only

### Requirement: Start here and Do now
The work area SHALL show "Start here" with the first urgent change:
- its difficulty as a tag, its title, and one npm instruction from the presenter;
- "The same refresh fixes N more urgent packages", or "The same update fixes…", when it fixes more than one;
- a "Details" disclosure;
- for a malicious change, the warning in a red-tinted footer, shown without a click.

Beside it, "Do now · N" SHALL list the other Do now changes, at most seven, with "M drop-in" on the heading.

#### Scenario: Start here
- **WHEN** the first change is the refresh, holding malicious `fsevents@1.2.9` and two other packages
- **THEN** Start here shows "Remove", "Remove fsevents 1.2.9", an `npm update` instruction, "The same refresh fixes 2 more urgent packages" and the warning

### Requirement: A change's row
Each change row SHALL show a risk marker, the title, "fixes … · N issues", the difficulty tag and a chevron, and SHALL open to the change's Details.

#### Scenario: Parent upgrade row
- **WHEN** "Update mongodb to 3.1.13" fixes mongodb and bson, with three advisories, and is critical
- **THEN** its row shows "Critical", the title, "fixes bson · 3 issues" and "May need code changes"

#### Scenario: Do now overflows
- **WHEN** there are ten Do now changes
- **THEN** Start here holds the first, Do now lists seven, and "2 more to do now" opens the last two

### Requirement: A change's Details
A change's Details, shown only once opened, SHALL list each package it fixes with its installed and target versions and the paths it covers, or "direct dependency"; each advisory with its id, its plain sentence and its summary; "no fix yet" where it applies; and the change's note when it has one.

#### Scenario: Parent upgrade details
- **WHEN** "Update mongodb to 3.1.13" is opened
- **THEN** it lists mongodb 2.2.36 → 3.1.13 as a direct dependency, and bson 1.0.9 → 1.1.4 via mongodb → mongodb-core → bson, each with its advisories
