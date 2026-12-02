# Shortlist

Turns a dependency scan into a shortlist of what to fix first, and why.

Paste the URL of a public GitHub repository and get one answer: which npm dependency updates to make first, and why.

It is built for an engineering lead without a security team. A scanner report lists every advisory in every package; this lists the few changes to make, each the dependency you actually change: refresh package-lock.json, update a direct dependency, or override a nested one. Each says how hard it is and what it fixes. Everything else is ranked under "Can wait".

## Examples to try

Paste one of these into the start page:

- https://github.com/OWASP/NodeGoat: many issues. When last scanned, a refresh of package-lock.json removed a malicious package and fully fixed 13 more urgent ones, then came 19 updates.
- https://github.com/vueschool/vuejs-masterclass-2024-edition: an everyday app, to see how a typical project reads.

## Running it

You need Node 26 (see `.nvmrc`).

```sh
npm ci --ignore-scripts
npm run build    # builds the page into web/dist
npm start        # serves the page and the API on http://127.0.0.1:3000
```

Without a built page, `npm start` serves the API alone and says so.

### Configuration

`npm start` reads `.env` if there is one; `.env.example` lists every setting. All of them are optional. They are read once, at startup: `src/config.ts` reads every setting but the three `LLM_*` ones, which `chatCompletionsConfig` in `src/adapters/outbound/llm/chat-completions-config.ts` reads from the environment `config.ts` hands it. A value that is not allowed stops the server from starting, with an error that names the variable and what it allows.

| Setting | Default | Allowed | What it does |
|---|---|---|---|
| `GITHUB_TOKEN` | none | any token | Only raises GitHub's rate limit. The scan reads public repositories, so the token needs no access to anything. It is sent to GitHub only. |
| `LLM_MODEL` | none | a model name | Lets a model reword the plan. Without it, the plan is in its own words and no model is asked. |
| `LLM_BASE_URL` | `http://127.0.0.1:11434/v1` | an http or https URL | A server that speaks the chat completions API. The default is the usual address of a model server on this machine. |
| `LLM_API_KEY` | none | any key | Sent to that server, and refused over plain HTTP to another machine. |
| `PORT` | 3000 | 0 to 65535 | The port on 127.0.0.1; 0 takes any free port. |
| `GITHUB_TIMEOUT_MS` | 10000 | 1 to 120000 | Milliseconds a request to GitHub may take. |
| `OSV_TIMEOUT_MS` | 10000 | 1 to 120000 | The same for OSV.dev. |
| `KEV_TIMEOUT_MS` | 30000 | 1 to 120000 | The same for the CISA KEV catalog. |
| `REGISTRY_TIMEOUT_MS` | 10000 | 1 to 120000 | The same for the npm registry. |
| `LLM_TIMEOUT_MS` | 30000 | 1 to 120000 | The same for the model server. |
| `OSV_DETAILS_AT_ONCE` | 16 | 1 to 50 | OSV.dev advisory detail requests in flight at once. |
| `REGISTRY_AT_ONCE` | 8 | 1 to 50 | npm registry requests in flight at once. |
| `REGISTRY_CACHE_MS` | 600000 | 1 up | Milliseconds the npm registry's answers are kept. |
| `REGISTRY_CACHE_NAMES` | 2000 | 1 up | How many package names' answers are kept. |
| `MAX_REGISTRY_NAMES` | 150 | 1 up | Package names one scan asks the npm registry about, most urgent first; a package past the cap is its own update. |
| `SUMMARY_MAX_LINE_LENGTH` | 200 | 1 up | The most characters a line of a model's plan may hold. |
| `SUMMARY_MAX_SENTENCES` | 2 | 1 up | The most sentences a line of a model's plan may hold. |

Each number is a whole number, digits only. An empty setting takes its default.

For development, run `npm start` and `npm run dev` side by side: the page's development server forwards `/api` to port 3000. `npm run check` type-checks, tests and builds, and CI also runs `npm audit`.

**Trying the page states.** Run `npm run dev` alone, with no API running, and open `http://localhost:5173/?mock`. A small "Mock · dev" toolbar floats over the real page, bottom left, and folds to a pill. Choosing a scan in it, grouped as finished, failed and other, plays it on the page at once, with nothing to type; it also sets the speed (1×, 2× or 4×), jumps to the start page, any step or the end, replays, and turns mock mode off. The address carries what it shows, `?mock=<name>&speed=<n>&at=<step|end>`, so a link or a reload lands on the same screen: `/?mock=typical-repo&at=end` is that review, `/?mock=no-lockfile&at=end` that failure, `/?mock=typical-repo&at=3` step 3, held. Typing a URL and pressing Scan plays the chosen scan, or the first one.
The scans are built by the real domain and presenter with `npm run mock:scenarios`, a test fails when `web/src/mock/scenarios.json` is stale, and the production build leaves them out.

**Production needs auth.** There is no login. The server listens on 127.0.0.1 only, so other machines cannot connect, and it answers 403 with `{ "message" }` to any request whose `Host` header is not `127.0.0.1`, `localhost` or `[::1]` at the port it listens on, in any letter case, so a web page elsewhere cannot reach it by pointing its own host name at this machine. Before it runs anywhere else, it needs authentication in front of it.

### API

| Request | Answer |
|---|---|
| `POST /api/scans` with `{ "url": "<repository URL>" }` | 202, a `Location` of `/api/scans/<id>`, and the new scan. When the repository already has a scan that has not ended, 200 with that scan and its `Location` instead, so a second start never runs a second scan. 400 with `{ "message" }` for a URL that is not a github.com repository, or a body that is not one URL of at most 2,048 characters; 413 for a body too large, and 415 for one that is not JSON. |
| `GET /api/scans/:id` | The scan: `id`, `repo`, `status`, `ended`, `steps`, `stepIndex`, `reason` when it failed, and `report` when it completed |
| `GET /api/scans/:id/events` | Server-sent events: the scan now, then after every change, closing once it completes or fails |
| `GET /`, `GET /scans/:id` | The page, when it is built |

Every error is `{ "message": "<text>" }`, and an unknown or malformed scan id is a 404.

## How it is built

The diagrams use the names in the code. In each flowchart one kind of box is green, and the notes under it say which.

### Layers

```mermaid
flowchart TD
  page["App"] -->|HTTP| server["buildServer"]
  server --> service["ScanService"]
  service --> runner["ScanRunner"]
  runner --> domain["src/domain"]
  runner --> ports["ports.ts"]
  ports -.->|implemented by| outbound["src/adapters/outbound"]
  classDef here fill:#c8f0c8,color:#000
  class domain here
```

- Green is the domain: the rules, which import nothing from the other layers.
- `App` is the page in `web/`. Every file in `web/` imports from `src/` only types, and only from the HTTP adapter.
- `buildServer` is the HTTP adapter. `ScanService` and `ScanRunner` are the application: the use cases, which reach the outside only through the ports in `ports.ts`.
- Shortlist reads GitHub only today. `buildServer` reads a pasted repository URL, and writes each repository's address back, with the `RepoAddressScheme` it is given, and `main.ts` gives it `gitHubAddressScheme`. Another host needs its own `RepoAddressScheme`, and its own `LockfileSource` in place of `GitHubLockfileSource`.
- `main.ts`, the composition root, is the only place adapters are wired to the use cases.

### Where a scan's data comes from

```mermaid
flowchart TD
  ports["ports.ts"] --> lock["GitHubLockfileSource"]
  ports --> osv["OsvAdvisorySource"]
  lock --> github["api.github.com"]
  osv --> osvdev["api.osv.dev"]
  classDef here fill:#c8f0c8,color:#000
  class github,osvdev here
```

- Green is outside the server.
- `GitHubLockfileSource` reads `package-lock.json` from the default branch, and `readPackageLock` turns it into dependencies.
- `OsvAdvisorySource` matches each dependency to its advisories.

```mermaid
flowchart TD
  ports["ports.ts"] --> kev["KevCatalog"]
  ports --> npm["NpmRegistry"]
  kev --> cisa["www#46;cisa.gov"]
  npm --> registry["registry.npmjs.org"]
  classDef here fill:#c8f0c8,color:#000
  class cisa,registry here
```

- Green is outside the server.
- `KevCatalog` loads the CVE ids known to be exploited.
- `NpmRegistry` lists the releases of the packages a change needs, and keeps them in a `ReleaseCache`.

```mermaid
flowchart TD
  ports["ports.ts"] --> chat["ChatCompletionsSummarizer"]
  ports --> repo["InMemoryScanRepository"]
  chat --> llm["LLM_BASE_URL"]
  classDef here fill:#c8f0c8,color:#000
  class llm here
```

- Green is outside the server.
- `ChatCompletionsSummarizer` asks a model to reword the plan, only when `LLM_MODEL` is set.
- `InMemoryScanRepository` keeps the scans in a map, and calls each watcher after a save.

### The domain

```mermaid
classDiagram
  direction TB
  class CompletedScan {
    +report ScanReport
    +summary Summary
  }
  class ScanReport {
    +fixFirst RemediationAction[]
    +canWait RemediationAction[]
    +changes AnyChange[]
    +canWaitChanges AnyChange[]
    +verdict Verdict
  }
  class Summary {
    +lines string[]
    +byModel boolean
  }
  CompletedScan --> ScanReport
  CompletedScan --> Summary
```

- A completed scan holds its report and the summary of its plan.
- `fixFirst` and `canWait` are the ranked actions; `changes` and `canWaitChanges` are what fixes them.
- `verdict` is a getter, worked out from the lists when it is read.

```mermaid
classDiagram
  direction TB
  class Finding {
    +dependency Dependency
    +advisory Advisory
    +ranges AffectedRange[]
  }
  class RemediationAction {
    +dependency Dependency
    +to SemverVersion
    +advisoriesResolved Advisory[]
    +unfixed Advisory[]
  }
  Finding --> Dependency
  Finding --> Advisory
  RemediationAction --> Dependency
  RemediationAction --> Advisory
```

- A `Finding` is one advisory that affects one installed version.
- A `RemediationAction` is one installed version and its advisories: those its target fixes, and those it does not.
- `Dependency` is one installed name and version, with its ways in from each direct dependency.

```mermaid
classDiagram
  direction TB
  class Change {
    <<abstract>>
    +kind ChangeKind
    +items ChangeItem[]
    +difficulty Difficulty
    +group Group
  }
  class RefreshChange {
    +refreshed number
  }
  class UpdateChange
  Change <|-- RefreshChange
  Change <|-- UpdateChange
```

```mermaid
classDiagram
  direction TB
  class Change {
    <<abstract>>
  }
  class OverrideChange {
    +standing Standing
  }
  class PackageChange {
    +pastCap boolean
  }
  Change <|-- OverrideChange
  Change <|-- PackageChange
```

- `Change` is sealed, and drawn over two diagrams: `AnyChange` is its four final classes, and each has a private constructor and a static `of` that freezes it.
- `RefreshChange` refreshes package-lock.json alone, `UpdateChange` updates a direct dependency, `OverrideChange` overrides a nested package, and `PackageChange` changes the package itself.
- Each item is an action the change fixes, with the paths it covers. `difficulty` and `group` are getters, each worked out by a named rule list.
- `refreshed`, `standing` and `pastCap` are getters on `Change`, with defaults, that these final classes override.

### A scan, from start to review

```mermaid
flowchart TD
  post["POST /api/scans"] --> start["ScanService.start"]
  start --> run["ScanRunner.run"]
  run -->|each step| save["ScanRepository.save"]
  save --> watch["ScanRepository.watch"]
  watch --> events["/api/scans/:id/events"]
  events --> review["Review"]
  classDef here fill:#c8f0c8,color:#000
  class post,events here
```

- Green is what the page calls.
- `start` saves a queued scan and answers at once; `run` goes on in the background.
- The steps, in order: reading package-lock.json, looking up advisories, checking known exploited, finding the right updates, ranking, and writing the summary. The runner saves the scan as it enters each one.
- Each save reaches the event stream through `watch`. The page shows each step as it comes. Once the scan completes, it shows "Scan complete" for a moment (`BEAT`), then the `Review`.

### A scan's states

```mermaid
flowchart TD
  queued["QueuedScan"] -->|start| running["RunningScan"]
  running -->|advance| running
  running -->|complete| completed["CompletedScan"]
  running -->|fail| failed["FailedScan"]
  queued -->|fail| failed
  classDef here fill:#c8f0c8,color:#000
  class completed,failed here
```

- Green has ended: `ended` is true, and the event stream closes.
- `Scan` is sealed like `Change`: each state is its own class, and offers only the transitions legal from it. A transition returns a new scan.
- `advance` goes to the next of `STEPS`. A failed scan keeps the step it stopped at, or `not-started` when it failed in the queue.

## Product decisions

- **The scan answers one question.** The band says what to do, for example "Remove 1 malicious package, then make 12 updates", with one quiet line under it, "32 vulnerable packages · 7 of the updates are drop-in", the plan behind a disclosure, and a bar that counts updates: removals, urgent updates, updates that can wait, and what was skipped. Below it:
  - "Start here" holds the first change, its difficulty and the npm command;
  - "Do now" lists up to seven more, and folds the rest;
  - "This week", "Can wait" and what the scan skipped are folded;
  - when the registry cap left some changes naming the package itself, a line after the folds says how many, and why.

  Each change's packages, paths and advisories show only once its Details are opened.
- **Data.** The repository's `package-lock.json` (lockfile version 2 or 3, at the root, on the default branch), advisories from OSV.dev, the CISA known exploited vulnerabilities (KEV) catalog, and the public npm registry. An advisory is malicious when its own id starts with `MAL-`, and exploited when one of its CVE aliases is in KEV.
- **Changes: the dependency you change.** Each action becomes part of a change; those that can wait are grouped the same way, in their own group:
  - a direct package is its own change, "Update underscore to 1.13.8";
  - a nested package is in the refresh change when every range declared for it already admits its fixed version, so refreshing package-lock.json fixes it;
  - otherwise each way it comes in (one per direct dependency, the shortest from it) climbs that direct dependency's releases, re-resolved as npm would, to the lowest that brings a fixed version, "Update mongodb to 3.1.13", whose row says it "fixes bson";
  - when no release does, the change is "Override nconf to 0.11.4", with the note "Or wait for forever to ship a fix";
  - a package with no fixed version is "Replace X", or "Remove X" when it is malicious.

  Updates of one direct dependency merge, with the highest target, so a parent update that a direct update already reaches folds into it. A way the scan cannot follow (a git or tarball dependency on it, a range it cannot read, a name the registry did not answer, or a name past the registry cap) is the package's own update, with a note saying so.
- **Difficulty.** Each change has one tag:
  - "Remove": it fixes a malicious package;
  - "Drop-in": a refresh, or an update within the same major, where a 0.x minor counts as a major;
  - "May need code changes": a major is crossed;
  - "No fix yet".

  "Do now" holds malicious, exploited and critical changes, and high drop-ins. "This week" holds the other urgent changes.
- **The npm command.** Start here gives the command that does the job:
  - `npm update <name>` (or `npm update` for several) refreshes package-lock.json within the ranges you have and leaves package.json alone;
  - `npm install <name>@<version>` changes a direct dependency;
  - an override goes in the `overrides` field of package.json.
- **Plain words.** Each advisory keeps OSV.dev's weakness ids, and the common ones get one fixed sentence in Details, beside the advisory's own summary: "Attackers can change how your app's objects behave" for prototype pollution, "A crafted input can freeze your server" for a regular expression denial of service, and so on for code and command injection, path traversal, cross-site scripting, request forgery, deserialization, open redirects, access-check bypass and information leaks. A specific weakness wins over a generic one; an advisory with none the table knows shows its summary only.
- **One action per installed package version.** Details list each package a change fixes with its installed and target versions, for example "minimist 0.0.8 → 0.2.4". It updates to the lowest fixed version that none of its fixable advisories affects. Advisories that version does not fix are listed as "no fix yet", never hidden. Every change that removes a malicious package warns that its install scripts may already have run and that secrets on those machines should be rotated.
- **Ranking.** Actions are ordered by the first rule that tells them apart: malicious, exploited, severity (critical, high, moderate or unrated, low), runtime before development only, direct before indirect, fix available before none, then name and version. Both lists keep this order.
- **Fix first** holds only what is urgent in production: anything malicious, anything exploited, and critical or high issues in runtime code. Everything else waits, a moderate runtime issue included. Malicious and exploited packages never wait, even when they are development only, because development tools run in CI next to secrets.
- **One risk per change:** the reason of its first action, the first that applies of "Malicious", "Exploited", "Dev only", or the severity, such as "Critical". The ranking uses every signal; the risk shows one.
- **How a package got in.** An indirect package shows its shortest path from a direct dependency, for example "via request → qs, and 2 other ways", where the number counts the other direct dependencies it comes in through on that change.
- **"May need code changes"** marks an update across a major version, across a minor version below 1.0.0, or from any 0.0.x version, as npm's caret ranges read them: `^0.0.8` allows only 0.0.8.
- **The verdict** is critical, high, nothing urgent or clean. The headline says what to do: "Remove 1 malicious package, then make 12 updates", "Make 3 updates", "Nothing urgent: 5 updates can wait", or "No known issues in 120 packages checked". When the verdict is not critical, the band also says how many critical advisories wait because they are only used in development.
- **Nothing is dropped silently.** Lockfile entries that are links, git, file or tarball dependencies, or have a version that cannot be read, and advisories that are withdrawn, have ranges that cannot be read, or whose details OSV.dev cannot find, are logged, returned by the API and shown on the page, each with its reason.
- **The plan.** Behind the "Plan" disclosure, 1 to 5 short lines frame the work, built from the report and its changes alone, so they are right with no model:
  - **Today:** remove a malicious package and rotate CI secrets, or fix what is exploited, or else the first change;
  - **Quick wins:** what one `npm update` fixes, and how many updates drop in;
  - **Needs work:** the changes that cross a major version, the first two named;
  - **Blocked:** packages with no fix, and overrides;
  - **the risk theme:** what most urgent issues let attackers do, such as freeze or crash the server, and how many let them run code.

  A clean scan gets one honest line, and a calm one says what can wait. The domain supplies the facts; the presenter words them.
- **The plan never decides anything.** A report with a malicious action, or with no actions, always gets the plan in its own words, and the model is not asked, so it cannot soften that warning. For any other report a model is given only the plan's facts and asked for one line per line. Its lines are kept only when:
  - there is one per line of the plan, each at most two sentences and 200 characters unless `SUMMARY_MAX_SENTENCES` and `SUMMARY_MAX_LINE_LENGTH` say otherwise;
  - every version-like token is an installed or target version of a change or an action, compared whole, so 4.17.215 is not 4.17.21;
  - every advisory id is an action's id or CVE alias, in any case. An id is two or more letters followed by two or more hyphenated parts, as in `CVE-2020-8203`, and is checked when its first part is in capitals or it holds a digit;
  - every marker, such as `[1]`, is a change's: the model names a package only by its change's marker, and the server puts in the package's name, so the plan shows only the report's own names. A refresh has no marker, and `[0]`, a number past the last change or any other square bracket is refused. The limits count the line as shown, names included. A package name the model writes out instead of a marker cannot be told from a plain word, so it is not caught;
  - there is no link (a scheme, `www.` or a bare domain with a path), markup, code span or control character, and no package-manager command such as `npm install`, though the words alone are fine;
  - "exploit" appears only when something is exploited.

  Otherwise the plan is in its own words. The page marks the model's lines "AI-written".

## Technical decisions

- **Hexagonal layers**, enforced by `test/architecture.test.ts`:
  - `src/domain` holds the rules: pure, immutable, with no packages and no Node built-ins, compiled with its own `tsconfig.json`;
  - `src/application` holds the use cases, the scan runner and the ports;
  - `src/adapters` translates each outside format (GitHub, the npm lockfile, OSV.dev, KEV, the model, HTTP) into domain objects;
  - `src/main.ts` is the only place they are wired together;
  - the page in `web/` may import only types, and only from the HTTP adapter.
- **Closed sets are sealed classes,** such as a change, a scan, a failure, a plan line, an advisory record, a version, a climb and an HTTP outcome. Each is an abstract class with one final class per kind and an `Any…` union of them. Each kind answers for itself what differs; where a switch over the kinds remains, it ends in `unreachable`, so a new kind does not compile until the switch handles it. Ordered decisions, such as the verdict, a change's difficulty and group, and the ranking, are named rule lists, where the first rule that applies wins.
- **Two runtime dependencies, Fastify and npm's own `semver`.** Node 26 runs the TypeScript directly, so the code uses only erasable syntax: no enums, namespaces or parameter properties. Named values are `as const` objects. Every dependency is pinned exactly, and `npm audit` reports 0.
- **Settings are read once, at startup.** `src/config.ts` reads every setting from the environment but the three `LLM_*` ones, which `chatCompletionsConfig` in `src/adapters/outbound/llm/chat-completions-config.ts` reads from the environment `config.ts` hands it. Each default is a named constant in its adapter or the domain. Product rules, such as how many changes Do now shows, stay constants.
- **Progress as server-sent events, through the repository.** The scan repository's `watch` calls each listener after a save, inside a guard that logs a failing listener, so a broken stream never fails a scan. The route sends the current state, then each change, and closes when the scan ends; the page closes its `EventSource` itself on the last state, so the browser does not reconnect. A stream that the browser closes before the last state, as when a restart lost the scan, shows that the scan is gone.
- **One scan per repository at a time.** Starting a scan of a repository that has one under way returns that scan, with 200 instead of 202. The lookup and the save run with nothing in between, so two starts cannot both create one.
- **The npm adapter merges and finds paths.** It resolves each entry's requirements the way Node does, walking up the nested `node_modules` folders, then searches breadth first from what the root and each workspace member list, through skipped entries too, for each package's shortest path. It emits one Dependency per name and version: direct when the root or a workspace member lists it, development only when every listing is, with its shortest way in from each direct dependency that reaches any of its keys (a tie goes to the first by name). A linked local folder, from a `file:` link or any lockfile key outside `node_modules`, counts as the project's own code, so what it declares is direct, as a workspace member's is.
- **The npm registry, never fatal.** Only for what the lockfile cannot settle, the scan reads `https://registry.npmjs.org/<name>` with `Accept: application/vnd.npm.install-v1+json`, the abbreviated metadata of each version's dependencies. Scoped names keep their `@` and encode the `/`. It sends at most `REGISTRY_AT_ONCE` requests at once, each within `REGISTRY_TIMEOUT_MS`, keeps each answer in the process for `REGISTRY_CACHE_MS`, for at most `REGISTRY_CACHE_NAMES` names, and asks for at most `MAX_REGISTRY_NAMES` names a scan, those the urgent changes need first. A package past that cap is its own update, and the review says how many changes that touched. A name it cannot read is logged and left out, and the packages that needed it are their own updates; the scan never fails because of the registry. npm's versions and ranges (`^`, `~`, x-ranges, hyphens, `||`, prerelease rules) are read by npm's own `semver` package; a range it does not read counts as unknown, never as a guess.
- **Outbound hosts.** The server sends requests to `api.github.com`, `api.osv.dev`, `www.cisa.gov` (the KEV feed), `registry.npmjs.org` and, when a model is configured, `LLM_BASE_URL`, and nowhere else. User input chooses only a repository's owner and name.
- **OSV.dev in batches.** Queries go 1,000 per batch, the most OSV.dev accepts, with pagination, then each advisory's details once per scan, `OSV_DETAILS_AT_ONCE` at a time. An entry that lists exact versions instead of a range is read as one range per version, which is how a compromised release is published.
- **Failures the customer can act on.** Each data source that fails gives its own reason: repository not found, no `package-lock.json`, an old lockfile version, GitHub rate limiting, or a source that is unavailable, which for OSV.dev and KEV includes one that refuses or rate-limits a request. An upstream error body is never read into a message or a log, and the names, versions and advisory ids that do go into a log line have their control characters removed. Logs are plain console lines; an unexpected error is logged whole, with its stack.
- **In memory.** Scans live in a map and are lost on restart. Ids are UUIDv7s, and the API looks them up as raw strings, so a malformed id is simply not found.
- **The presenter words everything.** Every change's title, what it fixes, its difficulty and short form, its npm instruction and note, every risk, path, warning, plain-words sentence, calm text, headline and the registry cap line is built on the server; the page adds only its own labels, such as "Start here", "Do now" and the counts. The page loads only its own files, under a content security policy that starts with `default-src 'self'` and also blocks framing (`frame-ancestors 'none'`), form posts to other sites (`form-action 'self'`) and a changed base URL (`base-uri 'none'`).
- **Tests first.** Domain rules have plain unit tests, the application runs against hand-written fakes, adapters against recorded answers through a fake `fetch`, HTTP through `fastify.inject()`, and the page with Vitest and Testing Library. No test uses the network or a real model.

## Limitations

- Public repositories on github.com only, and npm's `package-lock.json` at the root only: no Yarn, no pnpm, no other languages.
- "And N other ways" counts direct dependencies, not every path. Changes follow one way per direct dependency, the shortest from it, so a longer path from the same direct dependency through a parent that pins the old version can keep a nested copy.
- A refresh and a climb take the highest version a range admits as clean when it is at least the fixed version, and ignore the `latest` tag npm prefers.
- The registry is asked about at most `MAX_REGISTRY_NAMES` names a scan, so in a large project the changes past the cap name the package itself.
- Scans are held in memory and lost on restart. There is no login, so the server must stay on 127.0.0.1 until it has auth.
- No reachability analysis: a vulnerable package counts whether or not its vulnerable code is ever called.
- A small local model sometimes writes a line the grounding check refuses; the plan's own words are shown instead.

## Next steps

- **Before production:** a token per customer, a login, and a GitHub App in place of one server-wide token. Only then can the server leave 127.0.0.1.
- **Cache OSV.dev details and the KEV catalog before production.** Every scan fetches them again today.
- **Look up registry names in pages of 150 during the scan,** instead of one capped list, keeping the pages already finished if npm starts throttling.
- **Scan history:** what is new since the last scan of the same repository.
- **Store cached lookups in a database,** so they survive restarts and are shared: registry listings, cached in memory today, and advisory and exploited-list data.
- **Group the review by direct dependency,** so everything that comes in through one is read together.
- Open the update as a pull request.
- Private repositories, through a token that can read them.
- Retry and cancel a scan.
- Yarn, pnpm and other ecosystems.
- Reachability analysis: whether the vulnerable code is ever called.

## How coding agents were used
