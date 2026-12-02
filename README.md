# Shortlist

Turns a dependency scan into a shortlist of what to fix first, and why.

Paste the URL of a public [GitHub](https://github.com) repository with a `package-lock.json`. Shortlist checks every installed package against [OSV.dev](https://osv.dev) and the [CISA known exploited vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), asks the [npm registry](https://www.npmjs.com) about the releases a fix needs, and answers one question: which dependency updates to make first.

It is built for an engineering lead without a security team. A scanner report lists every advisory in every package. Shortlist lists the few Changes to make, each the dependency you actually change: refresh package-lock.json, update a direct dependency, or override a nested one. Each says how hard it is and what it fixes. Everything else waits under "Can wait".

![The start page, with its example](docs/images/start.png)

![A finished review](docs/images/review.png)

## Running it

You need Node 26 (see `.nvmrc`).

```sh
npm ci --ignore-scripts
npm run build    # builds the page into web/dist
npm start        # serves the page and the API on http://127.0.0.1:3000
```

### Every state, with no API

```sh
npm ci --ignore-scripts
npm run dev      # then open http://localhost:5173/?mock
```

A small "Mock · dev" toolbar floats over the real page. It plays 27 recorded scans: finished, failed and other. It sets the speed, jumps to any step or the end, and replays. The address holds what it shows, so a link lands on the same screen. The scans are built by the real domain and presenter (`npm run mock:scenarios`), a test fails when they are stale, and the production build leaves them out.

### Settings

All settings are optional. `npm start` reads `.env` if there is one. These are the ones you may want:

| Setting | What it does |
|---|---|
| `GITHUB_TOKEN` | Only raises GitHub's rate limit. It needs no access to anything. |
| `LLM_MODEL` | Lets a model reword the plan. Without it, no model is asked. |
| `LLM_BASE_URL` | A server that speaks the chat completions API. Defaults to `http://127.0.0.1:11434/v1`. |
| `LLM_API_KEY` | Sent to that server. Refused over plain HTTP to another machine. |

`.env.example` lists the rest: the port, timeouts, request limits, the registry cache and cap, and the plan's line limits. A value that is not allowed stops the server at startup, with an error that names the setting.

`npm run check` type-checks, tests and builds.

## Examples to try

With no network, in mock mode:

- `/?mock=typical-repo&at=end`: a typical review.
- `/?mock=malicious-first&at=end`: a malicious package comes first.
- `/?mock=no-lockfile&at=end`: a repository without a lockfile.
- `/?mock=typical-repo&at=3`: step 3 of a scan, held.

Live, on the start page:

- https://github.com/OWASP/NodeGoat: an app that is vulnerable on purpose, with many issues.
- https://github.com/vueschool/vuejs-masterclass-2024-edition: an everyday app, to see how a typical project reads.

![A scan in progress](docs/images/scan-running.png)

## Product decisions

- **One question, one answer.** The band says what to do, such as "Remove 1 malicious package, then make 12 updates". "Start here" holds the first Change and its npm command. "Do now" lists up to seven more. "This week", "Can wait" and what was skipped are folded.
- **A Change is the dependency you change.** A nested package is fixed by a refresh when its ranges already allow the fix. Otherwise Shortlist climbs the direct dependency's releases to the lowest that brings a fixed version, as npm would resolve it. When none does, it suggests an override. Updates of one direct dependency merge.
- **Fix first is narrow.** Only malicious packages, exploited advisories, and critical or high issues in runtime code. Malicious and exploited packages never wait, even when development only, because development tools run in CI next to secrets.
- **Ranking is a list of rules.** The first rule that tells two actions apart wins: malicious, exploited, severity, runtime, direct, fix available, then name.
- **One difficulty tag per Change:** "Remove", "Drop-in", "May need code changes" (a major, a 0.x minor or any 0.0.x change is crossed) or "No fix yet".
- **Plain words.** Common weaknesses get one fixed sentence, such as "A crafted input can freeze your server".
- **Nothing is dropped silently.** Lockfile entries and advisories the scan cannot use are logged, returned by the API and shown, each with its reason.
- **The plan works without a model.** 1 to 5 short lines are built from the report alone. A model may only reword them, and its lines are kept only when they pass a grounding check: every version, advisory id and package marker must be the report's own, with no links or commands. A report with a malicious package never goes to a model, so it cannot soften that warning. The page marks a model's lines "AI-written".

![A Change opened to its Details](docs/images/change-details.png)

## How it is built

A scan, step by step, as `ScanRunner` runs it:

```mermaid
flowchart TD
  lockfile["GitHubLockfileSource"] --> packages["readPackageLock"]
  packages --> osv["OsvAdvisorySource"]
  osv --> kev["KevCatalog"]
  kev --> rank["rankActions"]
  rank --> registry["NpmRegistry"]
  registry --> plan["reportOf"]
  plan -.->|optional| model["ChatCompletionsSummarizer"]
  classDef domain fill:#c8f0c8,color:#000
  class rank,plan domain
```

- `GitHubLockfileSource` fetches `package-lock.json` from GitHub, and `readPackageLock` turns it into the installed packages.
- `OsvAdvisorySource` finds each package's advisories on OSV.dev, and `KevCatalog` loads CISA KEV, so the exploited ones are marked.
- `rankActions` splits the findings into Fix first and Can wait. `NpmRegistry` then fetches only the releases the Changes need.
- `reportOf` plans the Changes with `planChanges`, whose `Climber` walks a direct dependency's releases to find one that fixes a nested package.
- With `LLM_MODEL` set, `ChatCompletionsSummarizer` rewords the plan. Green is the domain.

| Request | Answer |
|---|---|
| `POST /api/scans` with `{ "url": "…" }` | 202 and the new scan, or 200 and the scan already under way for that repository |
| `GET /api/scans/:id` | The scan, with its report once it completes |
| `GET /api/scans/:id/events` | Server-sent events: the scan now, then after every change |

The C4 diagrams (context, containers, components) are in [docs/architecture.md](docs/architecture.md).

## Technical decisions

- **Hexagonal layers, enforced by a test.** `test/architecture.test.ts` checks import direction, and bans packages and Node built-ins in the domain and application.
- **Closed sets are sealed classes,** such as a Change, a scan's state and a failure. A switch over the kinds ends in `unreachable`, so a new kind does not compile until it is handled. Ordered decisions are named rule lists.
- **Two runtime dependencies,** Fastify and npm's own `semver`. Node 26 runs the TypeScript directly, so the code uses only erasable syntax. Every dependency is pinned exactly.
- **Progress as server-sent events.** The runner saves the scan at each step, and the repository's `watch` feeds the stream.
- **One scan per repository at a time.** A second start returns the scan already under way.
- **The npm registry is never fatal.** It is asked only what the lockfile cannot settle, with a cap per scan. A package it cannot answer for is its own update, with a note.
- **The server words everything.** The page adds only its own labels, so the API and the page cannot disagree.
- **Tests first.** Domain rules have plain unit tests, the application runs against hand-written fakes, adapters against recorded answers through a fake `fetch`, HTTP through `fastify.inject()`, and the page with Vitest and Testing Library. No test uses the network or a real model.

## Limitations

- Public github.com repositories and npm's `package-lock.json` at the root only: no Yarn, no pnpm, no other languages.
- Scans live in memory and are lost on restart.
- No login. The server listens on 127.0.0.1 only, and refuses a request whose `Host` is not local. It needs auth before it runs anywhere else.
- Changes follow one way in per direct dependency, the shortest, so a longer path can keep a nested copy.
- In a large project, Changes past the registry cap name the package itself.
- No reachability analysis: a vulnerable package counts whether or not its code is called.
- A small local model sometimes writes a line the grounding check refuses. The plan's own words are shown instead.

## Next steps

- Auth, a token per customer and a GitHub App, so the server can leave 127.0.0.1.
- Cache OSV.dev details and the KEV catalog, and keep cached lookups in a database.
- Scan history: what is new since the last scan.
- Group the review by direct dependency.
- Open the update as a pull request.
- Private repositories, Yarn, pnpm and other ecosystems.
- Reachability analysis.

## How coding agents were used

- **Spec first.** `openspec/config.yaml` holds the product, the customer, the glossary and the rules. `openspec/specs/dependency-triage/spec.md` holds the requirements as built, each with scenarios. A change in behaviour started as a `spec:` commit, reviewed before it was built.
- **Tests first.** Each scenario maps to a test named after it. In the history, a `test:` commit lands before the `feat:` commit that makes it pass.
- **Small pull requests.** The work landed as small pull requests, split by dependency, each kept under about 400 lines of production code, and merged in order.
- **An independent check.** Before each pull request was opened, a separate agent that had not written it checked it against the agreed rules: the layers, the style rules, tests before code, the line cap and the pull request's description.
- **People decided.** Agents wrote code and tests to the spec. The product decisions, the trade-offs and the final review were mine.
