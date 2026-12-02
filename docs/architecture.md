# Architecture

Shortlist in three C4 levels: the system in its context, its containers, and the components of the server.

## Context

```mermaid
C4Context
  Person(lead, "Engineering lead", "Wants the dependency updates to make first")
  System(shortlist, "Shortlist", "Turns a scan into a shortlist")
  System_Ext(github, "GitHub", "The repository and its lockfile")
  System_Ext(osv, "OSV.dev", "Advisories per package version")
  System_Ext(kev, "CISA KEV", "Known exploited vulnerabilities")
  System_Ext(npm, "npm registry", "Releases and their ranges")
  System_Ext(model, "Model server", "Optional: chat completions")
  Rel(lead, shortlist, "Pastes a repository URL")
  Rel(shortlist, github, "Reads package-lock.json")
  Rel(shortlist, osv, "Looks up advisories")
  Rel(shortlist, kev, "Loads the catalog")
  Rel(shortlist, npm, "Reads releases")
  Rel(shortlist, model, "Asks to reword the plan")
  UpdateLayoutConfig($c4ShapeInRow="1", $c4BoundaryInRow="1")
```

- The engineering lead pastes a public GitHub repository and reads the review.
- Shortlist reads the lockfile from GitHub, advisories from OSV.dev, the exploited list from CISA KEV and releases from the npm registry.
- The model server is optional: any server that speaks the chat completions API, asked only with `LLM_MODEL` set.

Zoom in: [containers](#containers)

## Containers

```mermaid
C4Container
  Person(lead, "Engineering lead")
  System_Boundary(shortlist, "Shortlist") {
    Container(page, "Page", "React", "web/")
    Container(server, "Server", "Fastify, Node", "src/")
    ContainerDb(scans, "Scan repository", "In memory", "InMemoryScanRepository")
  }
  System_Ext(outside, "Outside systems", "GitHub, OSV.dev, CISA KEV, npm")
  Rel(lead, page, "Pastes a URL, reads the review")
  Rel(page, server, "Starts and follows a scan", "HTTP, events")
  Rel(server, scans, "Saves and watches scans")
  Rel(server, outside, "Reads")
  UpdateLayoutConfig($c4ShapeInRow="1", $c4BoundaryInRow="1")
```

- **Page:** React, built by Vite into `web/dist`. It imports from `src/` only types, and only from the HTTP adapter.
- **Server:** Fastify on Node, which runs the TypeScript directly. It serves the built page and the API on 127.0.0.1 only.
- **Scan repository:** a map in the server's memory, so scans are lost on restart. Its `watch` feeds the server-sent events.

Zoom in: [components](#components)

## Components

```mermaid
C4Component
  Container(page, "Page", "React")
  Container_Boundary(server, "Server") {
    Component(http, "HTTP adapter", "buildServer", "Routes, events, presenter")
    Component(service, "ScanService", "", "Starts and follows scans")
    Component(runner, "ScanRunner", "", "Runs one scan")
    Component(domain, "Domain", "src/domain", "The rules")
    Component(ports, "Ports", "ports.ts", "What the use cases call")
    Component(adapters, "Outbound adapters", "src/adapters/outbound", "Fill the ports")
  }
  Rel(page, http, "HTTP, events")
  Rel(http, service, "start, get, watch")
  Rel(service, runner, "Runs the queued scan")
  Rel(runner, domain, "Ranks, plans, reports")
  Rel(runner, ports, "Reads, saves")
  Rel(adapters, ports, "Implement")
  UpdateLayoutConfig($c4ShapeInRow="1", $c4BoundaryInRow="1")
```

- **HTTP adapter** (`src/adapters/inbound/http`): `buildServer` holds the routes and the event stream, and the presenter words every title, risk and note.
- **Application** (`src/application`): `ScanService` starts and follows scans, and `ScanRunner` runs one through its steps. They reach the outside only through the ports in `ports.ts`.
- **Domain** (`src/domain`): the rules. It imports nothing from the other layers, and compiles with no Node or web globals.
- `src/main.ts` is the only place the adapters are wired to the use cases. `test/architecture.test.ts` checks the import direction.

### Outbound adapters

```mermaid
C4Component
  Container_Boundary(outbound, "src/adapters/outbound") {
    Component(github, "github", "GitHubLockfileSource", "LockfileSource")
    Component(osv, "osv", "OsvAdvisorySource", "AdvisorySource")
    Component(kev, "kev", "KevCatalog", "ExploitedCatalog")
    Component(npm, "npm", "NpmRegistry", "PackageRegistry")
    Component(llm, "llm", "ChatCompletionsSummarizer", "Summarizer")
    Component(memory, "in-memory", "InMemoryScanRepository", "ScanRepository")
  }
  System_Ext(gh, "GitHub")
  System_Ext(osvdev, "OSV.dev")
  System_Ext(cisa, "CISA KEV")
  System_Ext(registry, "npm registry")
  System_Ext(model, "Model server")
  Rel(github, gh, "package-lock.json")
  Rel(osv, osvdev, "Advisories")
  Rel(kev, cisa, "The catalog")
  Rel(npm, registry, "Releases")
  Rel(llm, model, "Optional")
  UpdateLayoutConfig($c4ShapeInRow="1", $c4BoundaryInRow="1")
```

- Each adapter fills the port under its name, such as `LockfileSource` for `GitHubLockfileSource`.
- `github` parses the lockfile with `readPackageLock`, from the `npm` folder.
- `npm` keeps releases between scans in `InMemoryReleaseCache`. A registry that cannot be read never fails a scan.
- `llm`'s lines are kept only when they pass the grounding check. Otherwise the plan keeps its own words.
