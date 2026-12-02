# Architecture

Shortlist's architecture: an overview; the C4 levels, which are the system in its context, its containers and the components of the server; a scan step by step, which is C4's dynamic view; and the outbound adapters. Dark blue is Shortlist and its user, light blue its parts, grey the systems outside it, and green the domain.

## Overview

```mermaid
flowchart LR
  lead["Engineering lead"] --> page["Page"]
  page -->|HTTP, events| http
  subgraph server["Server"]
    direction LR
    http["HTTP adapter"] --> service["ScanService"]
    service --> runner["ScanRunner"]
    runner --> ports["Ports"]
    runner --> domain["Domain"]
    ports -.-|implemented by| adapters["Outbound adapters"]
  end
  adapters --> github
  adapters --> osv
  adapters --> kev
  adapters --> npm
  adapters --> model
  subgraph outside["Outside systems"]
    github["GitHub"]
    osv["OSV.dev"]
    kev["CISA KEV"]
    npm["npm registry"]
    model["Model server (optional)"]
  end
  classDef person fill:#08427b,color:#fff
  classDef part fill:#438dd5,color:#fff
  classDef external fill:#999999,color:#fff
  classDef domain fill:#c8f0c8,color:#000
  class lead person
  class page,http,service,runner,ports,adapters part
  class github,osv,kev,npm,model external
  class domain domain
```

- The engineering lead uses the page, which starts and follows a scan through the server's HTTP adapter.
- `ScanRunner` runs the scan on the domain's rules. It reaches the outside only through the ports in `ports.ts`, which the outbound adapters implement, each against one outside system.

Zoom in: [context](#context)

## Context

```mermaid
flowchart LR
  lead["Engineering lead"] -->|pastes a URL| shortlist["Shortlist"]
  shortlist -->|reads the lockfile| github
  shortlist -->|looks up advisories| osv
  shortlist -->|loads the catalog| kev
  shortlist -->|reads releases| npm
  shortlist -->|asks to reword| model
  subgraph outside["Outside systems"]
    github["GitHub"]
    osv["OSV.dev"]
    kev["CISA KEV"]
    npm["npm registry"]
    model["Model server (optional)"]
  end
  classDef person fill:#08427b,color:#fff
  classDef system fill:#08427b,color:#fff
  classDef external fill:#999999,color:#fff
  class lead person
  class shortlist system
  class github,osv,kev,npm,model external
```

- The engineering lead pastes a public GitHub repository and reads the review.
- Shortlist reads the lockfile from GitHub, advisories from OSV.dev, the exploited list from CISA KEV, and from the npm registry the releases a fix needs.
- The model server is optional: any server that speaks the chat completions API, asked only with `LLM_MODEL` set.

Zoom in: [containers](#containers)

## Containers

```mermaid
flowchart LR
  lead["Engineering lead"] --> page
  subgraph shortlist["Shortlist"]
    direction LR
    page["Page (React)"] -->|HTTP, events| server["Server (Fastify, Node)"]
    server --> scans["Scan repository (in memory)"]
  end
  server --> github
  server --> osv
  server --> kev
  server --> npm
  server --> model
  subgraph outside["Outside systems"]
    github["GitHub"]
    osv["OSV.dev"]
    kev["CISA KEV"]
    npm["npm registry"]
    model["Model server (optional)"]
  end
  classDef person fill:#08427b,color:#fff
  classDef part fill:#438dd5,color:#fff
  classDef external fill:#999999,color:#fff
  class lead person
  class page,server,scans part
  class github,osv,kev,npm,model external
```

- **Page:** React, built by Vite into `web/dist`. It imports from `src/` only types, and only from the HTTP adapter.
- **Server:** Fastify on Node, which runs the TypeScript directly. It serves the built page and the API on 127.0.0.1 only.
- **Scan repository:** `InMemoryScanRepository`, a map in the server's memory, so scans are lost on restart. Its `watch` feeds the server-sent events.

Zoom in: [components](#components)

## Components

```mermaid
flowchart LR
  page["Page"] -->|HTTP, events| http
  subgraph server["Server"]
    direction LR
    http["HTTP adapter"] -->|start, get, watch| service["ScanService"]
    service -->|runs| runner["ScanRunner"]
    runner -->|reads, saves| ports["Ports"]
    runner -->|ranks, plans| domain["Domain"]
    ports -.-|implemented by| adapters["Outbound adapters"]
  end
  classDef part fill:#438dd5,color:#fff
  classDef domain fill:#c8f0c8,color:#000
  class page,http,service,runner,ports,adapters part
  class domain domain
```

- **HTTP adapter** (`src/adapters/inbound/http`): `buildServer` holds the routes and the event stream, and the presenter words every title, risk and note.
- **Application** (`src/application`): `ScanService` starts and follows scans, and `ScanRunner` runs one through its steps. They reach the outside only through the ports in `ports.ts`.
- **Domain** (`src/domain`): the rules. It imports nothing from the other layers, and compiles with no Node or web globals.
- `src/main.ts` is the only place the adapters are wired to the use cases. `test/architecture.test.ts` checks the import direction.

See also: [a scan, step by step](#a-scan-step-by-step)

## A scan, step by step

What `ScanRunner.run` does, in order. Light blue steps are outbound adapters, green ones the domain.

```mermaid
flowchart LR
  lockfile["GitHubLockfileSource"] --> packages["readPackageLock"]
  packages --> osv["OsvAdvisorySource"]
  osv --> kev["KevCatalog"]
  kev --> rank["rankActions"]
  rank --> registry["NpmRegistry"]
  registry --> plan["reportOf"]
  plan -.->|optional| model["ChatCompletionsSummarizer"]
  classDef part fill:#438dd5,color:#fff
  classDef domain fill:#c8f0c8,color:#000
  class lockfile,packages,osv,kev,registry,model part
  class rank,plan domain
```

- `GitHubLockfileSource` fetches `package-lock.json` from GitHub, and `readPackageLock` turns it into the installed packages.
- `OsvAdvisorySource` finds each package's advisories on OSV.dev, and `KevCatalog` loads CISA KEV, so the exploited ones are marked.
- `rankActions` splits the findings into Fix first and Can wait. `NpmRegistry` then fetches only the releases the Changes need.
- `reportOf` plans the Changes with `planChanges`, whose `Climber` walks a direct dependency's releases to find one that fixes a nested package. With `LLM_MODEL` set, `ChatCompletionsSummarizer` rewords the plan.

## Outbound adapters

| Folder | Class | Outside system |
|---|---|---|
| `github` | `GitHubLockfileSource` | GitHub |
| `osv` | `OsvAdvisorySource` | OSV.dev |
| `kev` | `KevCatalog` | CISA KEV |
| `npm` | `NpmRegistry` | npm registry |
| `llm` | `ChatCompletionsSummarizer` | Model server (optional) |
| `in-memory` | `InMemoryScanRepository` | None: the server's memory |

- Each class implements one port in `ports.ts`: `LockfileSource`, `AdvisorySource`, `ExploitedCatalog`, `PackageRegistry`, `Summarizer` and `ScanRepository`.
- `GitHubLockfileSource` parses the lockfile with `readPackageLock`, from the `npm` folder.
- `NpmRegistry` keeps releases between scans in `InMemoryReleaseCache`. A registry that cannot be read never fails a scan.
