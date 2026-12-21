# huntx architecture

huntx drawn as diagrams: the parts and how a run flows through them. The prose
version is [DESIGN.md](DESIGN.md), the rule-by-rule behavior is
[METHOD.md](METHOD.md), and everyday usage is in the [README](../README.md).

In short: three front ends (CLI, web UI, MCP) control one engine that plans and
carries out the exploration of a target. Every action the engine takes passes
through a single tool dispatch into the project's SQLite store, and the only
route to the network is an egress that enforces scope and records everything.

## 1. The big picture

```mermaid
flowchart LR
  subgraph FACES["Front ends - people and agents"]
    CLI["CLI<br/>init / serve / run / report"]
    WEB["Web UI<br/>localhost:8733"]
    MCP["MCP server<br/>external agents"]
  end

  subgraph ENGINE["Engine - one per project"]
    PLAN["Planner<br/>posts intents"]
    WORK["Workers<br/>one intent at a time"]
  end

  TOOLS["tools.py<br/>single dispatch, shared with MCP"]
  STORE[("SQLite store<br/>the only source of truth")]
  EGRESS["Egress - curl_cffi via httpx<br/>scope gate, pacing, capture"]
  OAST["OAST<br/>interactsh callbacks"]
  LLM["LLM pool<br/>planner / worker / filter"]
  TARGET(["Target<br/>in scope only"])

  CLI --> TOOLS
  WEB --> TOOLS
  MCP --> TOOLS
  PLAN --> TOOLS
  WORK --> TOOLS
  TOOLS --> STORE
  WORK --> EGRESS
  EGRESS -->|in scope| TARGET
  EGRESS --> STORE
  WORK <--> OAST
  TARGET -.blind callback.-> OAST
  PLAN <--> LLM
  WORK <--> LLM
```

What to take from it:

- **There is one source of truth: the store.** Markdown and reports are
  rendered from it whenever they are needed; nothing keeps a second copy.
- **All writes pass through `tools.py`.** The tools the engine calls and the
  tools MCP exposes are the same tools, behind the same dispatch and the same
  rules. Server handlers, CLI commands and engine code never write to the store
  on their own.
- **A single way out.** Traffic reaches the target only through the egress,
  which checks scope, paces requests and records every exchange. No other path
  touches the network.
- **Scope is consent.** Out-of-scope requests are refused before they are
  sent; in-scope ones need no additional approval.

## 2. Where config lives

Each config file has one owner. The global file defines everything and holds
every secret - the workspace root, the model roster and the accounts - and all
engagements share it. A project folder contains no credentials; it only says,
by nick, which of those accounts the engagement may use. Projects never inherit
from one another.

```mermaid
flowchart TB
  subgraph GLOBAL["~/.config/huntx/config.toml - mode 0600<br/>all definitions, all secrets"]
    direction TB
    W["#91;workspace#93;<br/>workspace root"]
    L["#91;llm.*#93;<br/>model roster - base_url, api_key"]
    A["#91;identity.*#93; #91;mailbox.*#93; #91;oast.*#93;<br/>accounts - passwords, tokens"]
  end

  subgraph PROJ["project folder - one per engagement, no credentials"]
    direction TB
    C["config/config.toml<br/>#91;access#93;: allowed accounts, by nick<br/>plus egress headers"]
    R["config/run.toml<br/>engine settings - model nicks, workers,<br/>noise, budgets, trace"]
    S["config/scope.toml<br/>the consent - in / out of scope"]
    DB[("data/db.sqlite<br/>the store - fingerprints, never values")]
    BLOB["data/blobs/<br/>request and response bodies"]
  end

  W -.->|"projects sit under the root"| PROJ
  L -.->|"models named by nick"| R
  A -.->|"accounts named by nick"| C
```

- **Secrets** - API keys, identity and mailbox passwords, OAST tokens - exist
  only in the global file, at mode `0600`. They are never written to a project
  file, the store or the repository; the store keeps fingerprints instead.
- **`[access]`** denies by default: a project can use only the identities,
  mailboxes and OAST servers it lists. The config a tool sees is the
  intersection of the global accounts and that list, so an account missing from
  it hits the tool's ordinary "no such identity" refusal.
- **`run.toml`** holds the engine settings and is kept per project, which is
  why the UI shows your last choices after a reload.
- **`scope.toml`** is the boundary the egress enforces.

## 3. How planner and workers take turns

A tour switches between planning and working until the goals are met or the
budget is used up. The planner does not explore and the workers do not plan.

```mermaid
flowchart TB
  START(["Tour begins<br/>huntx run / UI"]) --> PLAN["Planner reviews the state<br/>goals, frontier, facts, coverage, budget"]
  PLAN --> Q{"Anything left uncovered?"}
  Q -->|yes| ADD["Post up to 4 intents<br/>summary + hypothesis + lineage"]
  Q -->|covered / waiting| DONE(["Goals met or budget gone"])
  ADD --> CLAIM["A worker claims an open intent<br/>lease + heartbeat"]
  CLAIM --> EXPLORE["Worker explores<br/>http_request / dns_resolve / sandbox_exec<br/>checks traffic and nodes first"]
  EXPLORE --> WRITE["Records results as they come<br/>assets, facts, findings, coverage"]
  WRITE --> SETTLE["Settles the intent<br/>done / exhausted / blocked"]
  SETTLE --> FOLD["Cold settled nodes are folded into digests<br/>so the planner's context stays small"]
  FOLD --> B{"Budget remaining?"}
  B -->|yes| PLAN
  B -->|no| DONE
```

- **An intent is one unit of work:** a single question about the target, plus
  todos a worker can carry out. Depth wins over breadth - run a few routes with
  different mechanisms side by side, and put a step-by-step chain as todos on a
  single intent.
- **A claim is a lease.** The worker keeps it alive with a heartbeat; when the
  lease goes stale a sweeper puts the intent back to open.
- **Budgets** cap tokens per tour and turns and wall-clock seconds per intent.
  Near the limit a wrap-up signal tells the worker to record what it has before
  exploration closes.

## 4. The exploration graph

Work forms a graph: typed nodes connected by lineage edges. Nothing gets deleted
or rewritten. Old settled areas are folded into digests, yet each member remains
readable.

```mermaid
flowchart TB
  GOAL["goal<br/>what counts as success"]
  INTENT["intent<br/>a question to answer"]
  FACT["fact<br/>a single observation"]
  FIND["finding<br/>a demonstrated defect"]
  HINT["hint<br/>steering from the operator"]
  DIGEST["digest<br/>folded cold nodes"]
  COV["coverage<br/>surface x risk examined"]
  ASSET["asset<br/>endpoint / param / service"]
  TRAF["traffic<br/>recorded exchange"]

  GOAL -->|spawns| INTENT
  INTENT -->|yields| FACT
  INTENT -->|yields| FIND
  INTENT -->|records| COV
  FACT -->|leads to a new| INTENT
  HINT -.steers.-> INTENT
  DIGEST -.covers.-> FACT
  FACT -->|anchored to| ASSET
  FIND -->|evidence refs| TRAF
```

- The node kinds are `goal`, `intent`, `fact`, `finding`, `hint` and `digest`.
- **A finding has two independent axes:** verification is the machine's and
  comes only from checked proof; triage is the human's. CVSS is derived from
  the vector alone.
- **Coverage counts as a result.** A surface that came back clean is recorded,
  so a missing finding is never confused with a test that never happened.

## 5. One worker tool call, start to finish

A request to the target is safe by design: it clears the scope gate, the
workbench adds the credential (the agent never holds it), the exchange is
recorded, and noise can be cut before the model reads the result.

```mermaid
sequenceDiagram
  participant W as Worker - LLM
  participant T as tools.py dispatch
  participant E as Egress
  participant DB as Store
  participant F as tool_filter - local LLM

  W->>T: http_request(method, url, identity)
  T->>E: send
  E->>E: scope check - refuse when out of scope
  E->>E: inject identity credential, pace via Governor
  E->>DB: record request + response (traffic + blob)
  E->>F: filter the target-sourced body (cut-only)
  F-->>W: result - body cut at birth, address for the rest
  W->>T: fact_record / finding_report / coverage_record
  T->>DB: write - dedup, verify quotes against recorded traffic
```

- **The agent never touches a credential.** It names the identity and the
  egress adds the secret on the way out. No tool result contains a secret or a
  live session cookie.
- **The filter can only remove**, and only from output that came from the
  target. Every kept fragment must match the source verbatim, otherwise the
  whole body is returned. `traffic_get`, the address lookup, is never filtered.

## 6. Adding a tool

Each capability of the planner or the worker is a single typed tool in
`tools.py`. Arbitrary code runs in exactly one place - the opt-in sandbox,
inside a jail with no network. Anything else is either a tool or not available
at all.

- **General host compute** (crypto, encoding, building or reading a checkout)
  does not get one tool per operation. Enabling `[sandbox]` gives the worker
  `sandbox_exec`: a shell command run in a bubblewrap jail without network that
  can use the host's own tools. See `sandbox_exec` in `tools.py` and
  `sandbox.py`.
- **A new tool consists of** a schema in `tools.py` (name, fields and a short
  description that states only the spec) and a handler. Text the model reads is
  kept terse and length-capped, enforced by
  `tests/test_prompts.py::test_model_facing_text_is_dry`.
- **Rules are enforced by the tool and the store, not by prompts.** A rule that
  exists only in prompt text is not enforced.

```mermaid
flowchart LR
  SCHEMA["schema in tools.py<br/>name + fields + spec"] --> DISPATCH["single dispatch<br/>engine loop and MCP"]
  HANDLER["handler<br/>validates, writes, refuses"] --> DISPATCH
  DISPATCH --> ENGINE["worker / planner<br/>in-process"]
  DISPATCH --> MCPFACE["MCP server<br/>external agents"]
```

The workflow is described in [CONTRIBUTING.md](../CONTRIBUTING.md), and the
conventions the code follows in [AGENTS.md](../AGENTS.md).
