# huntx design

Each engagement gets its own project folder, each project its own SQLite file,
and a single process (`huntx serve`) serves all of them. This document describes
what the repository actually contains: the modules, the schema, the engine loop
and the tool surface.

## 1. On disk

```
~/.config/huntx/config.toml        global: [workspace], roster [llm.*], accounts (0600)
~/bugbounty/<name>/                   a project is a folder
  config/config.toml                  [access] lists + egress headers/proxy + [project] tz (no secrets)
  config/scope.toml                   what may be touched - the consent
  config/run.toml                     engine settings: models per role, workers, noise, budgets
  data/db.sqlite                      the entire store (this schema)
  data/blobs/                         content-addressed bodies
  reports/                            exported submissions
```

The tool itself is a single repository built into a single wheel. The React UI
source sits in `web/`, and `npm run build` compiles it into `src/huntx/web/`.
That directory is generated and never committed: during the wheel build
`hatch_build.py` runs the npm build and packs the output, so
`pip install huntx` works without Node. `huntx serve` exposes everything on
one port - the UI at `/`, the REST API at `/api/*` and MCP at `/mcp`.

A directory counts as a project as soon as it contains `config/config.toml` or
`data/db.sqlite`. `huntx init` creates both subfolders. Projects are found by
scanning directories, not through a registry table, so moving an engagement
means copying its folder and forgetting one means deleting it.

Every config file has a single owner. The **global** file defines everything
and holds every secret, and all engagements share it:

- `[workspace]` - the project root. It cannot live inside a project, because it
  is how projects are located in the first place.
- `[llm.<nick>]` - the model roster (provider, model, base_url, api_key).
- the accounts: `[identity.<nick>]` (passwords), `[mailbox.<nick>]` (IMAP,
  passwords), `[oast.<nick>]` (tokens) and `[proxy.<nick>]` (an egress proxy
  URL, which may contain credentials).

A credential is therefore entered once, not separately for every program.

The **project's** `config/config.toml` contains *no credentials*. Its
`[access]` section names, by nick, what the engagement may use (`identities`,
`mailboxes`, `oast`). Next to it sit `[egress.headers]` and `[egress] proxy`, a
nick pointing at a global `[proxy.*]` through which the target's traffic is
routed - useful when a WAF blocks datacenter IPs. A proxy only adds a transport
hop and does not change consent: the scope gate checks every URL before
anything reaches the proxy. A proxy nick that is not defined is a hard error and
never quietly falls back to a direct connection, which would expose the host's
real IP. A `[project]` section holds the engagement's own non-secret settings:
`tz` fixes the IANA zone the engine uses for store timestamps (unset = the
system zone). It is applied to the process when a run starts, so the store, the
UI and the agent all read the same local clock - the store holds no UTC and the
display layer does no shifting. Model choice is a setting rather than an
account, so it lives in `run.toml`, not here.

Access is **deny-by-default**: any kind of account `[access]` does not list is
off limits to the project. What a tool sees is the *intersection* of the global
accounts with the access lists, so an account the project may not use simply
does not exist for it, and the tool's usual "no such identity" refusal handles
it. Each file rejects the other's sections and says where they belong: an
`[identity]` (or any other account) in a project file is an error, so is
`[access]` in the global file, and so is any section a file does not know at
all - the three project files are rewritten in full on save. They are edited in
the web UI's Settings tab, as forms and pickers over the same three files, with
models and accounts chosen from the global roster by name. The global file stays
at 0600 because it holds the secrets; the store holds only fingerprints. A tool
that has just a store reaches the project config through it
(`store.path.parent.parent / config`) and then resolves it against the global
accounts.

`run.toml` holds the engine settings: a model per role (`planner`, `worker`,
each a nick or a failover chain), an optional `tool_filter` model, worker
count, noise profile, token/turn/second budgets, patrol interval and trace.
Planner and worker each run on their own model, and the planner's model also
handles cold-digest compression. The Settings tab presents it as a form and
saves the whole file; starting the engine saves the settings it ran with, while
`huntx run` reads it for every flag that was not given and never writes it.
A missing value means the default; a value out of range is refused rather than
clamped. It contains no secrets, since each model is a nick into the global
roster.

## 2. Two graphs joined by anchors

The store keeps *what exists* apart from *what was tried*, and links the two:

| Graph | Answers | Tables |
|---|---|---|
| Asset | what exists? | `asset` - root_domain → subdomain → service/app → endpoint |
| Exploration | what was tried, what came of it, and why? | `node`, `edge` |
| Link | which direction touched which thing? | `anchor` |
| Coverage | which surface was examined for which risk class? | `coverage` |

**Assets** are deduplicated on a key computed in code (host, `METHOD url`,
`ip:port/service`), with structured attributes - ports, parameters,
technologies - stored in `data`. Assets belong to a project. A second
engagement against the same target builds a second graph on purpose, so the two
histories never mix.

**Nodes** come in six kinds, each with its own state machine:

| kind | states | meaning |
|---|---|---|
| `goal` | open / met / abandoned | what would count as success |
| `intent` | open / running / paused / done / blocked / exhausted / stopped / deleted | one direction to explore |
| `fact` | confirmed / dismissed | one consolidated observation |
| `finding` | confirmed / dismissed | a vulnerability that was triggered and evidenced |
| `hint` | active / consumed / abandoned | steering from a human |
| `digest` | active / superseded | a fold of cold settled nodes |

**Edges** record lineage: `spawns` (goal → intent), `derived_from`
(facts → intent), `yields` (intent → fact/finding), `proves` (finding → goal)
and `covers` (digest → the nodes it folds). This is what a flat list of notes
cannot express: which direction produced which facts, and which facts combined
into a new direction.

**Anchors** connect any node to the assets it is about. Coverage per asset
follows from them: tested or not, by which intent, with what result.

## 3. Write-back rules the schema cannot enforce

There are three kinds of write-back and they never mix:

- **A new asset goes to `asset`** (with an `anchor` to the intent): subdomains,
  endpoints, parameters, fingerprints. Never conclusions.
- **A conclusion goes to `fact`.** By default one intent yields one fact: the
  summary is a single sentence and the detail carries the evidence. Split into
  several facts only when the conclusions really are independent. Record only
  what is new - restating an existing fact in different words is a bug, not
  thoroughness. Each fact declares a `source` (target_response / tool_output /
  third_party / operator / inference) and a `confidence` (observed / inferred).
- **A triggered vulnerability goes to `finding`**: only something actually
  triggered during this run, with evidence that reproduces it. A CVE match, a
  "looks injectable" or an entry in some external database is not a finding;
  it is a `fact` with `source=inference`. The same root cause, endpoint and
  parameter seen again add evidence to the existing finding - never a
  duplicate.

A negative result counts as work: `coverage` records "class X tested on surface
Y, clean" with its evidence, so a missing finding is never read as a target
nobody tested.

### A finding has two axes

Verification and triage are independent and neither overwrites the other:

- **verification** (the machine's): `unverified / verified / blocked /
  not_assessed / false_positive`, with a level from 0 to 4. Only a retest
  verdict changes it, and only upwards: `reproduced` and `fixed` raise the
  level, nothing lowers it, and nothing reverses a false positive.
- **triage** (the human's): `confirmed / dismissed`. This axis
  (`finding_triage`) belongs to the operator alone - agents are refused by role
  and a retest never touches it. It can be flipped back and forth freely.

When a retest is created it freezes a snapshot (finding, assets, constraints),
so later edits cannot rewrite history. A finding has at most one active retest,
and a second, different verdict on the same retest is refused. On restart,
stale retests are closed as `stopped`.

## 4. The engine loop

Event-driven, with one planner and N workers for each open run:

```
graph write ──> debounced wake ──> planner round
                                     │ reads graph overview + coverage + todos
                                     │ judges goals
                                     └─> emits 0..N intents (max 4, one batch)
                                            │
                              a worker claims one (lease + fencing token)
                                            │ runs real tools through
                                            │ the egress governor
                                            └─> write-back (asset/fact/finding)
                                                     │
                                                     └──> graph write ──> wake ...
```

- **The planner** is the only thing that creates intents. A round that adds
  none is fine as long as it gives a reason (everything is covered, or it is
  waiting on a dependency). A round with no open or running intents at all is a
  stall and has to add at least one. The planner does not execute; at most it
  makes a few read-only probes right at the start, only to make the first
  intents concrete.
- **Workers** claim one intent each, and the claim is a lease: `unclaim_token`
  fences off the previous holder, `heartbeat_at` renews it, and a sweeper
  reopens intents whose lease has expired. A worker carries out its one intent,
  writes back and stops. A lead that goes beyond the intent is left in the fact
  as a note for the planner rather than acted on.

  Toward the target a worker has `http_request` (one request per turn),
  `http_probe` (many paths under one base in a single call) and `dns_resolve`
  (a batch: resolve a list of candidates in one call, then probe only the live
  hosts - enumeration fans out widely, and one request per turn would bill
  every guess to the tour). `ct_subdomains` fills that batch: it asks
  Certificate Transparency (crt.sh) for the subdomains of an in-scope domain.
  Its destination is fixed in `ct.py` rather than passed as an argument - a CT
  lookup is not the target, so it does not go through the scope-gated egress.
  The queried domain is still checked against scope (the apex is allowed when a
  `*.x` wildcard covers its subdomains) and only parsed names are returned, so
  the fixed path can never become an exfiltration channel. A streak of probes
  that never reach the network trips a backstop (`DEAD_PROBES`), so a hostname
  sweep cannot burn through the turn cap one dead guess at a time.

  For computation - signing a client attestation, a DPoP proof, a JWE request
  object or an EIP-712 payload that a protocol target requires, running `jq`
  over a recorded corpus, building or reading an OSS checkout - a project can
  enable `[sandbox]`. That adds `sandbox_exec` to the worker's tools: a shell
  command run in an unprivileged bubblewrap jail with read-only access to the
  host's own tools (`openssl`, `python`, ...), the project `source` at /src,
  `work` at /work, and no network namespace. Because the jail is built from an
  allowlist rather than a mask, the operator's home directory and keys are
  absent by construction, and the missing network keeps `http_request` the only
  way out. A route gated by cryptography is thus *executed* rather than merely
  described, and a new capability is a tool the host already has, not another
  tool schema huntx has to carry.
- **Todos** persist across wake-ups (they are the model's own scratchpad), so a
  sequential chain - find an injection, obtain credentials, move laterally - is
  dispatched one step at a time, never in parallel. Parallel intents are for
  directions that really are independent (2-3 routes with different
  mechanisms).
- **Budgets**: a token cap per tour and turn and wall-clock caps per intent,
  with a forced wrap-up near the limit - record what has been collected and
  open nothing new. When the budget runs out mid-direction the intent ends as
  `exhausted`, and the planner continues from the trace.
- **Quiet mode**: while work is in flight, an unchanged fingerprint of the open
  goals suppresses redundant planner rounds; a patrol round still runs every
  `patrol_seconds`.

## 5. Egress: capture, scope, pacing

Everything that reaches a target goes through one component - a Python HTTP
client that checks `scope.toml` before sending and records every exchange into
`traffic` + `blob`. The default path has no MITM: the client already knows the
request and the response, so what it captures *is* the record.

- **The transport looks like a browser.** Underneath httpx sits curl_cffi
  (libcurl-impersonate), so every request presents a current Chrome TLS/HTTP2
  fingerprint. A plain httpx handshake gets fingerprinted and blocked by
  Cloudflare-class bot management before a single header is read. This is the
  only transport a real run uses; tests plug in their own. The scope gate still
  checks the URL first, and a proxy is a transport hop inside this client, not
  a change of consent. See `impersonate.py`.
- **Scope is consent.** Excluded by `scope.toml` means refused. Included means
  no further permission and no per-action approval.
- **Pacing** happens here too: a token bucket per host, jitter, in-flight caps,
  backoff on 429/503 that respects `Retry-After`, short-lived GET caching and
  dedup of identical in-flight requests. Profiles: `stealth` (1 rps), `quiet`
  (2 rps), `balanced` (5 rps, the default), `aggressive` (20 rps). Because there
  is a single governor, a 429 seen by one agent slows all of them. Daily
  request counts per host are tracked next to `coverage` (the ledger), which
  turns a program's published limits into numbers that can be enforced.
- **Identities** are injected here and nowhere else. A request can name an
  account from `[identity.<nick>]`: `bearer`, `basic`, `cookie` and `api` add
  a header, while `form` performs a real login whose session is cached and
  re-established once on a 401/403. The agent names the account and never sees
  the credential; a fresh `set-cookie` in a tool result is replaced by a
  fingerprint, because sessions are the workbench's concern. Having two
  identities is the point: cross-account tests (IDOR, privilege) switch between
  them mid-conversation, and every `traffic` row stores `identity_id` - who sent
  it - as a fingerprint row. The login request itself is recorded with its body
  redacted: the exchange is evidence that a login happened, the credential is
  not.
- **Out-of-band callbacks** (OAST) catch effects no response body can show:
  blind XSS, blind SSRF, XXE, DNS exfiltration. An interactsh session gives the
  workbench a callback subdomain; the agent plants it (`oob_alloc`), and
  anything that touches it comes back as an `oob_event` row - evidence on par
  with a traffic row, including who planted it. Polling consumes the events on
  the server, so the store is the record: `serve` drains them quietly in the
  background, and `oob_events` returns the stored events whether or not the
  poller got there first. Any interactsh server works - the public `oast.pro`
  by default, your own under `[oast.<nick>]`.
- **The mailbox** gives a named identity an inbox. IMAP is configured under
  `[mailbox.<nick>]`; a message belongs to the identity whose address (`email`,
  or `login` when that is an address) it was sent to. The agent fetches with
  `mailbox_check` and reads with `mailbox_read` - a confirmation link or a
  one-time code is often how a flow such as registration or password reset is
  completed. Messages are stored as `mail_message` rows: evidence like traffic,
  deduplicated by Message-ID. The IMAP credential lives only in config and
  never shows up in a tool result.

## 6. Tool surface

The MCP server is the boundary of the framework: any harness (opencode or
anything else) talks to it, while the CLI works on the same store directly.
Every write tool below runs through the one dispatch in `tools.py`, which also
fixes which role may call which: `planner` and `worker` inside the engine,
`operator` for the UI and CLI, and `harness` for MCP clients - except the three
human calls (`goal_close`, `finding_triage`, `hint_close`), which the MCP face
makes as `operator`, the same way the UI does.

| Tool | Writes | Notes |
|---|---|---|
| `project_list` | - | projects in the workspace |
| `graph_overview` | - | goals, intents, facts, findings, lineage, coverage, todos in one call |
| `node_detail` / `finding_list` / `asset_list` / `coverage_list` | - | reads; coverage includes negatives |
| `traffic_search` | - | recorded exchanges, newest first - look before sending again |
| `activity_list` / `llm_calls_list` / `llm_stats` | - | activity log, model calls, token spend and its breakdown |
| `scope_check` | - | in scope or not, before anything is sent |
| `send` | traffic | one request through the governor, recorded in traffic; `identity: "<nick>"` sends it as a configured account |
| `intent_add` | intent | the only intent generator; max 4 per batch; a stub summary is refused |
| `goal_add` / `goal_prove` | goal | `goal_prove` needs evidence; the last met goal closes the run |
| `goal_close` | goal | met or abandoned - a human decision, recorded |
| `asset_record` | asset | raw observations only; dedup by key in code |
| `fact_record` | fact | one intent → one fact; delta only; source + confidence |
| `finding_report` | finding | evidence required |
| `finding_update` | finding | adds evidence, never forks |
| `finding_compose` | finding | two or more proven findings/facts chained into one higher-impact finding; CVSS is the chained end state, never a sum |
| `finding_triage` | finding | operator only - the human axis (confirmed/dismissed) |
| `retest_start` | retest | freezes a snapshot; one active retest per finding |
| `retest_verdict` | retest | reproduced/fixed/inconclusive with checked proof; raises verification only |
| `coverage_record` | coverage | negatives count; a discovery artifact is required to claim exhausted |
| `hint_add` / `hint_close` | hint | the human's steering; closed as consumed or abandoned |
| `ask_operator` | - | records a blocker for the operator to read between runs; no reply during the run, the worker settles and moves on |
| `activity_note` | activity | audit trail of a decision: why this direction and not another |
| `oob_alloc` | oob | a fresh out-of-band callback (interactsh) per plant - blind XSS, blind SSRF, XXE; the nonce tells which plant was hit |
| `oob_events` | oob | polls the callbacks and stores them as evidence; returns stored events even if a background poller emptied the server first |
| `mailbox_check` | mail | fetches the mail waiting for a named identity and stores it; returns the stored messages (metadata only) - the store is the record |
| `mailbox_read` | mail | one stored message in full, with links and one-time codes surfaced; the body is evidence, the IMAP credential never appears |
| `report_render` / `report_export` / `report_list` | report | submissions as generated views; score from the vector, no remediation; redaction flags are kind+line, never values |

The built-in engine additionally gives its own agents tools that are not on
MCP: `intent_settle` (a worker closes its claimed intent as
done/blocked/exhausted/stopped), `intent_withdraw` (the planner retracts an
unclaimed intent, which becomes `deleted`), the probes `http_request`,
`http_probe`, `dns_resolve`, `ct_subdomains` and the opt-in `sandbox_exec`, and
the reads `graph_brief`, `node_read` and `traffic_get` (the address door: the
rest of a captured body on demand).

Write tools refuse whatever the rules forbid - duplicate findings, findings
without evidence, goal proofs without backing. The enforcement point is the
schema and the tool, not the prompt.

There are two ways to drive the workbench, both over the same store. The
built-in engine (§4) runs the planner/worker loop itself against the
`[llm.*]` profiles - `pip install` plus an API key is a complete hunting setup
with no external agent. Alternatively any external harness (opencode or
anything else) can do the same work through the MCP tools above. Either way the
write tools are the same tools, so the rules are the same.

## 7. Non-goals

No multi-user authentication (it is a localhost tool). No per-action approval
gates (scope is the consent). No remediation in reports (a report says what is
broken and what it is worth; fixing it is the vendor's job). No container
orchestration - `pip install` and one command. No second source of truth:
Markdown and exports are generated from `db.sqlite` and never edited in place.
