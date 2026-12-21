<h1 align="center">huntx</h1>

<p align="center">
  Your bug-bounty hunting rig, running locally. Give it an in-scope target and a
  planner/worker pair of LLM agents explores it, proves what they find, and files
  every bug with its evidence. Drive it from the CLI, the web UI or over MCP.
</p>

<p align="center">
  <a href="https://pypi.org/project/huntx/"><img alt="PyPI" src="https://img.shields.io/pypi/v/huntx?color=e8a33d&cacheSeconds=3600"></a>
  <a href="https://pypi.org/project/huntx/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/huntx?cacheSeconds=3600"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
</p>

## See it work

<p align="center">
  <a href="docs/media/screens/map.png">
    <img src="docs/media/screens/map.png" width="100%" alt="The exploration map of a live huntx run">
  </a>
</p>

<p align="center"><em>One live map of the whole engagement: the goal at the centre, intents branching out, facts and findings accreting as the run works. A real run against OWASP Juice Shop - 19 intents, 33 facts, 6 findings, still RUNNING.</em></p>

<table>
<tr>
<td width="50%" valign="top">
<a href="docs/media/screens/findings_opened.png"><img src="docs/media/screens/findings_opened.png" width="100%" alt="Findings with an open evidence drawer"></a>
<br><b>Findings</b> - every bug with CVSS, machine <b>verification</b> and a full evidence trail. The drawer reads the proof quote-by-quote against captured traffic; the composite chains (SQLi login bypass -> admin session -> Users-table dump) are stitched from their links.
</td>
<td width="50%" valign="top">
<a href="docs/media/screens/overview.png"><img src="docs/media/screens/overview.png" width="100%" alt="Overview and engine control"></a>
<br><b>Overview</b> - start and steer the planner/worker engine, set goals and drop hints. Scope is the consent; there is no per-action approval.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<a href="docs/media/screens/surface.png"><img src="docs/media/screens/surface.png" width="100%" alt="Attack surface"></a>
<br><b>Surface</b> - the assets the run discovered: hosts, services, endpoints and parameters, deduplicated.
</td>
<td width="50%" valign="top">
<a href="docs/media/screens/traffic.png"><img src="docs/media/screens/traffic.png" width="100%" alt="Captured traffic"></a>
<br><b>Traffic</b> - every request and response the egress sent, captured as the record. Findings cite these rows by id.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<a href="docs/media/screens/facts.png"><img src="docs/media/screens/facts.png" width="100%" alt="Facts"></a>
<br><b>Facts</b> - consolidated observations, each with its source and confidence. A fact is a conclusion; a finding is a triggered, evidenced bug.
</td>
<td width="50%" valign="top">
<a href="docs/media/screens/settings.png"><img src="docs/media/screens/settings.png" width="100%" alt="Settings"></a>
<br><b>Settings</b> - the project's own config as forms: scope, access-lists and the engine dial. The UI writes only where a human may, through the same endpoints as the CLI.
</td>
</tr>
</table>

## Quick start

Whichever way you install it, setup comes down to two files:

- the **global config**, `~/.config/huntx/config.toml` - created with mode
  `0600`, shared by all your engagements, and the only place models, API keys
  and account credentials live;
- the project's **scope**, `config/scope.toml` - what the tool may touch. It is
  the consent.

`huntx init` generates both, with every option written out and commented. To
start hunting you need to uncomment just two things: one model with its API key
and one in-scope rule.

### pip

Requires Python 3.12 or newer.

```bash
pip install "huntx[serve]"   # engine, CLI, web UI and MCP server
huntx init acme              # creates the global config and ~/bugbounty/acme/

$EDITOR ~/.config/huntx/config.toml          # add an [llm.*] model and its key
$EDITOR ~/bugbounty/acme/config/scope.toml   # add an in-scope rule

huntx serve                  # web UI + MCP at http://127.0.0.1:8733
huntx run acme               # or run the engine headless, in the foreground
```

### Docker

Only Docker is required; the image is built locally. Inside the container the
global config is read from `/config` and projects live in `/data`. Mount both
from the host so edits and the store survive the container, and pass your own
uid/gid so the files it creates belong to you:

```bash
mkdir -p ~/.config/huntx ~/bugbounty
docker build -t huntx .

# create a project; the commented templates land in the mounted folders
docker run --rm \
  -v ~/.config/huntx:/config -v ~/bugbounty:/data --user $(id -u):$(id -g) \
  huntx init acme

# edit the two files on the host as usual, then start the server
$EDITOR ~/.config/huntx/config.toml
$EDITOR ~/bugbounty/acme/config/scope.toml

docker run --rm -p 8733:8733 \
  -v ~/.config/huntx:/config -v ~/bugbounty:/data --user $(id -u):$(id -g) \
  huntx        # web UI at http://127.0.0.1:8733
```

With no arguments the container runs `serve --host 0.0.0.0`. Pass a subcommand
(`init acme`, `run acme`, ...) to run that instead.

The image also ships `bubblewrap` and the host tools the opt-in sandbox uses
(`jq`, `ripgrep`, `openssl`, Python JOSE and Ethereum libraries). Docker blocks
the nested namespace and the private `/proc` mount bubblewrap needs, so the
sandbox only works in the container under `--privileged`. A plain pip install on
the host needs no extra flag.

## The idea in brief

The planner is event-driven: whenever the graph changes it decides which
directions are worth exploring and posts them as intents. Workers pick intents
up and act on the target. Everything they learn is written into two linked
graphs - one of things that exist (assets), one of things that were tried
(exploration) - so every finding keeps the trail that led to it. Scope works as
consent: anything `scope.toml` leaves out is refused, anything it covers needs
no extra approval.

## Interfaces

**CLI** - `huntx init | list | scope check | serve | run | report`. `run
<project>` is the same engine `serve` hosts, kept in the foreground; `report`
renders or exports the engagement report straight from the store.

**Web UI** (port `8733`) - Overview (engine control, goals, hints), Surface,
Facts, Findings (evidence, CVSS, triage, retests, exports), Map, Traffic,
Activity, Stats, Reports, and Settings, which turns the project's own config
files into forms. The UI only writes where a human is allowed to - scope,
hints, goals, engine control, retests - and goes through the same endpoints as
the CLI.

**MCP** (`:8733/mcp`, streamable HTTP) - exposes the engine's own tools behind
role gates: reads (graph, findings, assets, coverage, traffic, activity, scope
check, reports), the scope-enforced egress probe `send` (optionally sent as a
configured identity), and writes (intents, goals, assets and facts, findings
with triage and retests, reports, hints). Two channels carry evidence a
response cannot: OAST (`oob_alloc` / `oob_events`) catches blind bugs such as
XSS, SSRF and XXE, and the mailbox (`mailbox_check` / `mailbox_read`) collects
confirmation links and one-time codes. The complete list is in
[docs/DESIGN.md](docs/DESIGN.md). To connect a harness:

```json
{ "mcpServers": { "huntx": { "type": "http", "url": "http://127.0.0.1:8733/mcp" } } }
```

## Configuration

Each file belongs to one owner.

**Global** - `~/.config/huntx/config.toml` (point `$HUNTX_CONFIG` elsewhere to
override). Everything secret sits here and every engagement shares it: the
workspace root, the model roster and the accounts. A credential is entered
once, not once per program.

```toml
[workspace]
root = "~/bugbounty"

[llm.default]                  # model nick; add as many as you need
provider = "openai"
model = "..."
base_url = "https://api.openai.com/v1"
api_key = "..."                # secret

[identity.acme-user-a]         # the agent refers to the nick, never the value
kind = "bearer"                # bearer | basic | cookie | api | form
password = "..."               # secret
email = "acme-a@huntx.test"    # address this identity receives mail at
mailbox = "acme-imap"          # the [mailbox.<nick>] that reads it

[mailbox.acme-imap]
host = "imap.huntx.test"
user = "post@huntx.test"
password = "..."               # secret

[oast.default]                 # interactsh server for out-of-band callbacks
url = "https://oast.pro"       # left empty or out: this public default
```

**Project** - `config/config.toml` carries no secrets. It names, by nick, the
accounts this engagement is allowed to use - nothing is allowed until it is
listed - and the headers sent with every request.

```toml
[access]
identities = ["acme-user-a"]   # nicks from the global [identity.*]
mailboxes = ["acme-imap"]
oast = ["default"]

[egress.headers]
User-Agent = "hackerone/yourname"
```

Picking the models is a setting, not an account, so it goes in
`config/run.toml` as nicks from the global roster (flags to `huntx run` take
precedence):

```toml
planner = "default"            # planner model: a nick, or a failover chain "a,b"
worker  = "cheap"              # a cheaper nick for the bulk of the work
tool_filter = "local"          # optional tool-output filter; unset = off
```

Secrets never reach the store; it records fingerprints only.

## Storage

A project is one folder with two parts: `config/` for the files you edit and
`data/` for `db.sqlite` (WAL mode) and its `blobs/`. That SQLite file is the
only source of truth - Markdown and reports are rendered from it when asked
for.

Every finding has two separate axes. **Verification** belongs to the machine
and is set only from checked proof; **triage** (`confirmed` / `dismissed`)
belongs to you. A retest freezes its snapshot and can only raise
verification. CVSS is calculated from the vector and nothing else. Reports
contain no remediation advice: the store records the bug, fixing it is the
vendor's job.

## Further reading

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - the system drawn as diagrams.
- [docs/DESIGN.md](docs/DESIGN.md) - the design in prose: data model, engine, full tool surface.
- [docs/METHOD.md](docs/METHOD.md) - the behavioral inventory, rule by rule.

## Hacking on huntx

```bash
git clone <repo> && cd huntx
pip install -e ".[dev]"
ruff check src tests           # lint
pytest                         # test suite
python -m build                # wheel + sdist (renders the UI, needs Node)
```

Building the wheel also builds the UI (a hatch hook calls `npm run build`) and
packs it in, so installing a built wheel does not need Node. For UI work, `cd
web && npm run dev` starts vite on 5173 and proxies to a running `huntx
serve`. Code conventions are in [AGENTS.md](AGENTS.md), the contribution
workflow in [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

huntx owes a lot to [ARTEX](https://github.com/Autumn-27/artex): its
architecture and method shaped the way huntx approaches the exploration graph,
coverage and splitting work between a planner and workers. huntx is a separate
implementation - the code, schema, prompts and names are its own, and it
contains no ARTEX source.

## Disclaimer

Use huntx **only for authorized security testing**: on systems you own, or
that you have explicit permission to test, such as targets inside a bug bounty
program's scope. How you use it, and staying within the law, is your
responsibility alone. The software comes "as is", with no warranty, and the
author and contributors are not liable for misuse.

## License

**AGPL-3.0-only** - see [LICENSE](LICENSE). It is free software with a network
clause: commercial use is fine, but if you let others use huntx over a
network - as a hosted workbench, a SaaS or an API - you must give them your
source under the same license.
