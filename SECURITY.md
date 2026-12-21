# Security policy

## How to report a vulnerability

Send an email to **forcepushfriday@proton.me**. Please do not report
vulnerabilities through public issues, pull requests or discussions.

For sensitive details, encrypt the message with the key published through Web
Key Directory (WKD) for `forcepushfriday@proton.me`.

A useful report contains:

- the vulnerability and its location (file, endpoint, command),
- the shortest way to reproduce it,
- the impact you expect it to have,
- the huntx version you ran (`huntx --version`).

## What is covered

This policy is about vulnerabilities **in huntx itself**: the engine, the
server, the MCP interface, the CLI and the web UI. huntx is a tool for
authorized testing, so issues it uncovers in third-party targets are out of
scope here - report those through the target's own disclosure process.

## What happens next

huntx is a one-person, spare-time project, so response times are best-effort.
You can expect:

- a confirmation once the report has been read,
- a fix or a decision after it has been assessed,
- coordinated disclosure - please keep the issue private until a fix ships or
  we agree on something else.

There is no bounty. Reporters who want credit get it.
