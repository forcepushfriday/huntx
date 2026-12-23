# webappanalyzer fingerprint snapshot

The files in this directory (`technologies/*.json`, `categories.json`,
`groups.json`) are a vendored snapshot of the **webappanalyzer** technology
fingerprint set, the open continuation of the original Wappalyzer fingerprints
after that project went closed-source in 2023.

- Upstream: https://github.com/enthec/webappanalyzer
- License: GPL-3.0 (see `LICENSE` in this directory). huntx is AGPL-3.0-only,
  which is compatible with incorporating GPL-3.0 material.
- Pinned commit: see `PINNED_COMMIT`.

This is **data only**. The matching engine that consumes it is huntx's own
(`huntx/stack.py`); nothing of upstream's code is used. Only the pattern fields
that captured traffic can answer are evaluated (headers, meta, scriptSrc,
scripts, text, url); browser- or connection-only fields (dom, js, xhr, dns,
probe, certIssuer) are ignored.

Refresh with `python scripts/refresh_fingerprints.py` (re-pins to upstream
`main` and rewrites `PINNED_COMMIT`).
