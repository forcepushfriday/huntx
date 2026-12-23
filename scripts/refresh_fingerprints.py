#!/usr/bin/env python3
"""Refresh the vendored webappanalyzer fingerprint snapshot.

Re-pins to the current upstream `main`, downloads the technology JSONs,
categories, groups and LICENSE into ``src/huntx/data/webappanalyzer/``, and
rewrites ``PINNED_COMMIT``. The data is GPL-3.0 (compatible with huntx's
AGPL-3.0); the matcher that consumes it is ours (``huntx/stack.py``).

Run from the repo root: ``python scripts/refresh_fingerprints.py``.
Network only; writes nothing outside the data directory.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

REPO = "enthec/webappanalyzer"
DEST = Path(__file__).resolve().parent.parent / "src" / "huntx" / "data" / "webappanalyzer"
LETTERS = ["_"] + [chr(c) for c in range(ord("a"), ord("z") + 1)]


def _get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 (fixed https host)
        return r.read()


def main() -> int:
    sha = json.loads(_get(f"https://api.github.com/repos/{REPO}/commits/main"))["sha"]
    base = f"https://raw.githubusercontent.com/{REPO}/{sha}/src"
    (DEST / "technologies").mkdir(parents=True, exist_ok=True)
    for letter in LETTERS:
        (DEST / "technologies" / f"{letter}.json").write_bytes(
            _get(f"{base}/technologies/{letter}.json")
        )
    for name in ("categories.json", "groups.json"):
        (DEST / name).write_bytes(_get(f"{base}/{name}"))
    (DEST / "LICENSE").write_bytes(
        _get(f"https://raw.githubusercontent.com/{REPO}/{sha}/LICENSE")
    )
    (DEST / "PINNED_COMMIT").write_text(sha + "\n")
    total = sum(
        len(json.loads((DEST / "technologies" / f"{letter}.json").read_text()))
        for letter in LETTERS
    )
    print(f"pinned {REPO}@{sha[:12]} - {total} technologies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
