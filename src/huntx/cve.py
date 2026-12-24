"""Local NVD CVE index: a technology's CPE plus a detected version -> CVE ids.

Deterministic and offline at match time. The data is NVD (US government work,
public domain), mirrored by fkie-cad/nvd-json-data-feeds as daily per-year
``CVE-<year>.json.xz``. "Ensure the latest exists" is the whole job: absent ->
download every year, present -> re-pull only the years whose ``.meta`` sha256
changed. No switch, no per-project copy.

The index is infrastructure shared by every engagement, like the model roster,
so it lives in a global cache (``~/.cache/huntx/nvd/index.sqlite``) outside any
project store. No target identity ever leaves the host: a query is by product
and version string ("nginx", "1.18.0"), never by anything about the engagement,
and the only network is the NVD mirror, never the scoped egress.

Precision over noise: a match needs an exact version or at least one version
bound, and both the detected version and the bound must be plain dotted-numeric
(1.18.0, 8.2.11). A product-wide "all versions" applicability, or a version
string we cannot compare cleanly (vendor schemes like r48p0), yields nothing -
a missed CVE beats a flood of false ones.
"""

from __future__ import annotations

import json
import lzma
import os
import re
import sqlite3
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

REPO = "fkie-cad/nvd-json-data-feeds"
_API_LATEST = f"https://api.github.com/repos/{REPO}/releases/latest"
_UA = "huntx"  # GitHub's API refuses a request with no User-Agent; generic only

# Bump when the stored shape changes: ensure_latest wipes and rebuilds a cache
# whose format tag differs, since a skipped (unchanged-sha) year would otherwise
# never backfill the new columns. The cache is regenerable, so this is free.
_FORMAT = "2"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cpe_match (
    vendor       TEXT NOT NULL,
    product      TEXT NOT NULL,
    cve          TEXT NOT NULL,
    exact        TEXT,
    v_start      TEXT,
    v_start_incl INTEGER NOT NULL DEFAULT 0,
    v_end        TEXT,
    v_end_incl   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cpe_match_prod ON cpe_match(vendor, product);
CREATE TABLE IF NOT EXISTS cve_detail (
    cve         TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    cvss_score  REAL,
    cvss_vector TEXT,
    cwe         TEXT NOT NULL DEFAULT '',   -- comma-joined CWE ids
    published   TEXT
);
CREATE TABLE IF NOT EXISTS feed_year (
    year      INTEGER PRIMARY KEY,
    sha256    TEXT NOT NULL,
    cve_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


# ----------------------------------------------------------------- locations


def cache_dir() -> Path:
    """The global, shared NVD cache. HUNTX_CVE_DIR overrides; else XDG cache."""
    env = os.environ.get("HUNTX_CVE_DIR")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_CACHE_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".cache"
    return root / "huntx" / "nvd"


def index_path() -> Path:
    return cache_dir() / "index.sqlite"


def connect(path: Path | None = None) -> sqlite3.Connection:
    p = path or index_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(p)
    db.row_factory = sqlite3.Row
    db.executescript(_SCHEMA)
    return db


# ----------------------------------------------------------------- CPE + versions

# CPE 2.3 formatted string: cpe:2.3:part:vendor:product:version:... - fields are
# colon-separated, a literal colon inside a field is backslash-escaped.
_CPE_SPLIT = re.compile(r"(?<!\\):")
_NORMAL = re.compile(
    r"^\d+(?:\.\d+)*$"
)  # plain dotted-numeric, the only comparable shape


def _split_cpe(cpe: str) -> list[str] | None:
    parts = _CPE_SPLIT.split(cpe)
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3" or parts[2] != "a":
        return None
    return [p.replace("\\:", ":") for p in parts]


def product_of(cpe: str) -> tuple[str, str] | None:
    """(vendor, product) of an application CPE, version ignored. None if it is
    not a 2.3 application CPE - the only kind we match web technologies against."""
    parts = _split_cpe(cpe)
    return (parts[3], parts[4]) if parts else None


def _cmp(a: str, b: str) -> int | None:
    """-1/0/1 for two plain dotted-numeric versions, None if either is not that
    shape. None means "cannot compare" and the caller declines the match."""
    if not (_NORMAL.match(a) and _NORMAL.match(b)):
        return None
    ta = [int(x) for x in a.split(".")]
    tb = [int(x) for x in b.split(".")]
    n = max(len(ta), len(tb))
    ta += [0] * (n - len(ta))
    tb += [0] * (n - len(tb))
    return (ta > tb) - (ta < tb)


def _affected(version: str, row: sqlite3.Row) -> bool:
    exact = row["exact"]
    if exact:
        return _cmp(version, exact) == 0
    vs, ve = row["v_start"], row["v_end"]
    if not vs and not ve:
        return False  # product-wide applicability: too coarse to flag a version
    if vs:
        c = _cmp(version, vs)
        if c is None or c < 0 or (c == 0 and not row["v_start_incl"]):
            return False
    if ve:
        c = _cmp(version, ve)
        if c is None or c > 0 or (c == 0 and not row["v_end_incl"]):
            return False
    return True


def cves_for(
    cpe_template: str, version: str, db: sqlite3.Connection | None = None
) -> list[str]:
    """CVE ids whose applicability covers this product at this version. Empty if
    there is no index, no version, or nothing matches cleanly."""
    prod = product_of(cpe_template)
    if not prod or not version:
        return []
    if db is None and not index_path().exists():
        return []  # no index downloaded: no CVEs, and do not create an empty one
    own = db or connect()
    try:
        rows = own.execute(
            "SELECT cve, exact, v_start, v_start_incl, v_end, v_end_incl"
            " FROM cpe_match WHERE vendor=? AND product=?",
            prod,
        ).fetchall()
    finally:
        if db is None:
            own.close()
    return sorted({r["cve"] for r in rows if _affected(version, r)})


# ----------------------------------------------------------------- indexing


def _en_description(it: dict) -> str:
    for d in it.get("descriptions", []) or []:
        if d.get("lang") == "en":
            return str(d.get("value") or "")
    return ""


def _cvss(it: dict) -> tuple[float | None, str | None]:
    """Base score and vector, newest metric first (v3.1 > v3.0 > v2)."""
    metrics = it.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []) or []:
            data = m.get("cvssData") or {}
            score = data.get("baseScore")
            if score is not None:
                return float(score), data.get("vectorString")
    return None, None


def _cwes(it: dict) -> str:
    out: list[str] = []
    for w in it.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            v = d.get("value")
            if v and v.startswith("CWE-") and v not in out:
                out.append(v)
    return ",".join(out)


def index_year(db: sqlite3.Connection, items: list[dict]) -> int:
    """Insert every vulnerable application cpeMatch of these CVE items, and one
    detail row (description, CVSS, CWE) per CVE that contributed. Returns the
    count of distinct CVEs that contributed at least one row."""
    rows: list[tuple] = []
    details: list[tuple] = []
    cves: set[str] = set()
    for it in items:
        cve = it.get("id")
        if not cve:
            continue
        contributed = False
        for conf in it.get("configurations", []) or []:
            for node in conf.get("nodes", []) or []:
                for cm in node.get("cpeMatch", []) or []:
                    if not cm.get("vulnerable"):
                        continue
                    parts = _split_cpe(cm.get("criteria", ""))
                    if not parts:
                        continue
                    version = parts[5] if len(parts) > 5 else "*"
                    exact = version if version not in ("*", "-", "") else None
                    v_start = cm.get("versionStartIncluding") or cm.get(
                        "versionStartExcluding"
                    )
                    v_end = cm.get("versionEndIncluding") or cm.get(
                        "versionEndExcluding"
                    )
                    rows.append(
                        (
                            parts[3],
                            parts[4],
                            cve,
                            exact,
                            v_start,
                            1 if cm.get("versionStartIncluding") else 0,
                            v_end,
                            1 if cm.get("versionEndIncluding") else 0,
                        )
                    )
                    cves.add(cve)
                    contributed = True
        if contributed:
            score, vector = _cvss(it)
            details.append(
                (
                    cve,
                    _en_description(it),
                    score,
                    vector,
                    _cwes(it),
                    it.get("published"),
                )
            )
    db.executemany(
        "INSERT INTO cpe_match"
        " (vendor, product, cve, exact, v_start, v_start_incl, v_end, v_end_incl)"
        " VALUES (?,?,?,?,?,?,?,?)",
        rows,
    )
    db.executemany(
        "INSERT OR REPLACE INTO cve_detail"
        " (cve, description, cvss_score, cvss_vector, cwe, published)"
        " VALUES (?,?,?,?,?,?)",
        details,
    )
    return len(cves)


def detail(cve_id: str, db: sqlite3.Connection | None = None) -> dict | None:
    """One CVE's stored detail (description, CVSS, CWE, published), or None when
    the index lacks it."""
    if db is None and not index_path().exists():
        return None
    own = db or connect()
    try:
        r = own.execute(
            "SELECT cve, description, cvss_score, cvss_vector, cwe, published"
            " FROM cve_detail WHERE cve=?",
            (cve_id,),
        ).fetchone()
    finally:
        if db is None:
            own.close()
    if r is None:
        return None
    return {
        "cve": r["cve"],
        "description": r["description"],
        "cvss_score": r["cvss_score"],
        "cvss_vector": r["cvss_vector"],
        "cwe": [c for c in (r["cwe"] or "").split(",") if c],
        "published": r["published"],
    }


# ----------------------------------------------------------------- status + refresh


@dataclass(frozen=True)
class Status:
    present: bool
    feed_tag: str | None
    updated_at: str | None
    cve_count: int
    years: int

    def as_dict(self) -> dict:
        return {
            "present": self.present,
            "feed_tag": self.feed_tag,
            "updated_at": self.updated_at,
            "cve_count": self.cve_count,
            "years": self.years,
        }


def status(db: sqlite3.Connection | None = None) -> Status:
    if db is None and not index_path().exists():
        return Status(False, None, None, 0, 0)
    own = db or connect()
    try:
        m = {r["key"]: r["value"] for r in own.execute("SELECT key, value FROM meta")}
        row = own.execute(
            "SELECT COALESCE(SUM(cve_count),0) c, COUNT(*) y FROM feed_year"
        ).fetchone()
        return Status(
            present=row["y"] > 0,
            feed_tag=m.get("feed_tag"),
            updated_at=m.get("updated_at"),
            cve_count=int(row["c"]),
            years=int(row["y"]),
        )
    finally:
        if db is None:
            own.close()


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 (fixed https hosts)
        return r.read()


def _meta_sha(meta: bytes) -> str | None:
    for line in meta.decode("utf-8", "replace").splitlines():
        if line.lower().startswith("sha256:"):
            return line.split(":", 1)[1].strip().lower()
    return None


def ensure_latest(progress=None, fetch=_fetch) -> Status:
    """Ensure the index holds the mirror's latest per-year feeds. Downloads
    missing or changed years only; years whose .meta sha256 is unchanged are
    skipped. `fetch` is injectable for tests. `progress(year, changed)` is
    called per processed year."""
    rel = json.loads(fetch(_API_LATEST))
    tag = rel.get("tag_name")
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    db = connect()
    try:
        fmt = db.execute("SELECT value FROM meta WHERE key='format'").fetchone()
        if fmt is None or fmt["value"] != _FORMAT:
            # the stored shape predates this build: drop and rebuild everything,
            # since the per-year sha skip would never backfill new columns
            db.execute("DELETE FROM cpe_match")
            db.execute("DELETE FROM cve_detail")
            db.execute("DELETE FROM feed_year")
            db.execute(
                "INSERT INTO meta (key, value) VALUES ('format', ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (_FORMAT,),
            )
            db.commit()
        have = {
            r["year"]: r["sha256"]
            for r in db.execute("SELECT year, sha256 FROM feed_year")
        }
        for name in sorted(assets):
            m = re.fullmatch(r"CVE-(\d{4})\.json\.xz", name)
            if not m:
                continue
            year = int(m.group(1))
            meta_name = f"CVE-{year}.meta"
            sha = _meta_sha(fetch(assets[meta_name])) if meta_name in assets else None
            if sha and have.get(year) == sha:
                if progress:
                    progress(year, False)
                continue
            doc = json.loads(lzma.decompress(fetch(assets[name])))
            db.execute("DELETE FROM cpe_match WHERE cve LIKE ?", (f"CVE-{year}-%",))
            db.execute("DELETE FROM cve_detail WHERE cve LIKE ?", (f"CVE-{year}-%",))
            n = index_year(db, doc.get("cve_items", []))
            db.execute(
                "INSERT INTO feed_year (year, sha256, cve_count) VALUES (?,?,?)"
                " ON CONFLICT(year) DO UPDATE SET sha256=excluded.sha256,"
                " cve_count=excluded.cve_count",
                (year, sha or "", n),
            )
            db.commit()
            if progress:
                progress(year, True)
        now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%SZ")
        for key, value in (("feed_tag", tag or ""), ("updated_at", now)):
            db.execute(
                "INSERT INTO meta (key, value) VALUES (?,?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
        db.commit()
        return status(db)
    finally:
        db.close()
