"""Target technology stack: deterministic fingerprinting over captured traffic.

This module matches one response (its headers, and the HTML body when there is
one) against a vendored snapshot of the webappanalyzer fingerprint set
(GPL-3.0, ``data/webappanalyzer``) and reports which technologies it reveals -
web server, framework, language, CDN/WAF, CMS - with a version when a pattern
captures one. The matcher is ours; only the fingerprint *data* is external.

Detection runs in the egress capture path, once per response, the same place
traffic is recorded (see ``Store.record_stack``). Each hit is upserted into the
``stack`` table keyed by (host, technology), with the triggering response as
evidence. Nothing is recomputed on read and no request is sent for detection -
the signal is already on the wire. The table is capture metadata, a fact about
the wire like traffic itself, not a second source of truth about anything the
graph holds.

Only the high-signal pattern fields captured traffic can satisfy are evaluated:
``headers``, ``cookies``, ``meta``, ``scriptSrc``, ``scripts`` and ``text``.
Fields that need a live browser or a fresh connection - ``dom``, ``js``,
``xhr``, ``dns``, ``probe``, ``certIssuer`` - are skipped by design: this is a
header-and-body view, not a crawler. ``url`` is parsed but deliberately not
scored: it is the weakest signal (one stray ``.php`` or ``.aspx`` request would
label the whole host), and a wrong technology is worse than a missing one.
Cookies are matched too, but huntx redacts cookie values at capture, so
cookie-name patterns rarely fire; they are kept for the day names are captured
without values.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data" / "webappanalyzer"

# the list-valued pattern fields this matcher scores (url is parsed but not
# scored - too weak; dom/js/xhr/dns/probe/certIssuer need a browser or live hit)
_LIST_FIELDS = ("scriptSrc", "scripts", "html", "text")
_DICT_FIELDS = ("headers", "meta", "cookies")


def canon_host(host: str) -> str:
    """A hostname's canonical form for grouping. The trailing dot of an absolute
    DNS name (``example.com.``) is dropped: it is the same host as
    ``example.com``, and the agent's Host-normalization probes (which hit the
    rooted form on purpose) must not split one host's stack into two."""
    return host[:-1] if host.endswith(".") else host


@dataclass(frozen=True)
class Pattern:
    """One compiled webappanalyzer pattern: the regex, plus the version
    template (``\\1`` style group refs) and confidence parsed off the ``\\;``
    tags. A None regex is a presence test (the empty pattern Wappalyzer uses to
    mean "this header/cookie exists, any value")."""

    regex: re.Pattern[str] | None
    version: str | None = None
    confidence: int = 100


@dataclass(frozen=True)
class Technology:
    name: str
    cats: tuple[int, ...] = ()
    headers: dict[str, list[Pattern]] = field(default_factory=dict)
    cookies: dict[str, list[Pattern]] = field(default_factory=dict)
    meta: dict[str, list[Pattern]] = field(default_factory=dict)
    script_src: list[Pattern] = field(default_factory=list)
    scripts: list[Pattern] = field(default_factory=list)
    url: list[Pattern] = field(default_factory=list)
    text: list[Pattern] = field(default_factory=list)
    implies: tuple[str, ...] = ()
    excludes: tuple[str, ...] = ()
    cpe: str = ""  # CPE 2.3 template (no version), the join key to NVD CVEs


@dataclass
class Signals:
    """What one host's captured traffic yields for matching. Values are lists
    because a host answers many responses; a pattern matching any one counts."""

    headers: dict[str, list[str]] = field(default_factory=dict)
    cookies: dict[str, list[str]] = field(default_factory=dict)
    metas: dict[str, list[str]] = field(default_factory=dict)
    scripts_src: list[str] = field(default_factory=list)
    scripts_inline: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    texts: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Detection:
    name: str
    version: str | None
    confidence: int
    categories: tuple[str, ...]
    evidence: str  # which field/key revealed it, e.g. "headers: Server"
    cpe: str = ""  # the technology's CPE template, carried for CVE matching


# --- parsing the fingerprint format ------------------------------------------


def _parse_pattern(raw: str) -> Pattern:
    """Split one pattern string into regex + version template + confidence.
    Wappalyzer appends tags after a literal ``\\;``: ``regex\\;version:\\1`` or
    ``\\;confidence:50``. An uncompilable regex yields a None regex that never
    matches - a broken rule must not crash the view, and a silent skip towards
    *less* detection is the safe direction."""
    parts = raw.split(r"\;")
    body = parts[0]
    version: str | None = None
    confidence = 100
    for tag in parts[1:]:
        if tag.startswith("version:"):
            version = tag[len("version:") :] or None
        elif tag.startswith("confidence:"):
            try:
                confidence = int(tag[len("confidence:") :])
            except ValueError:
                pass
    if body == "":
        return Pattern(regex=None, version=version, confidence=confidence)
    try:
        return Pattern(re.compile(body, re.I), version, confidence)
    except re.error:
        # mark uncompilable: a sentinel regex that matches nothing
        return Pattern(re.compile(r"(?!x)x"), version, confidence)


def _as_patterns(value: object) -> list[Pattern]:
    if isinstance(value, str):
        return [_parse_pattern(value)]
    if isinstance(value, list):
        return [_parse_pattern(str(v)) for v in value]
    return []


def _as_name(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return tuple(str(v) for v in value)
    return ()


def _build(name: str, raw: dict) -> Technology:
    def dictfield(key: str) -> dict[str, list[Pattern]]:
        out: dict[str, list[Pattern]] = {}
        for k, v in (raw.get(key) or {}).items():
            out[k.lower()] = _as_patterns(v)
        return out

    cats = tuple(int(c) for c in (raw.get("cats") or []) if isinstance(c, int))
    return Technology(
        name=name,
        cats=cats,
        headers=dictfield("headers"),
        cookies=dictfield("cookies"),
        meta=dictfield("meta"),
        script_src=_as_patterns(raw.get("scriptSrc")),
        scripts=_as_patterns(raw.get("scripts")),
        url=_as_patterns(raw.get("url")),
        text=_as_patterns(raw.get("html")) + _as_patterns(raw.get("text")),
        implies=_as_name(raw.get("implies")),
        excludes=_as_name(raw.get("excludes")),
        cpe=str(raw.get("cpe") or ""),
    )


@lru_cache(maxsize=1)
def _load(data_dir: str) -> tuple[dict[str, Technology], dict[int, str]]:
    base = Path(data_dir)
    techs: dict[str, Technology] = {}
    tdir = base / "technologies"
    for fp in sorted(tdir.glob("*.json")):
        for name, raw in json.loads(fp.read_text()).items():
            if isinstance(raw, dict):
                techs[name] = _build(name, raw)
    cats_raw = json.loads((base / "categories.json").read_text())
    cats = {int(k): v.get("name", "") for k, v in cats_raw.items()}
    return techs, cats


def load(data_dir: Path | str = DATA_DIR) -> Matcher:
    """The matcher over the vendored snapshot (or any directory shaped like it:
    ``technologies/*.json`` + ``categories.json``)."""
    techs, cats = _load(str(data_dir))
    return Matcher(techs, cats)


# --- matching ----------------------------------------------------------------

_META_RE = re.compile(
    r"<meta[^>]+(?:name|property|http-equiv)=[\"']([^\"']+)[\"'][^>]+"
    r"content=[\"']([^\"']*)[\"']",
    re.I,
)
_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
_SCRIPT_INLINE_RE = re.compile(
    r"<script(?![^>]*\ssrc=)[^>]*>(.*?)</script>", re.I | re.S
)


def html_signals(text: str) -> tuple[dict[str, list[str]], list[str], list[str]]:
    """Pull meta tags, script srcs and inline script bodies out of one HTML
    document - the body-side signals, extracted the same deterministic way
    whether the caller is the store or a test."""
    metas: dict[str, list[str]] = {}
    for name, content in _META_RE.findall(text):
        metas.setdefault(name.lower(), []).append(content)
    srcs = _SCRIPT_SRC_RE.findall(text)
    inline = [s for s in _SCRIPT_INLINE_RE.findall(text) if s.strip()]
    return metas, srcs, inline


def _version(template: str | None, m: re.Match[str]) -> str | None:
    """Resolve a version template against a match. Supports ``\\1``-style group
    refs; ternary/arithmetic templates (``\\1?a:b``) are left unresolved rather
    than guessed - a wrong version is worse than none in a report."""
    if not template or any(c in template for c in "?!:"):
        return None

    def repl(mm: re.Match[str]) -> str:
        try:
            return m.group(int(mm.group(1))) or ""
        except (IndexError, ValueError):
            return ""

    out = re.sub(r"\\(\d)", repl, template).strip()
    return out or None


class Matcher:
    def __init__(self, techs: dict[str, Technology], cats: dict[int, str]):
        self.techs = techs
        self.cats = cats

    def _cat_names(self, tech: Technology) -> tuple[str, ...]:
        return tuple(self.cats.get(c, "") for c in tech.cats if c in self.cats)

    def _scan_dict(
        self, patterns: dict[str, list[Pattern]], observed: dict[str, list[str]]
    ) -> tuple[bool, str | None, int, str] | None:
        # a version-bearing match wins over a bare presence match: the data
        # lists a versionless pattern before the versioned one for some techs
        # (jQuery, Bootstrap), so stopping at the first hit drops the version
        fallback: tuple[bool, str | None, int, str] | None = None
        for key, pats in patterns.items():
            values = observed.get(key)
            if values is None:
                continue
            for pat in pats:
                for val in values:
                    if pat.regex is None:
                        fallback = fallback or (True, None, pat.confidence, key)
                        continue
                    m = pat.regex.search(val)
                    if not m:
                        continue
                    ver = _version(pat.version, m)
                    if ver is not None:
                        return True, ver, pat.confidence, key
                    fallback = fallback or (True, None, pat.confidence, key)
        return fallback

    def _scan_list(
        self, pats: list[Pattern], values: list[str]
    ) -> tuple[bool, str | None, int] | None:
        fallback: tuple[bool, str | None, int] | None = None
        for pat in pats:
            for val in values:
                if pat.regex is None:
                    fallback = fallback or (True, None, pat.confidence)
                    continue
                m = pat.regex.search(val)
                if not m:
                    continue
                ver = _version(pat.version, m)
                if ver is not None:
                    return True, ver, pat.confidence
                fallback = fallback or (True, None, pat.confidence)
        return fallback

    def detect(self, sig: Signals) -> list[Detection]:
        """Every technology whose supported patterns match the host's signals,
        then imply/exclude resolution. One detection per technology, highest
        confidence and any captured version kept."""
        hits: dict[str, Detection] = {}
        for name, tech in self.techs.items():
            found: tuple[str | None, int, str] | None = None
            for label, patterns, observed in (
                ("headers", tech.headers, sig.headers),
                ("cookies", tech.cookies, sig.cookies),
                ("meta", tech.meta, sig.metas),
            ):
                r = self._scan_dict(patterns, observed)
                if r:
                    found = (r[1], r[2], f"{label}: {r[3]}")
                    break
            if not found:
                for label, pats, values in (
                    ("scriptSrc", tech.script_src, sig.scripts_src),
                    ("scripts", tech.scripts, sig.scripts_inline),
                    ("text", tech.text, sig.texts),
                ):
                    r2 = self._scan_list(pats, values)
                    if r2:
                        found = (r2[1], r2[2], label)
                        break
            if found:
                hits[name] = Detection(
                    name=name,
                    version=found[0],
                    confidence=found[1],
                    categories=self._cat_names(tech),
                    evidence=found[2],
                    cpe=tech.cpe,
                )
        return self._resolve(hits)

    def detect_response(
        self, headers: dict[str, object], body: str | None = None
    ) -> list[Detection]:
        """Detections from one captured response - the capture-path entry.
        Headers always; body (decoded HTML) adds meta/scriptSrc/inline/text.
        The store accumulates across responses, so one response is enough."""
        sig = Signals()
        for name, value in headers.items():
            sig.headers.setdefault(name.lower(), []).append(str(value))
        if body:
            metas, srcs, inline = html_signals(body)
            sig.metas = metas
            sig.scripts_src = srcs
            sig.scripts_inline = inline
            sig.texts = [body]
        return self.detect(sig)

    def _resolve(self, hits: dict[str, Detection]) -> list[Detection]:
        # excludes win: a matched technology removes what it rules out
        for name in list(hits):
            if name not in hits:
                continue
            for ex in self.techs[name].excludes:
                hits.pop(ex, None)
        # implies: add implied technologies not already seen (lower confidence,
        # no version - it was inferred, not observed)
        for name in list(hits):
            for imp in self.techs.get(name, Technology(name)).implies:
                base = imp.split(r"\;")[0]
                if base in self.techs and base not in hits:
                    hits[base] = Detection(
                        name=base,
                        version=None,
                        confidence=25,
                        categories=self._cat_names(self.techs[base]),
                        evidence=f"implied by {name}",
                    )
        return sorted(hits.values(), key=lambda d: (-d.confidence, d.name.lower()))
