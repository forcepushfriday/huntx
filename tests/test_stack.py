"""The stack matcher reports only what captured traffic reveals, deterministically.

Pins the webappanalyzer pattern parsing (version/confidence tags, presence
patterns, uncompilable rules), the supported match fields (headers, meta,
scriptSrc, text), imply/exclude resolution, and the capture-path flow:
one response -> detections -> the stack table -> the per-host view, with
version filled in but never cleared. The fingerprint *data* is external and
GPL-3.0; the matcher and the flow pinned here are ours.
"""

from __future__ import annotations

import json

import pytest

from huntx import stack

FIXTURE = {
    "Nginx": {
        "cats": [22],
        "headers": {"Server": "nginx(?:/([\\d.]+))?\\;version:\\1"},
    },
    "PHP": {
        "cats": [27],
        "headers": {"X-Powered-By": "^php(?:/([\\d.]+))?\\;version:\\1"},
    },
    "WordPress": {
        "cats": [1],
        "meta": {"generator": "WordPress ?([\\d.]+)?\\;version:\\1\\;confidence:100"},
        "scriptSrc": ["/wp-content/"],
        "implies": ["PHP"],
    },
    "Lib": {
        # a bare pattern before the versioned one, like jQuery/Bootstrap ship:
        # the scan must not stop at the bare hit and drop the version
        "cats": [1],
        "scriptSrc": ["lib", "/lib-(\\d+\\.\\d+\\.\\d+)[/.-]\\;version:\\1"],
    },
    "AcmeCDN": {"cats": [31], "headers": {"X-Acme-Cdn": ""}},
    "Broken": {"cats": [22], "headers": {"X-Broken": "([unclosed"}},
}
CATS = {
    "1": {"name": "CMS"},
    "22": {"name": "Web servers"},
    "27": {"name": "Programming languages"},
    "31": {"name": "CDN"},
}


@pytest.fixture
def matcher(tmp_path):
    tdir = tmp_path / "technologies"
    tdir.mkdir()
    (tdir / "t.json").write_text(json.dumps(FIXTURE))
    (tmp_path / "categories.json").write_text(json.dumps(CATS))
    return stack.load(tmp_path)


def _sig(**kw) -> stack.Signals:
    return stack.Signals(**kw)


def test_header_regex_captures_version(matcher):
    d = matcher.detect(_sig(headers={"server": ["nginx/1.25.3"]}))
    nginx = next(x for x in d if x.name == "Nginx")
    assert nginx.version == "1.25.3"
    assert nginx.evidence == "headers: server"
    assert nginx.categories == ("Web servers",)


def test_header_without_version_is_name_only(matcher):
    d = matcher.detect(_sig(headers={"server": ["nginx"]}))
    assert next(x for x in d if x.name == "Nginx").version is None


def test_empty_pattern_is_presence_match(matcher):
    d = matcher.detect(_sig(headers={"x-acme-cdn": ["anything"]}))
    assert any(x.name == "AcmeCDN" and x.version is None for x in d)


def test_no_match_is_absent(matcher):
    d = matcher.detect(_sig(headers={"server": ["apache"]}))
    assert all(x.name != "Nginx" for x in d)


def test_uncompilable_pattern_never_crashes_or_matches(matcher):
    # Broken's regex does not compile; it must be skipped, not raise
    d = matcher.detect(_sig(headers={"x-broken": ["([unclosed"]}))
    assert all(x.name != "Broken" for x in d)


def test_meta_and_scriptsrc_fields(matcher):
    d = matcher.detect(_sig(metas={"generator": ["WordPress 6.5.2"]}))
    wp = next(x for x in d if x.name == "WordPress")
    assert wp.version == "6.5.2"
    d2 = matcher.detect(_sig(scripts_src=["https://x/wp-content/themes/a.js"]))
    assert any(x.name == "WordPress" for x in d2)


def test_version_bearing_match_wins_over_earlier_bare_pattern(matcher):
    # a versioned asset URL yields the version even though a bare pattern for
    # the same field is listed first (the first-hit short-circuit bug)
    d = matcher.detect(_sig(scripts_src=["/vendor/lib-3.6.0.min.js"]))
    assert next(x for x in d if x.name == "Lib").version == "3.6.0"


def test_bare_url_still_detects_without_version(matcher):
    d = matcher.detect(_sig(scripts_src=["/vendor/lib.min.js"]))
    lib = next(x for x in d if x.name == "Lib")
    assert lib.version is None


def test_implies_adds_inferred_tech_without_version(matcher):
    found = matcher.detect(_sig(metas={"generator": ["WordPress 6.5"]}))
    d = {x.name: x for x in found}
    assert "PHP" in d
    assert d["PHP"].version is None
    assert d["PHP"].evidence == "implied by WordPress"
    assert d["PHP"].confidence < d["WordPress"].confidence


def test_excludes_removes_ruled_out_tech(tmp_path):
    data = dict(FIXTURE)
    data["AcmeCDN"] = {
        "cats": [31],
        "headers": {"x-acme-cdn": ""},
        "excludes": ["Nginx"],
    }
    tdir = tmp_path / "technologies"
    tdir.mkdir()
    (tdir / "t.json").write_text(json.dumps(data))
    (tmp_path / "categories.json").write_text(json.dumps(CATS))
    m = stack.load(tmp_path)
    d = m.detect(_sig(headers={"server": ["nginx/1.0"], "x-acme-cdn": ["1"]}))
    assert all(x.name != "Nginx" for x in d)
    assert any(x.name == "AcmeCDN" for x in d)


def test_pattern_parse_version_and_confidence():
    p = stack._parse_pattern("nginx(?:/([\\d.]+))?\\;version:\\1\\;confidence:50")
    assert p.confidence == 50
    assert p.version == "\\1"
    assert p.regex is not None


def test_html_signals_extraction():
    html = (
        '<meta name="generator" content="WordPress 6.5">'
        '<script src="/wp-includes/js/a.js"></script>'
        "<script>var x=1;</script>"
    )
    metas, srcs, inline = stack.html_signals(html)
    assert metas["generator"] == ["WordPress 6.5"]
    assert "/wp-includes/js/a.js" in srcs
    assert any("var x=1" in s for s in inline)


def test_detect_response_headers_and_body(matcher):
    # the capture-path entry: headers alone, then an HTML body
    dets = matcher.detect_response({"Server": "nginx/1.25.3"})
    assert any(d.name == "Nginx" and d.version == "1.25.3" for d in dets)
    body = '<meta name="generator" content="WordPress 6.5">'
    assert any(d.name == "WordPress" for d in matcher.detect_response({}, body))


def test_record_stack_fills_version_but_never_clears(tmp_path):
    # version only ever fills in; the evidence moves to the response that
    # revealed it, and a later versionless hit cannot wipe it
    from huntx.graph import Store

    s = Store(tmp_path / "db.sqlite")
    for _ in range(3):  # traffic_id is a foreign key: the evidence must exist
        s.db.execute("INSERT INTO traffic (method, url, host) VALUES ('GET', 'u', 'h')")
    s.db.commit()
    cols = ("Nginx", None, ["Web servers"], 100, "headers: server", "")
    s.record_stack("h", [cols], 1)
    withver = ("Nginx", "1.25.3", ["Web servers"], 100, "headers: server", "")
    s.record_stack("h", [withver], 2)
    row = s.db.execute(
        "SELECT version, traffic_id FROM stack WHERE host='h'"
    ).fetchone()
    assert row["version"] == "1.25.3"
    assert row["traffic_id"] == 2
    s.record_stack("h", [cols], 3)
    again = s.db.execute("SELECT version FROM stack WHERE host='h'").fetchone()
    assert again["version"] == "1.25.3"
    s.close()


def test_capture_flow_to_stack_view(tmp_path):
    # detections from a response are persisted by record_stack and read back by
    # queries.stack, grouped per host with the triggering response as evidence
    from huntx import queries
    from huntx.graph import Store

    s = Store(tmp_path / "db.sqlite")
    cur = s.db.execute(
        "INSERT INTO traffic (method, url, host, resp_headers, mime) "
        "VALUES ('GET', 'https://x.test/', 'x.test', '{}', 'text/html')"
    )
    s.db.commit()
    tid = int(cur.lastrowid)
    dets = stack.load().detect_response(
        {"X-Powered-By": "ASP.NET", "Server": "cloudflare"}
    )
    rows = [
        (d.name, d.version, list(d.categories), d.confidence, d.evidence, d.cpe)
        for d in dets
    ]
    s.record_stack("x.test", rows, tid)
    res = queries.stack(s)
    assert len(res) == 1
    assert res[0]["host"] == "x.test"
    assert res[0]["req_count"] == 1
    names = {t["name"] for t in res[0]["technologies"]}
    assert "Cloudflare" in names
    assert any("ASP.NET" in n for n in names)
    assert all(t["traffic_id"] == tid for t in res[0]["technologies"])
    s.close()


def test_trailing_dot_host_folds_into_one(tmp_path):
    # example.com. (rooted FQDN probe) is the same host as example.com:
    # record_stack normalizes on write, and the view folds older dotted rows
    from huntx import queries
    from huntx.graph import Store

    s = Store(tmp_path / "db.sqlite")
    for host in ("h.test", "h.test."):
        s.db.execute(
            "INSERT INTO traffic (method, url, host) VALUES ('GET', 'u', ?)", (host,)
        )
    s.db.commit()
    s.record_stack("h.test", [("Nginx", "1.0", ["Web servers"], 100, "h", "")], 1)
    s.record_stack("h.test.", [("Nginx", None, ["Web servers"], 100, "h", "")], 2)
    # the rooted spelling normalized onto the same (host, technology) row
    assert s.db.execute("SELECT COUNT(*) c FROM stack").fetchone()["c"] == 1
    # a pre-fix dotted row inserted directly must still fold in the view
    s.db.execute(
        "INSERT INTO stack (host, technology, version, categories, confidence,"
        " evidence, traffic_id)"
        " VALUES ('h.test.', 'Bootstrap', NULL, '[]', 100, 's', 2)"
    )
    s.db.commit()
    res = queries.stack(s)
    assert len(res) == 1
    assert res[0]["host"] == "h.test"
    assert res[0]["req_count"] == 2  # both spellings counted
    assert {t["name"] for t in res[0]["technologies"]} == {"Nginx", "Bootstrap"}
    s.close()


def test_vendored_snapshot_loads_and_fires_on_real_headers():
    # the real GPL-3.0 snapshot must load, and zowonen-shaped headers must
    # resolve ASP.NET + Cloudflare (what portal.24rosa.nl actually returned)
    m = stack.load()
    assert len(m.techs) > 1000
    d = {
        x.name
        for x in m.detect(
            _sig(
                headers={
                    "x-powered-by": ["ASP.NET"],
                    "server": ["cloudflare"],
                    "cf-ray": ["a6ea0ba44948a3ed-WAW"],
                }
            )
        )
    }
    assert "Microsoft ASP.NET" in d or "ASP.NET" in d
    assert "Cloudflare" in d


def test_record_stack_matches_cves_when_index_present(tmp_path, monkeypatch):
    # when a version is first learned and the shared NVD index is present, the
    # CVEs affecting that version land in stack.cves and surface in the view
    from huntx import cve, queries
    from huntx.graph import Store

    monkeypatch.setenv("HUNTX_CVE_DIR", str(tmp_path / "nvd"))
    db = cve.connect(cve.index_path())
    cve.index_year(
        db,
        [
            {
                "id": "CVE-2021-1234",
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:f5:nginx",
                                        "versionStartIncluding": "1.0.0",
                                        "versionEndExcluding": "2.0.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        ],
    )
    db.commit()
    db.close()

    s = Store(tmp_path / "db.sqlite")
    s.db.execute("INSERT INTO traffic (method, url, host) VALUES ('GET', 'u', 'h')")
    s.db.commit()
    tech = (
        "Nginx",
        "1.18.0",
        ["Web servers"],
        100,
        "headers: server",
        "cpe:2.3:a:f5:nginx",
    )
    s.record_stack("h", [tech], 1)
    assert s.db.execute("SELECT cves FROM stack WHERE host='h'").fetchone()["cves"] == (
        "CVE-2021-1234"
    )
    assert queries.stack(s)[0]["technologies"][0]["cves"] == ["CVE-2021-1234"]
    # the planner brief carries the match so the planner knows to read the CVE
    ov = queries.overview(s, brief=True)
    assert any(x["cves"] == ["CVE-2021-1234"] for x in ov["stack_cves"])
    s.close()
