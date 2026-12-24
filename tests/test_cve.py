"""The local NVD CVE index: CPE+version -> CVE ids, deterministic and offline.

Pins the contract that a match needs an exact version or a bound, that only
plain dotted-numeric versions compare (exotic schemes yield nothing, never a
false hit), and that `ensure_latest` indexes a feed and skips an unchanged
year. No network: the refresh fetch is injected.
"""

from __future__ import annotations

import json
import lzma

import pytest

from huntx import cve


def _db(tmp_path):
    return cve.connect(tmp_path / "index.sqlite")


# ----------------------------------------------------------------- CPE + versions


def test_cache_dir_honours_env(monkeypatch, tmp_path):
    monkeypatch.setenv("HUNTX_CVE_DIR", str(tmp_path / "nvd"))
    assert cve.cache_dir() == tmp_path / "nvd"


def test_product_of_parses_application_cpe():
    assert cve.product_of("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*") == ("f5", "nginx")
    assert cve.product_of("cpe:2.3:a:jquery:jquery") == ("jquery", "jquery")


def test_product_of_rejects_non_application_and_malformed():
    assert cve.product_of("cpe:2.3:o:linux:linux_kernel:*") is None
    assert cve.product_of("nginx/1.18.0") is None


def test_version_compare_and_exotic_is_uncomparable():
    assert cve._cmp("1.18.0", "1.20.0") == -1
    assert cve._cmp("1.20.0", "1.18.0") == 1
    assert cve._cmp("1.2", "1.2.0") == 0  # padding
    assert cve._cmp("r48p0", "1.0") is None  # vendor scheme: not comparable


@pytest.mark.parametrize(
    "version,row,expect",
    [
        ("3.4.0", {"exact": "3.4.0"}, True),
        ("3.5.0", {"exact": "3.4.0"}, False),
        (
            "1.18.0",
            {"v_start": "1.0.0", "v_start_incl": 1, "v_end": "1.20.0", "v_end_incl": 0},
            True,
        ),
        (
            "1.20.0",
            {"v_start": "1.0.0", "v_start_incl": 1, "v_end": "1.20.0", "v_end_incl": 0},
            False,
        ),
        ("1.0.0", {"v_start": "1.0.0", "v_start_incl": 1}, True),
        ("1.0.0", {"v_start": "1.0.0", "v_start_incl": 0}, False),
        ("2.0", {"v_end": "2.0", "v_end_incl": 1}, True),
        ("2.0", {"v_end": "2.0", "v_end_incl": 0}, False),
        ("1.18.0", {}, False),  # product-wide, no bound: too coarse to flag
        ("r48p0", {"v_start": "r48p0", "v_start_incl": 1}, False),  # exotic: no match
    ],
)
def test_affected(version, row, expect):
    full = {
        "exact": None,
        "v_start": None,
        "v_start_incl": 0,
        "v_end": None,
        "v_end_incl": 0,
    }
    full.update(row)
    assert cve._affected(version, full) is expect


# ----------------------------------------------------------------- index + query

_ITEMS = [
    {
        "id": "CVE-2021-0001",
        "published": "2021-01-02T00:00Z",
        "descriptions": [
            {"lang": "es", "value": "ignorado"},
            {"lang": "en", "value": "nginx request smuggling"},
        ],
        "metrics": {
            "cvssMetricV31": [
                {"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}
            ]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-444"}]}],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "1.0.0",
                                "versionEndExcluding": "1.20.0",
                            }
                        ]
                    }
                ]
            }
        ],
    },
    {
        "id": "CVE-2021-0002",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:jquery:jquery:3.4.0",
                            }
                        ]
                    }
                ]
            }
        ],
    },
    {
        "id": "CVE-2021-0003",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": False,  # not vulnerable -> never indexed
                                "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                "versionEndExcluding": "99.0",
                            }
                        ]
                    }
                ]
            }
        ],
    },
]


def test_index_and_query(tmp_path):
    db = _db(tmp_path)
    cve.index_year(db, _ITEMS)
    db.commit()
    assert cve.cves_for("cpe:2.3:a:f5:nginx", "1.18.0", db) == ["CVE-2021-0001"]
    assert cve.cves_for("cpe:2.3:a:f5:nginx", "1.20.0", db) == []  # end excluded
    assert cve.cves_for("cpe:2.3:a:f5:nginx", "0.9", db) == []  # below start
    assert cve.cves_for("cpe:2.3:a:jquery:jquery", "3.4.0", db) == ["CVE-2021-0002"]
    assert cve.cves_for("cpe:2.3:a:jquery:jquery", "3.5.0", db) == []
    db.close()


def test_query_without_version_is_empty(tmp_path):
    db = _db(tmp_path)
    cve.index_year(db, _ITEMS)
    db.commit()
    assert cve.cves_for("cpe:2.3:a:f5:nginx", "", db) == []
    db.close()


def test_status_empty(tmp_path):
    db = _db(tmp_path)
    s = cve.status(db)
    assert s.present is False and s.cve_count == 0 and s.years == 0
    db.close()


# ----------------------------------------------------------------- ensure_latest


def _fake_release(tmp_path):
    xz = lzma.compress(json.dumps({"cve_items": _ITEMS}).encode())
    blobs = {
        cve._API_LATEST: json.dumps(
            {
                "tag_name": "v2026.01.01-000000",
                "assets": [
                    {
                        "name": "CVE-2021.json.xz",
                        "browser_download_url": "http://x/CVE-2021.json.xz",
                    },
                    {
                        "name": "CVE-2021.meta",
                        "browser_download_url": "http://x/CVE-2021.meta",
                    },
                    {"name": "README.md", "browser_download_url": "http://x/README.md"},
                ],
            }
        ).encode(),
        "http://x/CVE-2021.json.xz": xz,
        "http://x/CVE-2021.meta": b"lastModifiedDate:2026-01-01\nsha256:DEADBEEF\n",
    }
    return blobs


def test_ensure_latest_indexes_then_skips_unchanged(monkeypatch, tmp_path):
    monkeypatch.setenv("HUNTX_CVE_DIR", str(tmp_path))
    blobs = _fake_release(tmp_path)
    calls: list[tuple[int, bool]] = []

    s = cve.ensure_latest(
        progress=lambda y, c: calls.append((y, c)), fetch=lambda u: blobs[u]
    )
    assert s.present and s.feed_tag == "v2026.01.01-000000" and s.years == 1
    assert calls == [(2021, True)]
    # the year carries two vulnerable CVEs (the non-vulnerable one is not counted)
    assert s.cve_count == 2
    assert cve.cves_for("cpe:2.3:a:f5:nginx", "1.18.0") == ["CVE-2021-0001"]
    # detail was captured in the same pass, not a second download
    assert cve.detail("CVE-2021-0001")["description"] == "nginx request smuggling"

    calls.clear()
    cve.ensure_latest(
        progress=lambda y, c: calls.append((y, c)), fetch=lambda u: blobs[u]
    )
    assert calls == [(2021, False)]  # same sha256 -> skipped, not reindexed


def test_detail_round_trip(tmp_path):
    db = _db(tmp_path)
    cve.index_year(db, _ITEMS)
    db.commit()
    d = cve.detail("CVE-2021-0001", db)
    assert d["description"] == "nginx request smuggling"
    assert d["cvss_score"] == 7.5
    assert d["cvss_vector"] == "CVSS:3.1/AV:N"
    assert d["cwe"] == ["CWE-444"]
    assert d["published"] == "2021-01-02T00:00Z"
    assert cve.detail("CVE-2000-9999", db) is None  # not indexed -> no detail
    db.close()
