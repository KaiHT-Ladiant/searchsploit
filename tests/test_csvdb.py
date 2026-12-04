"""CSV search and term filtering tests against fixture DB."""

from __future__ import annotations

from searchsploit import csvdb


def test_search_afd_windows_local(databases):
    results = csvdb.search(databases, ["afd", "windows", "local"])
    ids = {r.edb_id for r in results}
    assert "39446" in ids
    assert "40564" in ids
    # dos entry should still match unless excluded
    assert "18755" in ids


def test_exclude_poc_and_dos(databases):
    results = csvdb.search(
        databases,
        ["afd", "windows"],
        excludes=["(PoC)", "/dos/"],
    )
    ids = {r.edb_id for r in results}
    assert "18755" not in ids
    assert "39446" in ids


def test_cve_search(databases):
    results = csvdb.search(databases, [], cve="2021-44228")
    assert [r.edb_id for r in results] == ["12345"]


def test_exact_title_with_comma(databases):
    title = "WordPress Plugin Example, with comma - XSS"
    results = csvdb.search(databases, [title], exact=True)
    assert len(results) == 1
    assert results[0].edb_id == "99999"


def test_fuzzy_version_range(databases):
    # Fixture title: Example App 1.0 < 1.3
    results = csvdb.search(databases, ["1.1"], strict=False)
    assert any(r.edb_id == "12345" for r in results)

    strict = csvdb.search(databases, ["1.1"], strict=True)
    assert all(r.edb_id != "12345" for r in strict)


def test_find_by_id(databases):
    record = csvdb.find_by_id(databases, 39446)
    assert record is not None
    assert "afd.sys" in record.title
    assert record.full_path.name == "39446.py"


def test_filter_generic_terms():
    cleaned = csvdb.filter_terms(["microsoft", "afd", "windows"])
    assert "microsoft" not in cleaned
    assert "afd" in cleaned
    kept = csvdb.filter_terms(["microsoft", "afd"], ignore_generic=True)
    assert "microsoft" in kept
