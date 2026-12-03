"""Config loading and nmap helper tests."""

from __future__ import annotations

from pathlib import Path

from searchsploit import actions, config


def test_load_databases_from_rc(rc_path: Path, fixture_root: Path):
    databases = config.load_databases(rc_path)
    assert len(databases) == 2
    assert databases[0].name == "Exploit"
    assert databases[0].path == fixture_root.resolve()
    assert databases[0].exists()


def test_candidate_rc_order_prefers_home_over_sidecar(monkeypatch, tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("SEARCHSPLOIT_RC", raising=False)
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "executable", str(tmp_path / "bin" / "searchsploit.exe"))

    paths = config.candidate_rc_paths()
    home_rc = home / ".searchsploit_rc"
    sidecar = tmp_path / "bin" / ".searchsploit_rc"
    assert paths.index(home_rc) < paths.index(sidecar)


def test_write_rc(tmp_path: Path):
    dest = tmp_path / ".searchsploit_rc"
    edb = tmp_path / "exploitdb"
    papers = tmp_path / "exploitdb-papers"
    edb.mkdir()
    papers.mkdir()
    config.write_rc(edb, papers, dest=dest)
    text = dest.read_text(encoding="utf-8")
    assert edb.resolve().as_posix() in text
    assert "files_exploits.csv" in text


def test_parse_nmap_xml(fixture_root: Path):
    scan = Path(__file__).resolve().parent / "fixtures" / "scan.xml"
    hosts = actions.load_nmap_hosts(scan)
    assert hosts is not None
    assert len(hosts) == 1
    addr, hostname, terms = hosts[0]
    assert addr == "10.0.0.1"
    assert hostname == "target.local"
    assert "http" in terms
    assert "Example App" in terms
    assert "1.1" in terms


def test_mirror_and_path(databases, tmp_path: Path, monkeypatch):
    monkeypatch.setattr(actions, "copy_to_clipboard", lambda _text: False)
    code = actions.show_path(databases, 39446)
    assert code == 0

    code = actions.mirror(databases, 39446, dest_dir=tmp_path)
    assert code == 0
    assert (tmp_path / "39446.py").is_file()
