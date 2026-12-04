"""End-to-end CLI smoke tests using fixture RC."""

from __future__ import annotations

import json
from pathlib import Path

from searchsploit.cli import main


def _tty_stdin(monkeypatch):
    """Prevent CLI from reading pytest-captured stdin."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)


def test_cli_search_json(rc_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("SEARCHSPLOIT_RC", str(rc_path))
    _tty_stdin(monkeypatch)
    code = main(["-j", "--id", "afd", "windows", "local"])
    assert code == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    ids = {str(item["EDB-ID"]) for item in data["RESULTS_EXPLOIT"]}
    assert "39446" in ids


def test_cli_cve(rc_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("SEARCHSPLOIT_RC", str(rc_path))
    _tty_stdin(monkeypatch)
    code = main(["--cve", "2021-44228", "--id"])
    assert code == 0
    out = capsys.readouterr().out
    assert "12345" in out


def test_cli_path(rc_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("SEARCHSPLOIT_RC", str(rc_path))
    _tty_stdin(monkeypatch)
    monkeypatch.setattr("searchsploit.actions.copy_to_clipboard", lambda _t: False)
    code = main(["-p", "39446"])
    assert code == 0
    out = capsys.readouterr().out
    assert "39446.py" in out
    assert "afd.sys" in out


def test_cli_nmap(rc_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("SEARCHSPLOIT_RC", str(rc_path))
    _tty_stdin(monkeypatch)
    scan = Path(__file__).resolve().parent / "fixtures" / "scan.xml"
    code = main(["--nmap", str(scan)])
    assert code == 0
    out = capsys.readouterr().out
    assert "Finding exploits for 10.0.0.1" in out
