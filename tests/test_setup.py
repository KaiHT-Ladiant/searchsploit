"""Tests for Exploit-DB setup without git."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from searchsploit import actions, config


def test_install_exploitdb_from_zip(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"

    def fake_download(url: str, dest_path: Path) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("exploitdb-main/files_exploits.csv", "id,file,description\n")
            zf.writestr("exploitdb-main/files_shellcodes.csv", "id,file,description\n")
        dest_path.write_bytes(buf.getvalue())

    monkeypatch.setattr(actions, "_download", fake_download)
    monkeypatch.setattr(actions.shutil, "which", lambda _name: None)

    assert actions.install_exploitdb(dest, prefer_git=False) == 0
    assert (dest / "files_exploits.csv").is_file()


def test_setup_writes_rc(tmp_path: Path, monkeypatch):
    edb = tmp_path / "exploitdb"
    papers = tmp_path / "papers"
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))

    def fake_install(dest, prefer_git=True, force=False):
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "files_exploits.csv").write_text("id,file,description\n", encoding="utf-8")
        return 0

    monkeypatch.setattr(actions, "install_exploitdb", fake_install)
    assert actions.setup_databases(edb, papers_path=papers) == 0
    assert (home / ".searchsploit_rc").is_file()
    dbs = config.load_databases(home / ".searchsploit_rc")
    assert dbs and dbs[0].path == edb.resolve()
