"""Regression tests for installer and -u data-loss bugs."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

import pytest

from searchsploit import actions, config
from searchsploit.cli import main
from searchsploit.config import Database


def _zip_bytes(root_name: str, files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(f"{root_name}/{name}", content)
    return buf.getvalue()


def _completed(returncode: int = 0, stdout: str = ""):
    class Result:
        pass

    result = Result()
    result.returncode = returncode
    result.stdout = stdout
    result.stderr = ""
    return result


def _patch_home(monkeypatch, home: Path) -> None:
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("SEARCHSPLOIT_RC", raising=False)


def _write_rc(path: Path, edb: Path, papers: Path) -> None:
    path.write_text(
        "\n".join(
            [
                'files_array+=("files_exploits.csv")',
                f'path_array+=("{edb.as_posix()}")',
                'name_array+=("Exploit")',
                'git_array+=("https://gitlab.com/exploit-database/exploitdb.git")',
                'package_array+=("exploitdb")',
                'files_array+=("files_shellcodes.csv")',
                f'path_array+=("{edb.as_posix()}")',
                'name_array+=("Shellcode")',
                'git_array+=("https://gitlab.com/exploit-database/exploitdb.git")',
                'package_array+=("exploitdb")',
                'files_array+=("files_papers.csv")',
                f'path_array+=("{papers.as_posix()}")',
                'name_array+=("Paper")',
                'git_array+=("https://gitlab.com/exploit-database/exploitdb-papers.git")',
                'package_array+=("exploitdb-papers")',
                "",
            ]
        ),
        encoding="utf-8",
    )


def test_archive_urls_do_not_rely_on_encoded_slash():
    for url in (*actions.EXPLOITDB_ZIPS, *actions.PAPERS_ZIPS):
        assert "%2F" not in url and "%2f" not in url
    assert any("40927511" in url for url in actions.EXPLOITDB_ZIPS)
    assert any("40927563" in url for url in actions.PAPERS_ZIPS)


def test_install_script_contracts():
    text = Path("scripts/install.ps1").read_text(encoding="utf-8")
    urls = re.findall(r"https://[^\"'\s]+", text)
    archives = [url for url in urls if "archive.zip" in url or "/-/archive/" in url]
    assert len(archives) >= 4
    for url in archives:
        assert "%2F" not in url and "%2f" not in url
    assert "40927511" in text
    assert "40927563" in text

    installer = text.split("function Test-InstalledTree", 1)[1]
    installer = installer.split('Write-Host "==> SearchSploit for Windows installer"', 1)[0]
    assert "files_papers.csv" in installer
    assert "Refusing to overwrite non-empty path" in installer
    assert "Split-Path -Parent $DestPath" in installer
    assert "New-Item -ItemType Directory -Force -Path $parent" in installer
    assert "Install-RepoTree -DestPath $PapersPath" in text


def test_release_workflow_creates_missing_release():
    text = Path(".github/workflows/build-windows-release.yml").read_text(encoding="utf-8")
    assert "gh release create" in text
    assert "gh release upload" in text
    assert "release not found" in text
    assert "gh release view" not in text
    upload_at = text.index("gh release upload")
    create_at = text.index("gh release create")
    assert upload_at < create_at


def test_parse_rc_keeps_missing_csv_paths(tmp_path: Path):
    edb = tmp_path / "custom-edb"
    papers = tmp_path / "custom-papers"
    rc = tmp_path / ".searchsploit_rc"
    _write_rc(rc, edb, papers)

    configured = config.parse_rc(rc)
    assert len(configured) == 3
    assert config.load_databases(rc) == []
    exploitdb, papers_root = config.database_roots(configured)
    assert exploitdb == edb.resolve()
    assert papers_root == papers.resolve()
    assert config.is_papers(configured[2])
    assert not config.is_papers(configured[0])


def test_install_refuses_to_wipe_nonempty_unrelated_directory(tmp_path: Path, monkeypatch):
    dest = tmp_path / "notes"
    dest.mkdir()
    (dest / "keep.txt").write_text("mine", encoding="utf-8")
    calls: list[str] = []
    monkeypatch.setattr(actions, "_find_git", lambda: "git")
    monkeypatch.setattr(actions, "_download", lambda *_a, **_k: calls.append("download"))
    monkeypatch.setattr(
        actions.subprocess,
        "run",
        lambda *_a, **_k: calls.append("git") or _completed(1),
    )

    assert actions.install_exploitdb(dest, prefer_git=True, force=False) == 1
    assert calls == []
    assert (dest / "keep.txt").read_text(encoding="utf-8") == "mine"


def test_failed_clone_falls_back_to_zip_for_empty_dest(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"
    monkeypatch.setattr(actions, "_find_git", lambda: "git")
    monkeypatch.setattr(actions.subprocess, "run", lambda *_a, **_k: _completed(1))

    def fake_download(url: str, dest_path: Path) -> None:
        dest_path.write_bytes(_zip_bytes("exploitdb-main", {"files_exploits.csv": "id\n"}))

    monkeypatch.setattr(actions, "_download", fake_download)
    assert actions.install_exploitdb(dest, prefer_git=True, force=False) == 0
    assert (dest / "files_exploits.csv").read_text(encoding="utf-8") == "id\n"


def test_swap_restores_live_tree_when_promote_fails(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"
    dest.mkdir()
    (dest / "files_exploits.csv").write_text("original", encoding="utf-8")
    (dest / "keep.txt").write_text("mine", encoding="utf-8")
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    (extracted / "files_exploits.csv").write_text("new", encoding="utf-8")
    real_rename = Path.rename

    def flaky(self, target):
        target = Path(target)
        if ".searchsploit-new" in self.name and target.name == dest.name:
            raise OSError("promote failed")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", flaky)
    with pytest.raises(OSError, match="promote failed"):
        actions._swap_into_dest(extracted, dest, "files_exploits.csv")
    assert (dest / "keep.txt").read_text(encoding="utf-8") == "mine"
    assert (dest / "files_exploits.csv").read_text(encoding="utf-8") == "original"
    assert list(tmp_path.glob("exploitdb.searchsploit-bak*")) == []


def test_swap_restores_live_tree_when_promote_is_interrupted(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"
    dest.mkdir()
    (dest / "files_exploits.csv").write_text("original", encoding="utf-8")
    (dest / "keep.txt").write_text("mine", encoding="utf-8")
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    (extracted / "files_exploits.csv").write_text("new", encoding="utf-8")
    real_rename = Path.rename

    def flaky(self, target):
        target = Path(target)
        if ".searchsploit-new" in self.name and target.name == dest.name:
            raise KeyboardInterrupt
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", flaky)
    with pytest.raises(KeyboardInterrupt):
        actions._swap_into_dest(extracted, dest, "files_exploits.csv")
    assert (dest / "keep.txt").read_text(encoding="utf-8") == "mine"
    assert (dest / "files_exploits.csv").read_text(encoding="utf-8") == "original"


def test_install_restores_backup_when_dest_lost_its_marker(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"
    dest.mkdir()
    (dest / "partial.txt").write_text("torn", encoding="utf-8")
    backup = tmp_path / "exploitdb.searchsploit-bak"
    backup.mkdir()
    (backup / "files_exploits.csv").write_text("original", encoding="utf-8")
    (backup / "keep.txt").write_text("mine", encoding="utf-8")
    monkeypatch.setattr(
        actions,
        "_download",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not download")),
    )

    assert actions.install_exploitdb(dest, prefer_git=False, force=False) == 0
    assert (dest / "keep.txt").read_text(encoding="utf-8") == "mine"
    assert (dest / "files_exploits.csv").read_text(encoding="utf-8") == "original"
    partials = list(tmp_path.glob("exploitdb.searchsploit-partial*"))
    assert len(partials) == 1
    assert (partials[0] / "partial.txt").read_text(encoding="utf-8") == "torn"
    assert not backup.exists()


def test_install_restores_backup_when_only_the_case_differs(tmp_path: Path, monkeypatch):
    dest = tmp_path / "ExploitDB"
    backup = tmp_path / "exploitdb.searchsploit-bak"
    backup.mkdir()
    (backup / "files_exploits.csv").write_text("original", encoding="utf-8")
    (backup / "keep.txt").write_text("mine", encoding="utf-8")
    monkeypatch.setattr(
        actions,
        "_download",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not download")),
    )

    assert actions.install_exploitdb(dest, prefer_git=False, force=False) == 0
    assert (dest / "keep.txt").read_text(encoding="utf-8") == "mine"
    assert (dest / "files_exploits.csv").read_text(encoding="utf-8") == "original"
    assert not backup.exists()


def test_failed_download_keeps_existing_snapshot(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"
    dest.mkdir()
    (dest / "files_exploits.csv").write_text("original", encoding="utf-8")
    (dest / "keep.txt").write_text("mine", encoding="utf-8")

    def boom(url: str, dest_path: Path) -> None:
        raise OSError(f"network down for {url}")

    monkeypatch.setattr(actions, "_download", boom)
    assert actions.install_exploitdb(dest, prefer_git=False, force=True) == 1
    assert (dest / "files_exploits.csv").read_text(encoding="utf-8") == "original"
    assert (dest / "keep.txt").read_text(encoding="utf-8") == "mine"
    assert not (dest.parent / "exploitdb.searchsploit-bak").exists()


def test_invalid_archive_does_not_create_dest(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"

    def fake_download(url: str, dest_path: Path) -> None:
        dest_path.write_bytes(_zip_bytes("exploitdb-main", {"readme.txt": "no csv"}))

    monkeypatch.setattr(actions, "_download", fake_download)
    assert actions.install_exploitdb(dest, prefer_git=False) == 1
    assert not dest.exists()


def test_second_archive_url_is_used_when_the_first_fails(tmp_path: Path, monkeypatch):
    dest = tmp_path / "exploitdb"
    seen: list[str] = []

    def fake_download(url: str, dest_path: Path) -> None:
        seen.append(url)
        if len(seen) == 1:
            raise OSError("first mirror down")
        dest_path.write_bytes(_zip_bytes("exploitdb-main", {"files_exploits.csv": "ok\n"}))

    monkeypatch.setattr(actions, "_download", fake_download)
    assert actions.install_exploitdb(dest, prefer_git=False) == 0
    assert len(seen) == 2
    assert (dest / "files_exploits.csv").read_text(encoding="utf-8") == "ok\n"


def test_find_git_uses_program_files_when_missing_from_path(tmp_path: Path, monkeypatch):
    git = tmp_path / "Git" / "cmd" / "git.exe"
    git.parent.mkdir(parents=True)
    git.write_text("git", encoding="utf-8")
    monkeypatch.setattr(actions.sys, "platform", "win32")
    monkeypatch.setattr(actions.shutil, "which", lambda _name: None)
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "missing-x86"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert actions._find_git() == str(git)


def test_update_leaves_git_checkout_when_git_is_missing(tmp_path: Path, monkeypatch):
    root = tmp_path / "exploitdb"
    root.mkdir()
    (root / ".git").mkdir()
    (root / "files_exploits.csv").write_text("csv", encoding="utf-8")
    (root / "keep.txt").write_text("mine", encoding="utf-8")
    monkeypatch.setattr(actions, "_find_git", lambda: None)
    monkeypatch.setattr(
        actions,
        "_download",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not download")),
    )
    database = Database(
        files="files_exploits.csv",
        path=root,
        name="Exploit",
        git=actions.EXPLOITDB_GIT,
        package="exploitdb",
    )
    assert actions.update_databases([database]) == 1
    assert (root / "keep.txt").read_text(encoding="utf-8") == "mine"
    assert (root / ".git").is_dir()
    assert (root / "files_exploits.csv").read_text(encoding="utf-8") == "csv"


def test_update_pulls_git_installed_outside_path(tmp_path: Path, monkeypatch):
    root = tmp_path / "exploitdb"
    root.mkdir()
    (root / ".git").mkdir()
    (root / "files_exploits.csv").write_text("csv", encoding="utf-8")
    git = r"C:\Program Files\Git\cmd\git.exe"
    calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        calls.append(list(cmd))
        return _completed(0, "main\n")

    monkeypatch.setattr(actions, "_find_git", lambda: git)
    monkeypatch.setattr(actions.subprocess, "run", fake_run)
    monkeypatch.setattr(
        actions,
        "_download",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not download")),
    )
    database = Database(
        files="files_exploits.csv",
        path=root,
        name="Exploit",
        git=actions.EXPLOITDB_GIT,
        package="exploitdb",
    )
    assert actions.update_databases([database]) == 0
    pulls = [cmd for cmd in calls if "pull" in cmd]
    assert len(pulls) == 1
    assert pulls[0][0] == git
    assert (root / "files_exploits.csv").read_text(encoding="utf-8") == "csv"


def test_papers_update_downloads_papers_archive(tmp_path: Path, monkeypatch):
    papers = tmp_path / "papers"
    papers.mkdir()
    (papers / "files_papers.csv").write_text("old", encoding="utf-8")
    seen: list[str] = []

    def fake_download(url: str, dest_path: Path) -> None:
        seen.append(url)
        dest_path.write_bytes(
            _zip_bytes("exploitdb-papers-main", {"files_papers.csv": "new-papers"})
        )

    monkeypatch.setattr(actions, "_download", fake_download)
    database = Database(
        files="files_papers.csv",
        path=papers,
        name="Paper",
        git=actions.PAPERS_GIT,
        package="exploitdb-papers",
    )
    assert actions.update_databases([database]) == 0
    assert seen
    assert all("40927563" in url or "exploitdb-papers" in url for url in seen)
    assert all("40927511" not in url for url in seen)
    assert (papers / "files_papers.csv").read_text(encoding="utf-8") == "new-papers"
    assert not (papers / "files_exploits.csv").exists()


def test_papers_update_rejects_exploits_archive(tmp_path: Path, monkeypatch):
    papers = tmp_path / "papers"
    papers.mkdir()
    (papers / "files_papers.csv").write_text("old-papers", encoding="utf-8")
    (papers / "note.txt").write_text("keep", encoding="utf-8")

    def fake_download(url: str, dest_path: Path) -> None:
        dest_path.write_bytes(_zip_bytes("exploitdb-main", {"files_exploits.csv": "exploits"}))

    monkeypatch.setattr(actions, "_download", fake_download)
    database = Database(
        files="files_papers.csv",
        path=papers,
        name="Paper",
        git=actions.PAPERS_GIT,
        package="exploitdb-papers",
    )
    assert actions.update_databases([database]) == 1
    assert (papers / "files_papers.csv").read_text(encoding="utf-8") == "old-papers"
    assert (papers / "note.txt").read_text(encoding="utf-8") == "keep"
    assert not (papers / "files_exploits.csv").exists()


def test_first_update_installs_rc_path_once(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    _patch_home(monkeypatch, home)
    edb = tmp_path / "custom" / "exploitdb"
    papers = tmp_path / "custom" / "papers"
    rc = home / ".searchsploit_rc"
    _write_rc(rc, edb, papers)
    installs: list[Path] = []

    def fake_install(dest, prefer_git=True, force=False):
        installs.append(Path(dest))
        Path(dest).mkdir(parents=True, exist_ok=True)
        (Path(dest) / "files_exploits.csv").write_text("csv", encoding="utf-8")
        return 0

    monkeypatch.setattr(actions, "install_exploitdb", fake_install)
    monkeypatch.setattr(
        actions,
        "update_databases",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("second download")),
    )

    assert main(["-u"]) == 0
    assert installs == [edb.resolve()]
    text = rc.read_text(encoding="utf-8")
    assert edb.resolve().as_posix() in text
    assert papers.resolve().as_posix() in text
    assert "C:/exploitdb" not in text


def test_first_update_db_path_overrides_exploit_path_only(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    _patch_home(monkeypatch, home)
    edb = tmp_path / "custom" / "exploitdb"
    papers = tmp_path / "custom" / "papers"
    override = tmp_path / "override"
    rc = home / ".searchsploit_rc"
    _write_rc(rc, edb, papers)
    installs: list[Path] = []

    def fake_install(dest, prefer_git=True, force=False):
        installs.append(Path(dest))
        Path(dest).mkdir(parents=True, exist_ok=True)
        (Path(dest) / "files_exploits.csv").write_text("csv", encoding="utf-8")
        return 0

    monkeypatch.setattr(actions, "install_exploitdb", fake_install)
    monkeypatch.setattr(
        actions,
        "update_databases",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("second download")),
    )

    assert main(["-u", "--db-path", str(override)]) == 0
    assert installs == [override.resolve()]
    text = rc.read_text(encoding="utf-8")
    assert override.resolve().as_posix() in text
    assert papers.resolve().as_posix() in text
    assert edb.resolve().as_posix() not in text


def test_update_without_any_rc_sets_up_once(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    _patch_home(monkeypatch, home)
    # Keep the default DB under the patched home on Windows too.
    monkeypatch.setattr(actions.sys, "platform", "linux")

    def missing(*_args, **_kwargs):
        raise FileNotFoundError("no rc")

    monkeypatch.setattr(config, "parse_rc", missing)
    installs: list[Path] = []

    def fake_install(dest, prefer_git=True, force=False):
        installs.append(Path(dest))
        Path(dest).mkdir(parents=True, exist_ok=True)
        (Path(dest) / "files_exploits.csv").write_text("csv", encoding="utf-8")
        return 0

    monkeypatch.setattr(actions, "install_exploitdb", fake_install)
    monkeypatch.setattr(
        actions,
        "update_databases",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("second download")),
    )

    assert main(["-u"]) == 0
    assert len(installs) == 1
    assert installs[0] == (home / "exploitdb").resolve()


def test_update_of_existing_csv_does_not_run_setup(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    _patch_home(monkeypatch, home)
    edb = tmp_path / "custom" / "exploitdb"
    papers = tmp_path / "custom" / "papers"
    edb.mkdir(parents=True)
    (edb / "files_exploits.csv").write_text("id,file\n", encoding="utf-8")
    (edb / "files_shellcodes.csv").write_text("id,file\n", encoding="utf-8")
    rc = home / ".searchsploit_rc"
    _write_rc(rc, edb, papers)
    updated: list[int] = []

    monkeypatch.setattr(
        actions,
        "install_exploitdb",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("setup")),
    )
    monkeypatch.setattr(
        actions,
        "update_databases",
        lambda databases: updated.append(len(databases)) or 0,
    )

    assert main(["-u"]) == 0
    assert updated == [2]
