"""Command actions: path, mirror, examine, update, nmap helpers."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import webbrowser
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from searchsploit import config
from searchsploit.config import Database
from searchsploit.csvdb import ExploitRecord, find_by_id

EXPLOITDB_GIT = "https://gitlab.com/exploit-database/exploitdb.git"
PAPERS_GIT = "https://gitlab.com/exploit-database/exploitdb-papers.git"
# Numeric GitLab project ids. The path form (.../projects/group%2Fname/...) is
# decoded by BITS and Invoke-WebRequest, so those clients request the wrong URL.
# urllib and curl keep %2F, but the id form works for every downloader.
EXPLOITDB_ZIPS: Tuple[str, ...] = (
    "https://gitlab.com/api/v4/projects/40927511/repository/archive.zip?sha=main",
    "https://gitlab.com/exploit-database/exploitdb/-/archive/main/exploitdb-main.zip",
)
PAPERS_ZIPS: Tuple[str, ...] = (
    "https://gitlab.com/api/v4/projects/40927563/repository/archive.zip?sha=main",
    "https://gitlab.com/exploit-database/exploitdb-papers/-/archive/main/exploitdb-papers-main.zip",
)
EXPLOITDB_ZIP = EXPLOITDB_ZIPS[0]


def copy_to_clipboard(text: str) -> bool:
    """Copy text to the system clipboard. Returns True on success."""
    try:
        import pyperclip

        pyperclip.copy(text)
        return True
    except Exception:
        pass

    if sys.platform == "win32":
        try:
            # Prefer clip.exe; keep process brief
            proc = subprocess.run(
                ["clip"],
                input=text.encode("utf-16-le"),
                check=False,
                capture_output=True,
            )
            return proc.returncode == 0
        except OSError:
            return False
    return False


def show_path(databases: Sequence[Database], edb_id: int) -> int:
    record = find_by_id(databases, edb_id)
    if record is None:
        print(f"{edb_id} does not exist. Please double check that this is the correct id.")
        return 1

    path = str(record.full_path)
    print(f"  Exploit: {record.title}")
    print(f"      URL: {record.www_url}")
    print(f"     Path: {path}")
    if record.full_path.is_file():
        size = record.full_path.stat().st_size
        print(f"File Size: {size} bytes")
    if copy_to_clipboard(path):
        print(f"\nCopied EDB-ID #{record.edb_id}'s path to the clipboard.")
    return 0


def mirror(databases: Sequence[Database], edb_id: int, dest_dir: Optional[Path] = None) -> int:
    record = find_by_id(databases, edb_id)
    if record is None:
        print(f"{edb_id} does not exist. Please double check that this is the correct id.")
        return 1

    src = record.full_path
    if not src.is_file():
        print(f"File not found on disk: {src}")
        return 1

    dest_dir = dest_dir or Path.cwd()
    dest = dest_dir / src.name
    shutil.copy2(src, dest)
    print(f"Copied to: {dest}")
    return 0


def examine(databases: Sequence[Database], edb_id: int) -> int:
    record = find_by_id(databases, edb_id)
    if record is None:
        print(f"{edb_id} does not exist. Please double check that this is the correct id.")
        return 1

    path = record.full_path
    print(f"[EDBID]: {record.edb_id}")
    print(f"[Exploit]: {record.title}")
    print(f"[Path]: {path}")
    print(f"[URL]: {record.www_url}")
    print(f"[Date]: {record.date}")
    print(f"[Author]: {record.author}")
    print(f"[Type]: {record.type}")
    print(f"[Platform]: {record.platform}")
    print(f"[Port]: {record.port}")
    if record.codes:
        print(f"[Codes]: {record.codes}")

    if not path.is_file():
        print(f"[!] File missing on disk: {path}")
        return 1

    if path.suffix.lower() == ".pdf":
        webbrowser.open(path.as_uri())
        return 0

    if sys.platform == "win32":
        # notepad for text; startfile for others
        try:
            if path.suffix.lower() in {".txt", ".py", ".rb", ".c", ".cpp", ".sh", ".pl", ".md", ".html"}:
                subprocess.Popen(["notepad", str(path)])
            else:
                os.startfile(str(path))  # type: ignore[attr-defined]
        except OSError as exc:
            print(f"[!] Could not open file: {exc}")
            return 1
    else:
        pager = os.environ.get("PAGER", "less")
        try:
            subprocess.call([pager, str(path)])
        except OSError:
            subprocess.call(["more", str(path)])
    return 0


def _git_default_branch(repo: Path, git: str) -> str:
    try:
        result = subprocess.run(
            [git, "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        branch = (result.stdout or "").strip()
        if branch and branch != "HEAD":
            return branch
    except OSError:
        pass
    # Prefer main, fall back to master
    for candidate in ("main", "master"):
        probe = subprocess.run(
            [git, "-C", str(repo), "show-ref", "--verify", f"refs/remotes/origin/{candidate}"],
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            return candidate
    return "main"


def _is_windows_git_stub(path: str) -> bool:
    lowered = path.replace("/", "\\").lower()
    return "\\windows\\system32\\" in lowered or "\\windowsapps\\" in lowered


def _find_git() -> Optional[str]:
    """git on PATH, or Git for Windows in its default install directory."""
    found = shutil.which("git")
    if found and not _is_windows_git_stub(found):
        return found
    if sys.platform == "win32":
        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            Path(program_files) / "Git" / "cmd" / "git.exe",
            Path(program_files_x86) / "Git" / "cmd" / "git.exe",
        ]
        if local:
            candidates.append(Path(local) / "Programs" / "Git" / "cmd" / "git.exe")
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    return None


def _is_git_checkout(path: Path) -> bool:
    return (path / ".git").exists()


def _nonempty_dir(path: Path) -> bool:
    if not path.is_dir():
        return False
    return any(path.iterdir())


def _download(url: str, dest: Path) -> None:
    print(f"[i] Downloading {url}")
    with urllib.request.urlopen(url) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)


def _can_replace_snapshot(dest: Path, marker: str) -> bool:
    """A snapshot may be replaced only when dest is empty or already that snapshot.

    Git checkouts are never replaced. Callers download into a temp dir first so a
    failed clone or a bad zip does not delete dest.
    """
    if _is_git_checkout(dest):
        return False
    if not dest.exists():
        return True
    if not _nonempty_dir(dest):
        return True
    return (dest / marker).is_file()


def _sibling_path(dest: Path, tag: str) -> Path:
    """A path next to dest that does not exist yet."""
    parent = dest.parent
    base = dest.name + tag
    candidate = parent / base
    if not candidate.exists():
        return candidate
    for index in range(1000):
        candidate = parent / f"{base}-{index}"
        if not candidate.exists():
            return candidate
    raise RuntimeError(f"No free path next to {dest}")


def _is_tagged_name(child_name: str, dest_name: str, tag: str) -> bool:
    """Match our sibling tags even when Windows kept a different path casing.

    After a swap moves the live folder aside, the RC path no longer exists, so
    resolve() keeps the configured spelling. The backup was named from the
    on-disk spelling. Those strings differ only by case.
    """
    folded = child_name.casefold()
    prefix = (dest_name + tag).casefold()
    return folded == prefix or folded.startswith(prefix + "-")


def _owned_siblings(dest: Path, tag: str) -> List[Path]:
    parent = dest.parent
    if not parent.is_dir():
        return []
    found: List[Path] = []
    for child in parent.iterdir():
        if not child.is_dir():
            continue
        try:
            if child.resolve() == dest.resolve():
                continue
        except OSError:
            pass
        if _is_tagged_name(child.name, dest.name, tag):
            found.append(child)
    return found


def _restore_interrupted_swap(dest: Path, marker: str) -> None:
    """Put a live tree back if a previous swap left it in a backup sibling.

    The configured path is never deleted here. A partial directory is renamed
    aside, and the backup is renamed back onto dest.
    """
    if _is_git_checkout(dest):
        return
    backups = _owned_siblings(dest, ".searchsploit-bak")
    staged = _owned_siblings(dest, ".searchsploit-new")
    if dest.is_dir() and (dest / marker).is_file():
        for leftover in backups + staged:
            shutil.rmtree(leftover, ignore_errors=True)
        return
    for backup in backups:
        if not (backup / marker).is_file():
            continue
        if dest.exists():
            dest.rename(_sibling_path(dest, ".searchsploit-partial"))
        if not dest.exists():
            backup.rename(dest)
            print(f"[i] Restored {dest} from an interrupted update.")
        for leftover in staged:
            shutil.rmtree(leftover, ignore_errors=True)
        return


def _swap_into_dest(extracted: Path, dest: Path, marker: str = "") -> None:
    """Replace dest with extracted without dropping the live tree on failure.

    The new tree is staged beside dest and checked before dest is renamed.
    Promoting the stage is a same-directory rename. If that rename fails, or
    the process is interrupted, the previous tree is renamed back. dest is
    never removed with rmtree.
    """
    if _is_git_checkout(dest):
        raise RuntimeError(f"Refusing to replace git checkout: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)

    staging = _sibling_path(dest, ".searchsploit-new")
    try:
        shutil.move(str(extracted), str(staging))
    except BaseException:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise
    if marker and not (staging / marker).is_file():
        shutil.rmtree(staging, ignore_errors=True)
        raise RuntimeError(f"Staged tree is missing {marker}")

    if not dest.exists():
        try:
            staging.rename(dest)
        except BaseException:
            if not dest.exists() and staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
            raise
        return

    backup = _sibling_path(dest, ".searchsploit-bak")
    moved_aside = False
    try:
        dest.rename(backup)
        moved_aside = True
        staging.rename(dest)
    except BaseException:
        if moved_aside and not dest.exists() and backup.exists():
            try:
                backup.rename(dest)
            except OSError as restore_exc:
                raise RuntimeError(
                    f"Could not restore {dest} from {backup}: {restore_exc}"
                ) from restore_exc
        if staging.exists() and staging != dest:
            shutil.rmtree(staging, ignore_errors=True)
        raise
    shutil.rmtree(backup, ignore_errors=True)


def _download_and_extract(urls: Sequence[str], marker: str) -> Tuple[Path, Path]:
    """Download the first archive that contains marker. Return (temp_dir, root).

    The temp dir is left for the caller to delete. On failure it is removed.
    The destination tree is not touched.
    """
    tmp = Path(tempfile.mkdtemp(prefix="searchsploit-zip-"))
    try:
        zip_path = tmp / "archive.zip"
        extract_dir = tmp / "extract"
        errors: List[str] = []
        for url in urls:
            try:
                if zip_path.exists():
                    zip_path.unlink()
                if extract_dir.exists():
                    shutil.rmtree(extract_dir)
                _download(url, zip_path)
                extract_dir.mkdir()
                with zipfile.ZipFile(zip_path) as zf:
                    zf.extractall(extract_dir)
                children = [p for p in extract_dir.iterdir() if p.is_dir()]
                if not children:
                    raise RuntimeError(f"Zip contained no directory: {zip_path}")
                extracted = children[0]
                if marker and not (extracted / marker).is_file():
                    raise RuntimeError(f"Archive is missing {marker}")
                return tmp, extracted
            except Exception as exc:  # noqa: BLE001 - try the next mirror
                errors.append(f"{url}: {exc}")
                print(f"[!] Download failed: {url} ({exc})")
        raise RuntimeError("; ".join(errors) or "no archive URLs configured")
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _clone_into(git: str, url: str, dest: Path, marker: str) -> bool:
    """Clone into a temp directory and swap onto dest only after the marker exists."""
    tmp = Path(tempfile.mkdtemp(prefix="searchsploit-clone-"))
    try:
        clone_dest = tmp / "repo"
        try:
            result = subprocess.run(
                [git, "clone", "--depth", "1", url, str(clone_dest)],
                check=False,
            )
        except OSError as exc:
            print(f"[!] Could not run git: {exc}")
            return False
        if result.returncode != 0:
            return False
        if marker and not (clone_dest / marker).is_file():
            print(f"[!] Clone finished but {marker} is missing.")
            return False
        if not _can_replace_snapshot(dest, marker):
            print(f"[!] Refusing to replace {dest} with the cloned tree.")
            return False
        _swap_into_dest(clone_dest, dest, marker)
        return True
    except Exception as exc:  # noqa: BLE001 - caller falls back to zip
        print(f"[!] Clone could not be installed: {exc}")
        return False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _snapshot_spec(database: Database) -> Tuple[Sequence[str], str, str]:
    """Zip URLs, marker file, and git URL for this RC entry."""
    if config.is_papers(database):
        return PAPERS_ZIPS, "files_papers.csv", database.git or PAPERS_GIT
    marker = database.files or "files_exploits.csv"
    return EXPLOITDB_ZIPS, marker, database.git or EXPLOITDB_GIT


def install_snapshot(
    dest: Path,
    urls: Sequence[str],
    marker: str,
    *,
    git_url: str = "",
    prefer_git: bool = True,
    force: bool = False,
    label: str = "database",
) -> int:
    """Install one Exploit-DB-style tree without deleting unrelated folders.

    An existing git checkout is left alone. A non-empty folder that does not
    already contain ``marker`` is left alone. Archives are validated in a temp
    directory before dest is replaced.
    """
    dest = Path(dest)
    _restore_interrupted_swap(dest, marker)
    marker_path = dest / marker
    if marker_path.is_file() and not force:
        print(f"[i] {label} already present: {dest}")
        return 0

    if _is_git_checkout(dest):
        print(f"[!] {dest} is a git checkout. Leaving it unchanged.")
        print("    Update it with git (searchsploit -u once git is installed).")
        return 1

    if _nonempty_dir(dest) and not marker_path.is_file():
        print(f"[!] Refusing to overwrite non-empty path: {dest}")
        print(f"    {marker} is not there, so this does not look like a {label} snapshot.")
        return 1

    git = _find_git() if prefer_git else None
    if git and git_url:
        print(f"[i] Cloning {label} (depth 1) into {dest}")
        if _clone_into(git, git_url, dest, marker):
            print("[i] Clone complete.")
            return 0
        print("[!] git clone failed; falling back to zip download.")

    print(f"[i] Downloading {label} zip into {dest} (git not required)")
    if label == "Exploit-DB":
        print("    This can take a while and use several GB of disk.")

    tmp: Optional[Path] = None
    try:
        tmp, extracted = _download_and_extract(urls, marker)
        if not _can_replace_snapshot(dest, marker):
            raise RuntimeError(f"Refusing to replace {dest}")
        _swap_into_dest(extracted, dest, marker)
    except Exception as exc:  # noqa: BLE001 - surface download errors to user
        print(f"[!] Failed to download/extract {label}: {exc}")
        return 1
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)

    if not marker_path.is_file():
        print(f"[!] Download finished but {marker_path} is missing.")
        return 1
    print(f"[i] {label} install complete.")
    return 0


def install_exploitdb(
    dest: Path,
    *,
    prefer_git: bool = True,
    force: bool = False,
) -> int:
    """Install Exploit-DB under dest via git clone (if available) or GitLab zip."""
    return install_snapshot(
        dest,
        EXPLOITDB_ZIPS,
        "files_exploits.csv",
        git_url=EXPLOITDB_GIT,
        prefer_git=prefer_git,
        force=force,
        label="Exploit-DB",
    )


def setup_databases(
    exploitdb_path: Optional[Path] = None,
    *,
    papers_path: Optional[Path] = None,
    force: bool = False,
) -> int:
    """One-shot setup: fetch Exploit-DB + write .searchsploit_rc (git optional)."""
    edb = Path(exploitdb_path or (Path("C:/exploitdb") if sys.platform == "win32" else Path.home() / "exploitdb"))
    papers = Path(
        papers_path
        or (Path("C:/exploitdb-papers") if sys.platform == "win32" else Path.home() / "exploitdb-papers")
    )
    code = install_exploitdb(edb, force=force)
    if code != 0:
        return code

    rc = config.write_rc(edb, papers)
    print(f"[i] Wrote RC: {rc}")
    if getattr(sys, "frozen", False):
        sidecar = Path(sys.executable).resolve().parent / ".searchsploit_rc"
        config.write_rc(edb, papers, dest=sidecar)
        print(f"[i] Wrote portable sidecar RC: {sidecar}")
    print("[i] Setup done. Try: searchsploit afd windows local")
    return 0


def update_databases(databases: Sequence[Database]) -> int:
    seen_paths = set()
    status = 0
    git = _find_git()

    for database in databases:
        root = database.path
        try:
            key = str(root.resolve())
        except OSError:
            key = str(root)
        if key in seen_paths:
            continue
        seen_paths.add(key)

        print(f"[i] Path: {root}")

        if _is_git_checkout(root):
            if not git:
                print(f"[!] {database.name} at {root} is a git checkout, but git was not found.")
                print("    Leaving the folder unchanged. Install Git for Windows and re-run searchsploit -u.")
                status = 1
                continue
            print(f"[i] Git Pulling: {database.name} ~ {root}")
            try:
                branch = _git_default_branch(root, git)
                result = subprocess.run(
                    [git, "-C", str(root), "pull", "-v", "origin", branch],
                    check=False,
                )
            except OSError as exc:
                print(f"[!] git pull failed: {exc}")
                status = 1
                continue
            if result.returncode != 0:
                status = result.returncode
            else:
                print("[i] Git Pull Complete")
            continue

        # Zip-installed trees (no .git): refresh that tree's own archive.
        # Papers must not be replaced with the exploits zip.
        urls, marker, git_url = _snapshot_spec(database)
        print(f"[i] Not a git checkout — re-downloading {database.name} via zip")
        code = install_snapshot(
            root,
            urls,
            marker,
            git_url=git_url,
            prefer_git=False,
            force=True,
            label=database.name,
        )
        if code != 0:
            status = code
    return status


def parse_nmap_xml(content: str) -> List[Tuple[str, str, List[str]]]:
    """Return list of (addr, hostname, terms) from nmap XML."""
    root = ET.fromstring(content)
    hosts_out: List[Tuple[str, str, List[str]]] = []
    for host in root.findall("host"):
        addr_el = host.find("address")
        if addr_el is None:
            continue
        addr = addr_el.attrib.get("addr", "")
        hostname = ""
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.attrib.get("name", "")
        terms: List[str] = []
        for service in host.findall("ports/port/service"):
            for key in ("name", "product", "version"):
                if key in service.attrib and service.attrib[key]:
                    terms.append(service.attrib[key])
        hosts_out.append((addr, hostname, terms))
    return hosts_out


def parse_nmap_grepable(content: str) -> List[Tuple[str, str, List[str]]]:
    """Return list of (addr, hostname, terms) from nmap -oG output."""
    if "Host: " not in content:
        return []
    hosts_out: List[Tuple[str, str, List[str]]] = []
    for line in content.splitlines():
        if "Host: " not in line or "Ports: " not in line:
            continue
        parts = line.split("\t")
        if not parts:
            continue
        host_part = parts[0][6:].split(" ", 1)
        addr = host_part[0]
        hostname = ""
        if len(host_part) > 1:
            hostname = host_part[1].strip("()")
        terms: List[str] = []
        ports_field = None
        for part in parts:
            if part.startswith("Ports: "):
                ports_field = part[7:]
                break
        if ports_field:
            for service in ports_field.split(", "):
                # port/state/proto/owner/service/sunrpc/... — take name-ish tokens
                chunks = service.replace("/", " ").split()
                if len(chunks) >= 5:
                    # typical: 80 open tcp http Apache httpd 2.4
                    terms.extend(chunks[4:])
        hosts_out.append((addr, hostname, terms))
    return hosts_out


def load_nmap_hosts(source) -> Optional[List[Tuple[str, str, List[str]]]]:
    """Load hosts/terms from a path, file object, or stdin-like content."""
    if hasattr(source, "read"):
        content = source.read()
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")
    else:
        path = Path(str(source))
        if not path.is_file():
            return None
        content = path.read_text(encoding="utf-8", errors="replace")

    content = content.strip()
    if not content:
        return None

    if content.startswith("<?xml"):
        try:
            return parse_nmap_xml(content)
        except ET.ParseError:
            return None

    grep = parse_nmap_grepable(content)
    return grep or None
