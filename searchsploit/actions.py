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
EXPLOITDB_ZIP = (
    "https://gitlab.com/exploit-database/exploitdb/-/archive/main/exploitdb-main.zip"
)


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


def _git_default_branch(repo: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"],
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
            ["git", "-C", str(repo), "show-ref", "--verify", f"refs/remotes/origin/{candidate}"],
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            return candidate
    return "main"


def _download(url: str, dest: Path) -> None:
    print(f"[i] Downloading {url}")
    with urllib.request.urlopen(url) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)


def _extract_zip_root(zip_path: Path, dest: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="searchsploit-db-") as tmp:
        tmp_path = Path(tmp)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(tmp_path)
        children = [p for p in tmp_path.iterdir() if p.is_dir()]
        if not children:
            raise RuntimeError(f"Zip contained no directory: {zip_path}")
        extracted = children[0]
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(extracted), str(dest))


def install_exploitdb(
    dest: Path,
    *,
    prefer_git: bool = True,
    force: bool = False,
) -> int:
    """Install Exploit-DB under dest via git clone (if available) or GitLab zip."""
    csv_path = dest / "files_exploits.csv"
    if csv_path.is_file() and not force:
        print(f"[i] Exploit-DB already present: {dest}")
        return 0

    git = shutil.which("git") if prefer_git else None
    if git:
        print(f"[i] Cloning Exploit-DB (depth 1) into {dest}")
        if dest.exists() and force:
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            [git, "clone", "--depth", "1", EXPLOITDB_GIT, str(dest)],
            check=False,
        )
        if result.returncode != 0:
            print("[!] git clone failed; falling back to zip download.")
        elif csv_path.is_file():
            print("[i] Clone complete.")
            return 0

    print(f"[i] Downloading Exploit-DB zip into {dest} (git not required)")
    print("    This can take a while and use several GB of disk.")
    with tempfile.TemporaryDirectory(prefix="searchsploit-zip-") as tmp:
        zip_path = Path(tmp) / "exploitdb.zip"
        try:
            _download(EXPLOITDB_ZIP, zip_path)
            _extract_zip_root(zip_path, dest)
        except Exception as exc:  # noqa: BLE001 - surface download errors to user
            print(f"[!] Failed to download/extract Exploit-DB: {exc}")
            return 1

    if not csv_path.is_file():
        print(f"[!] Download finished but {csv_path} is missing.")
        return 1
    print("[i] Exploit-DB install complete.")
    return 0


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
    git = shutil.which("git")

    for database in databases:
        root = database.path
        key = str(root.resolve())
        if key in seen_paths:
            continue
        seen_paths.add(key)

        print(f"[i] Path: {root}")

        if (root / ".git").exists() and git:
            print(f"[i] Git Pulling: {database.name} ~ {root}")
            branch = _git_default_branch(root)
            result = subprocess.run(
                [git, "-C", str(root), "pull", "-v", "origin", branch],
                check=False,
            )
            if result.returncode != 0:
                status = result.returncode
            else:
                print("[i] Git Pull Complete")
            continue

        # Zip-installed trees (no .git): re-download snapshot.
        print(f"[i] Not a git checkout — re-downloading {database.name} via zip")
        code = install_exploitdb(root, prefer_git=False, force=True)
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
