#!/usr/bin/env bash
# Smoke-test the Exploit-DB zip URLs used by install.ps1 (no Windows required).
set -euo pipefail

URLS=(
  "https://gitlab.com/api/v4/projects/exploit-database%2Fexploitdb/repository/archive.zip?sha=main"
  "https://gitlab.com/exploit-database/exploitdb/-/archive/main/exploitdb-main.zip"
)

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

ok=0
for url in "${URLS[@]}"; do
  echo "==> GET $url"
  out="$tmpdir/repo.zip"
  rm -f "$out"
  if ! curl -L --fail --retry 2 --connect-timeout 30 -o "$out" "$url"; then
    echo "FAIL download: $url" >&2
    continue
  fi
  size=$(wc -c <"$out")
  echo "    size=$size"
  if ! python3 - "$out" <<'PY'
import sys, zipfile
p = sys.argv[1]
assert zipfile.is_zipfile(p), "not a zip"
with zipfile.ZipFile(p) as z:
    names = z.namelist()
    assert any(n.endswith("files_exploits.csv") for n in names), "missing files_exploits.csv"
print("    zip ok; entries", len(names))
PY
  then
    echo "FAIL validate: $url" >&2
    continue
  fi
  ok=1
  break
done

if [[ "$ok" -ne 1 ]]; then
  echo "All download URLs failed" >&2
  exit 1
fi
echo "verify_db_download.sh OK"
