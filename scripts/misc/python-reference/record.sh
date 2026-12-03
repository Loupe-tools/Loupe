#!/bin/bash
# record.sh — tests/fixtures/python-reference.json: what CPython (dump.py,
# run by python3.14, the version the examples are compiled with) reads from
# every .pyc inside the Python examples, by member path. The unit test
# (tests/unit/python-marshal.test.js) holds Loupe's reader to it.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
PY="${PYTHON:-python3.14}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
for f in examples/pe/pyinstaller-lure.exe examples/elf/pyinstaller-encrypted; do
  n="$(basename "$f")"
  node "$HERE/extract.js" "$REPO/$f" "$TMP/$n" >/dev/null
  "$PY" "$HERE/dump.py" "$TMP/$n/members" | sed "s#^{\"path\": \"#{\"example\": \"$f\", \"path\": \"#" >> "$TMP/all.jsonl"
done
mkdir -p "$TMP/pyc/members"
cp "$REPO/examples/python/stage-loader.pyc" "$TMP/pyc/members/"
"$PY" "$HERE/dump.py" "$TMP/pyc/members" | sed 's#^{"path": "#{"example": "examples/python/stage-loader.pyc", "path": "#' >> "$TMP/all.jsonl"
node -e '
const fs = require("fs");
const out = {};
for (const l of fs.readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean)) {
  const r = JSON.parse(l);
  if (r.error) throw new Error(r.example + " " + r.path + ": " + r.error);
  (out[r.example] = out[r.example] || {})[r.path] = { version: r.version, codes: r.codes };
}
fs.writeFileSync(process.argv[2], JSON.stringify(out) + "\n");
' "$TMP/all.jsonl" "$REPO/tests/fixtures/python-reference.json"
echo "wrote tests/fixtures/python-reference.json"
