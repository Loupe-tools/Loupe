#!/usr/bin/env bash
# generate_nsis_vectors.sh — builds the NSIS installers the NSIS reader's
# tests read (src/renderers/nsis-installer.js, tests/unit/nsis-installer.test.js),
# with makensis, from the repository's own text files.
#
#   tests/fixtures/nsis/<name>.payload   an installer from its firstheader to
#       its end (the stub is cut off: the tests put the payload after a
#       program of their own, where the stub would be), one for each
#       combination that changes the layout: zlib, bzip2 and LZMA; solid
#       and not; Unicode and ANSI strings; a 64-bit target; stored (no
#       compression). Each writes the same files and an uninstaller.
#   tests/fixtures/nsis/vectors.json     what went in: each file's path,
#       size and SHA-256, and the stub's length each payload was cut from.
#   examples/windows-installers/nsis-plugin-calls.exe   an installer whose
#       script makes System::Call calls with their parameter strings and
#       reads a data file of pseudo-random bytes it carries. Inert: it
#       asks VirtualAlloc for 0 bytes, which gives nothing, and skips the
#       CallWindowProc call when it gets nothing, so the call never runs;
#       it writes an uninstaller beside the data file and deletes the file.
#
# Needs makensis 3 (MAKENSIS, and NSISDIR when it is not installed).
#   bash scripts/misc/generate_nsis_vectors.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
MAKENSIS="${MAKENSIS:-makensis}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
OUT="$REPO/tests/fixtures/nsis"
mkdir -p "$OUT"
cd "$WORK"

# The files the installers write: text files of the repository, and a
# folder of them (File /r).
mkdir -p in/docs/more
cp "$REPO/examples/windows-installers/example.manifest" in/example.manifest
cp "$REPO/examples/windows-installers/example.appinstaller" in/docs/example.appinstaller
head -c 1500 "$REPO/LICENSE" > in/docs/more/license-head.txt
: > in/empty.txt

script() {   # name unicode compressor solid target
  local name="$1" uni="$2" comp="$3" solid="$4" target="$5"
  {
    echo "Unicode $uni"
    [ "$target" = amd64 ] && echo "Target amd64-unicode"
    if [ "$comp" = stored ]; then echo "SetCompress off"; else echo "SetCompressor $solid $comp"; fi
    cat <<'NSI'
Name "Loupe vector"
RequestExecutionLevel user
SilentInstall silent
InstallDir "$TEMP\loupe-vector"
Section "Main"
  SetOutPath $INSTDIR
  File in\example.manifest
  File in\empty.txt
  File /r in\docs
  SetOutPath "$INSTDIR\copy"
  File /oname=renamed.manifest in\example.manifest
  ExecWait '"$INSTDIR\example.manifest" /quiet' $0
  WriteRegStr HKCU "Software\Loupe vector" "Path" "$INSTDIR"
  WriteRegBin HKCU "Software\Loupe vector" "Bytes" 4C6F757065
  WriteUninstaller "$INSTDIR\uninst.exe"
SectionEnd
Section "Uninstall"
  Delete "$INSTDIR\example.manifest"
  RMDir /r "$INSTDIR"
SectionEnd
NSI
    echo "OutFile \"$name.exe\""
  } > "$name.nsi"
  SOURCE_DATE_EPOCH=1764850000 "$MAKENSIS" -V1 "$name.nsi"
}

: > list.txt
for comp in zlib bzip2 lzma; do
  for solid in "" /SOLID; do
    for uni in true false; do
      name="$comp$([ -n "$solid" ] && echo -solid)-$([ $uni = true ] && echo unicode || echo ansi)"
      script "$name" "$uni" "$comp" "$solid" x86
      echo "$name" >> list.txt
    done
  done
done
script lzma-solid-amd64 true lzma /SOLID amd64; echo lzma-solid-amd64 >> list.txt
script stored-ansi false stored "" x86; echo stored-ansi >> list.txt

python3 - "$OUT" <<'EOF'
import hashlib, json, os, struct, sys
out = sys.argv[1]
def fh_of(b):
    for p in range(0, len(b) - 28, 512):
        if b[p + 4:p + 20] == struct.pack('<I', 0xDEADBEEF) + b'NullsoftInst':
            return p
    raise SystemExit('no firstheader')
vectors = {}
for name in open('list.txt').read().split():
    b = open(name + '.exe', 'rb').read()
    p = fh_of(b)
    with open(os.path.join(out, name + '.payload'), 'wb') as f:
        f.write(b[p:])
    os.chmod(os.path.join(out, name + '.payload'), 0o600)
    vectors[name] = {'stub': p}
def item(path, src):
    d = open(src, 'rb').read()
    return {'path': path, 'size': len(d), 'sha256': hashlib.sha256(d).hexdigest()}
files = [
    item('$INSTDIR/example.manifest', 'in/example.manifest'),
    item('$INSTDIR/empty.txt', 'in/empty.txt'),
    item('$INSTDIR/docs/example.appinstaller', 'in/docs/example.appinstaller'),
    item('$INSTDIR/docs/more/license-head.txt', 'in/docs/more/license-head.txt'),
    item('$INSTDIR/copy/renamed.manifest', 'in/example.manifest'),
]
with open(os.path.join(out, 'vectors.json'), 'w') as f:
    json.dump({'files': files, 'registry': {'path': '[registry data]/HKCU/Software/Loupe vector/Bytes', 'hex': '4c6f757065'}, 'payloads': vectors}, f, indent=1, sort_keys=True)
    f.write('\n')
os.chmod(os.path.join(out, 'vectors.json'), 0o600)
EOF

# ── The plug-in calls example ───────────────────────────────────────────────
python3 - <<'EOF'
import hashlib
# 4 KiB of pseudo-random bytes: a SHA-256 chain, so the file is the same
# on every run.
out, h = b'', b'loupe nsis fixture'
while len(out) < 4096:
    h = hashlib.sha256(h).digest()
    out += h
open('in/data.bin', 'wb').write(out[:4096])
EOF
cat > plugin.nsi <<'NSI'
Unicode true
SetCompressor /SOLID lzma
Name "Loupe fixture"
OutFile "nsis-plugin-calls.exe"
RequestExecutionLevel user
SilentInstall silent
Section
  SetOutPath "$TEMP\loupe-fixture"
  File in\data.bin
  FileOpen $0 "$TEMP\loupe-fixture\data.bin" r
  FileReadByte $0 $1
  FileClose $0
  ; Asks for 0 bytes: VirtualAlloc gives nothing, so the call below is skipped.
  System::Call "kernel32::VirtualAlloc(p 0, i 0, i 0x3000, i 0x40) p .r2"
  IntCmp $2 0 done
  System::Call "user32::CallWindowProcW(p r2, p 0, i 0, i 0, i 0)"
done:
  Delete "$TEMP\loupe-fixture\data.bin"
  WriteUninstaller "$TEMP\loupe-fixture\uninst.exe"
SectionEnd
Section "Uninstall"
  Delete "$TEMP\loupe-fixture\uninst.exe"
  RMDir "$TEMP\loupe-fixture"
SectionEnd
NSI
SOURCE_DATE_EPOCH=1764850000 "$MAKENSIS" -V1 plugin.nsi
cp nsis-plugin-calls.exe "$REPO/examples/windows-installers/nsis-plugin-calls.exe"
chmod 600 "$REPO/examples/windows-installers/nsis-plugin-calls.exe"
ls -l "$OUT" "$REPO/examples/windows-installers/nsis-plugin-calls.exe"
