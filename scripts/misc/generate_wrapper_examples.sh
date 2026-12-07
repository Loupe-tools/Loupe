#!/usr/bin/env bash
# generate_wrapper_examples.sh — builds the inert wrapper fixtures (which
# wrapper a program is: src/exe-wrappers.js).
#
#   examples/windows-installers/nsis-lzma-solid.exe   an NSIS 3 installer,
#       solid LZMA, silent, that writes one text file into the temporary
#       folder: built by makensis from the script below.
#   examples/elf/appimage-shaped.AppImage   an ELF that returns at once,
#       marked as a type 2 AppImage in its identification bytes, with a
#       squashfs (gzip) holding one text file where the ELF ends: the
#       layout an AppImage runtime reads, not the runtime itself.
#
# Nothing in them does anything: the installer copies a text file, the ELF
# returns 0.
#
# Needs makensis (NSIS 3; MAKENSIS and NSISDIR when it is not installed),
# gcc and mksquashfs.
#   bash scripts/misc/generate_wrapper_examples.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
MAKENSIS="${MAKENSIS:-makensis}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

cat > readme.txt <<'EOF'
Inert test file for Loupe's wrapper identification. It installs nothing of
consequence: one text file into the temporary folder.
EOF

# ── NSIS ────────────────────────────────────────────────────────────────────
cat > fixture.nsi <<'EOF'
Name "Loupe fixture"
OutFile "nsis-lzma-solid.exe"
RequestExecutionLevel user
SetCompressor /SOLID lzma
SilentInstall silent
Section
SetOutPath $TEMP
File "readme.txt"
SectionEnd
EOF
SOURCE_DATE_EPOCH=1764850000 "$MAKENSIS" -V2 fixture.nsi
cp nsis-lzma-solid.exe "$REPO/examples/windows-installers/nsis-lzma-solid.exe"

# ── AppImage-shaped ELF ─────────────────────────────────────────────────────
printf 'int main(void){return 0;}\n' > t.c
gcc -Os -s -o t t.c
mkdir sq && cp readme.txt sq/
mksquashfs sq sq.img -comp gzip -all-root -mkfs-time 1764850000 -all-time 1764850000 -no-xattrs -quiet
python3 - <<'EOF'
import struct
b = bytearray(open('t', 'rb').read())
b[8:11] = b'AI\x02'                       # e_ident padding: AppImage type 2
shoff = struct.unpack_from('<Q', b, 40)[0]
shnum, shent = struct.unpack_from('<H', b, 60)[0], struct.unpack_from('<H', b, 58)[0]
end = max(len(b), shoff + shnum * shent)  # where the runtime reads the squashfs
b = bytes(b[:end]).ljust(end, b'\0')
open('appimage-shaped.AppImage', 'wb').write(b + open('sq.img', 'rb').read())
EOF
cp appimage-shaped.AppImage "$REPO/examples/elf/appimage-shaped.AppImage"
echo "built examples/windows-installers/nsis-lzma-solid.exe and examples/elf/appimage-shaped.AppImage"
