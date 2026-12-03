#!/usr/bin/env bash
# build.sh — builds RefReader.dll, the reference reader for Loupe's .NET
# metadata reader: the same facts read by System.Reflection.Metadata, one
# JSON line per assembly (`dotnet RefReader.dll <file>... | @list.txt`).
#
# Needs the .NET 8 runtime plus, from NuGet, the Roslyn compiler
# (microsoft.net.compilers.toolset 4.11.0) and the .NET 8 reference pack
# (microsoft.netcore.app.ref 8.0.11) unpacked under $DOTNET/pkgs; no SDK.
#   DOTNET=~/tools/dotnet bash build.sh [outdir]
set -euo pipefail
D="${DOTNET:-$HOME/tools/dotnet}"
OUT="${1:-$(pwd)}"
SRC="$(cd "$(dirname "$0")" && pwd)"
REF="$D/pkgs/microsoft.netcore.app.ref/ref/net8.0"
"$D/dotnet" "$D/pkgs/microsoft.net.compilers.toolset/tasks/netcore/bincore/csc.dll" -nologo -deterministic -noconfig -nostdlib -optimize \
  $(for f in "$REF"/*.dll; do printf -- '-r:%s ' "$f"; done) -langversion:latest -nullable:disable \
  -out:"$OUT/RefReader.dll" "$SRC/RefReader.cs"
echo '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}' > "$OUT/RefReader.runtimeconfig.json"
