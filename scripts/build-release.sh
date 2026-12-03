#!/usr/bin/env bash
# Build release archives with SHA256SUMS.
# Usage: scripts/build-release.sh VERSION [OUTDIR]   (e.g. 0.2.0-beta.1; OUTDIR defaults to dist/<VERSION>)
set -euo pipefail
v=${1:?usage: $0 VERSION [OUTDIR]}
cd "$(dirname "$0")/.."
root=$(pwd)
dist=$(mkdir -p "${2:-dist/$v}" && cd "${2:-dist/$v}" && pwd)
[ -z "$(ls -A "$dist")" ] || { echo "$dist is not empty" >&2; exit 1; }
cd "$root"
for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  os=${t%/*}; arch=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe
  name=pqcgate-$v-$os-$arch; out=$dist/$name; mkdir -p "$out"
  for c in pqcgate pqcadv; do
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.version=$v" -o "$out/$c$ext" ./cmd/$c
  done
  cp README.md LICENSE CHANGELOG.md "$out/"
  cp -r deploy "$out/"
  if [ "$os" = windows ]; then
    (cd "$dist" && { command -v zip >/dev/null && zip -qr "$name.zip" "$name" || powershell -NoProfile -Command "Compress-Archive -Path '$name' -DestinationPath '$name.zip'"; })
  else
    tar -C "$dist" -czf "$dist/$name.tar.gz" "$name"
  fi
done
(cd "$dist" && sha256sum ./*.tar.gz ./*.zip | sed 's# \./# #' > SHA256SUMS && cat SHA256SUMS)
