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
    # Python's zipfile writes "/" separators everywhere (PowerShell 5.1's Compress-Archive doesn't).
    py=$(command -v python3 || command -v python)
    (cd "$dist" && "$py" -c 'import os,sys,zipfile
n=sys.argv[1]
with zipfile.ZipFile(n+".zip","w",zipfile.ZIP_DEFLATED) as z:
    for r,ds,fs in os.walk(n):
        ds.sort()
        for f in sorted(fs):
            p=os.path.join(r,f); z.write(p,p.replace(os.sep,"/"))' "$name")
  else
    # Set modes and owner explicitly: a build on Windows has no exec bits to carry over.
    t=(--owner=0 --group=0 --numeric-owner)
    tar -C "$dist" "${t[@]}" --mode='u=rwX,go=rX' --exclude="$name/pqcgate" --exclude="$name/pqcadv" -cf "$dist/$name.tar" "$name"
    tar -C "$dist" "${t[@]}" --mode=0755 -rf "$dist/$name.tar" "$name/pqcgate" "$name/pqcadv"
    gzip -n9 "$dist/$name.tar"
  fi
done
# Standard "HASH  NAME" lines (sha256sum on Windows would print "HASH *./NAME").
(cd "$dist" && for f in *.tar.gz *.zip; do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done > SHA256SUMS && cat SHA256SUMS)
