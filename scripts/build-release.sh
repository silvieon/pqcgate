#!/usr/bin/env bash
# Build the release: archives (with install.sh / install.ps1), .deb/.rpm/.apk
# packages, SHA256SUMS, and the Scoop manifest packaging/scoop/pqcgate.json.
# Usage: scripts/build-release.sh VERSION [OUTDIR]   (e.g. 0.2.0-beta.2; OUTDIR defaults to dist/<VERSION>)
set -euo pipefail
v=${1:?usage: $0 VERSION [OUTDIR]}
NFPM=${NFPM:-github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0}
cd "$(dirname "$0")/.."
root=$(pwd)
dist=$(mkdir -p "${2:-dist/$v}" && cd "${2:-dist/$v}" && pwd)
[ -z "$(ls -A "$dist")" ] || { echo "$dist is not empty" >&2; exit 1; }
winpath() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
py=$(command -v python3 || command -v python)
# nfpm needs a newer Go than the pinned release toolchain, so let it choose its own.
tools=$dist/.tools; GOTOOLCHAIN=auto GOBIN=$(winpath "$tools") go install "$NFPM"
nfpm=$tools/nfpm; [ -x "$nfpm.exe" ] && nfpm=$nfpm.exe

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
    cp packaging/install.ps1 "$out/"
    # Python's zipfile writes "/" separators everywhere (PowerShell 5.1's Compress-Archive doesn't).
    (cd "$dist" && "$py" -c 'import os,sys,zipfile
n=sys.argv[1]
with zipfile.ZipFile(n+".zip","w",zipfile.ZIP_DEFLATED) as z:
    for r,ds,fs in os.walk(n):
        ds.sort()
        for f in sorted(fs):
            p=os.path.join(r,f); z.write(p,p.replace(os.sep,"/"))' "$name")
  else
    cp packaging/install.sh "$out/"
    # Set modes and owner explicitly: a build on Windows has no exec bits to carry over.
    o=(--owner=0 --group=0 --numeric-owner)
    x=("$name/pqcgate" "$name/pqcadv" "$name/install.sh")
    tar -C "$dist" "${o[@]}" --mode='u=rwX,go=rX' "${x[@]/#/--exclude=}" -cf "$dist/$name.tar" "$name"
    tar -C "$dist" "${o[@]}" --mode=0755 -rf "$dist/$name.tar" "${x[@]}"
    gzip -n9 "$dist/$name.tar"

    # Packages. pqcadv (the attack tool) is deliberately left out of them.
    stage=$dist/stage-$arch; mkdir -p "$stage"
    cp "$out/pqcgate" "$stage/"
    sed 's#/usr/local/bin/pqcgate#/usr/bin/pqcgate#' deploy/pqcgate.service > "$stage/pqcgate.service"
    # nfpm doesn't expand variables in contents paths, so fill them in here.
    sed -e "s#\${STAGE}#$(winpath "$stage")#g" -e "s#\${GOARCH}#$arch#g" -e "s#\${VERSION}#$v#g" \
      packaging/nfpm.yaml > "$stage/nfpm.yaml"
    # Explicit file names: nfpm's default ones contain "~" (deb/rpm prerelease
    # versions), which GitHub silently renames on upload. The package metadata
    # keeps the proper version either way.
    case $arch in amd64) rarch=x86_64 ;; arm64) rarch=aarch64 ;; esac
    for p in deb rpm apk; do
      case $p in
        deb) f=pqcgate_${v}_$arch.deb ;;
        rpm) f=pqcgate-$v.$rarch.rpm ;;
        apk) f=pqcgate_${v}_$rarch.apk ;;
      esac
      "$nfpm" package -f "$(winpath "$stage/nfpm.yaml")" -p $p -t "$(winpath "$dist/$f")" >/dev/null
    done
  fi
done
rm -rf "$dist"/stage-* "$tools"

cd "$dist"
# Standard "HASH  NAME" lines (sha256sum on Windows would print "HASH *./NAME").
for f in *.tar.gz *.zip *.deb *.rpm *.apk; do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done > SHA256SUMS
cat SHA256SUMS

# Scoop manifest: scoop install https://raw.githubusercontent.com/silvieon/pqcgate/main/packaging/scoop/pqcgate.json
h() { grep " $1\$" SHA256SUMS | cut -d' ' -f1; }
mkdir -p "$root/packaging/scoop"
"$py" - "$v" "$(h pqcgate-$v-windows-amd64.zip)" "$(h pqcgate-$v-windows-arm64.zip)" > "$root/packaging/scoop/pqcgate.json" <<'EOF'
import json, sys
v, a64, arm = sys.argv[1:4]
base = f"https://github.com/silvieon/pqcgate/releases/download/v{v}/"
def arch(a, h):
    n = f"pqcgate-{v}-windows-{a}"
    return {"url": base + n + ".zip", "hash": h, "extract_dir": n}
print(json.dumps({
    "version": v,
    "description": "Gateway that refuses sessions not on a post-quantum (hybrid ML-KEM) channel",
    "homepage": "https://github.com/silvieon/pqcgate",
    "license": "Apache-2.0",
    "architecture": {"64bit": arch("amd64", a64), "arm64": arch("arm64", arm)},
    "bin": "pqcgate.exe",
    "notes": [
        "To run pqcgate as a Windows service, from an elevated shell:",
        "  pqcgate service install -c C:\\ProgramData\\pqcgate\\pqcgate.yaml",
        "Example config: $dir\\deploy\\pqcgate.example.yaml. Or use $dir\\install.ps1 for a full service install.",
    ],
}, indent=2))
EOF
echo "wrote packaging/scoop/pqcgate.json"
