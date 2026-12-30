#!/usr/bin/env bash
# Build the release: archives (with install.sh / install.ps1), .deb/.rpm/.apk
# packages (pqcgate, and the desktop app pqcgate-ui), SHA256SUMS, and the
# Scoop manifest OUTDIR/scoop/pqcgate.json.
# Usage: scripts/build-release.sh VERSION [OUTDIR]   (e.g. 0.2.0-beta.3; OUTDIR defaults to dist/<VERSION>)
#
# Optional environment:
#   TARGETS         os/arch list (default: linux/amd64 linux/arm64 windows/amd64 windows/arm64)
#   PQC_APK_KEY     RSA private key file; signs the .apk packages (nfpm)
#   PQC_GPG_KEY_ID  GPG key in the current keyring; signs the .rpm packages (rpmsign)
# Unsigned packages are built when these are unset. The release workflow sets both.
set -euo pipefail
v=${1:?usage: $0 VERSION [OUTDIR]}
NFPM=${NFPM:-github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0}
cd "$(dirname "$0")/.."
dist=$(mkdir -p "${2:-dist/$v}" && cd "${2:-dist/$v}" && pwd)
[ -z "$(ls -A "$dist")" ] || { echo "$dist is not empty" >&2; exit 1; }
winpath() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
py=$(command -v python3 || command -v python)
# nfpm needs a newer Go than the pinned release toolchain, so let it choose its own.
tools=$dist/.tools; GOTOOLCHAIN=auto GOBIN=$(winpath "$tools") go install "$NFPM"
nfpm=$tools/nfpm; [ -x "$nfpm.exe" ] && nfpm=$nfpm.exe

# Windows resources for pqcgate-ui (manifest, icon, version info), stamped
# with this version; go build picks up the .syso file for each arch.
go run ./internal/tools/winres -version "$v" -out cmd/pqcgate-ui >/dev/null

for t in ${TARGETS:-linux/amd64 linux/arm64 windows/amd64 windows/arm64}; do
  os=${t%/*}; arch=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe
  name=pqcgate-$v-$os-$arch; out=$dist/$name; mkdir -p "$out"
  for c in pqcgate pqcadv; do
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.version=$v" -o "$out/$c$ext" ./cmd/$c
  done
  cp README.md LICENSE CHANGELOG.md "$out/"
  cp -r deploy "$out/"
  if [ "$os" = windows ]; then
    # The desktop app: a GUI-subsystem exe, so no console window opens.
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -H=windowsgui -X main.version=$v" -o "$out/pqcgate-ui.exe" ./cmd/pqcgate-ui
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
    # apk only orders prereleases written "_beta3" (no dot), so its config gets
    # the version split up: 0.2.0-beta.3 -> version 0.2.0, prerelease beta3.
    case $v in
      *-*) pre=${v#*-}; sed -e "s#^version: .*#version: ${v%%-*}\nprerelease: ${pre//./}#" \
             -e "s#^version_schema: .*#version_schema: none#" "$stage/nfpm.yaml" > "$stage/nfpm-apk.yaml" ;;
      *) cp "$stage/nfpm.yaml" "$stage/nfpm-apk.yaml" ;;
    esac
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
      cfg=$stage/nfpm.yaml; [ $p = apk ] && cfg=$stage/nfpm-apk.yaml
      "$nfpm" package -f "$(winpath "$cfg")" -p $p -t "$(winpath "$dist/$f")" >/dev/null
    done

    # The desktop app, pqcgate-ui: the Python + libadwaita app and its small
    # privileged helper (Go, built from cmd/pqcgate-ui for Linux).
    GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.version=$v" -o "$stage/pqcgate-ui-helper" ./cmd/pqcgate-ui
    mkdir -p "$stage/pqcgate_ui"
    cp ui/pqcgate_ui/*.py ui/pqcgate_ui/style.css "$stage/pqcgate_ui/"
    echo "$v" > "$stage/pqcgate_ui/VERSION"
    sed -e "s#\${STAGE}#$(winpath "$stage")#g" -e "s#\${GOARCH}#$arch#g" -e "s#\${VERSION}#$v#g" \
      packaging/nfpm-ui.yaml > "$stage/nfpm-ui.yaml"
    case $v in
      *-*) sed -e "s#^version: .*#version: ${v%%-*}\nprerelease: ${pre//./}#" \
             -e "s#^version_schema: .*#version_schema: none#" "$stage/nfpm-ui.yaml" > "$stage/nfpm-ui-apk.yaml" ;;
      *) cp "$stage/nfpm-ui.yaml" "$stage/nfpm-ui-apk.yaml" ;;
    esac
    for p in deb rpm apk; do
      case $p in
        deb) f=pqcgate-ui_${v}_$arch.deb ;;
        rpm) f=pqcgate-ui-$v.$rarch.rpm ;;
        apk) f=pqcgate-ui_${v}_$rarch.apk ;;
      esac
      cfg=$stage/nfpm-ui.yaml; [ $p = apk ] && cfg=$stage/nfpm-ui-apk.yaml
      "$nfpm" package -f "$(winpath "$cfg")" -p $p -t "$(winpath "$dist/$f")" >/dev/null
    done

    if [ -n "${PQC_GPG_KEY_ID:-}" ]; then
      rpmsign --define "_gpg_name $PQC_GPG_KEY_ID" --addsign "$dist/pqcgate-$v.$rarch.rpm" "$dist/pqcgate-ui-$v.$rarch.rpm" >/dev/null
    fi
  fi
done
rm -rf "$dist"/stage-* "$tools"

cd "$dist"
# Standard "HASH  NAME" lines (sha256sum on Windows would print "HASH *./NAME").
for f in $(ls *.tar.gz *.zip *.deb *.rpm *.apk 2>/dev/null); do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done > SHA256SUMS
cat SHA256SUMS

# Scoop manifest, published on the package site (scripts/build-repo.sh).
h() { grep " $1\$" SHA256SUMS | cut -d' ' -f1; }
[ -f pqcgate-$v-windows-amd64.zip ] && [ -f pqcgate-$v-windows-arm64.zip ] || exit 0
mkdir -p scoop
"$py" - "$v" "$(h pqcgate-$v-windows-amd64.zip)" "$(h pqcgate-$v-windows-arm64.zip)" > scoop/pqcgate.json <<'EOF'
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
    "bin": ["pqcgate.exe", "pqcgate-ui.exe"],
    "shortcuts": [["pqcgate-ui.exe", "PQC Gate"]],
    # Scoop also runs this on an update, where the entry has to stay.
    "pre_uninstall": [
        "if ($cmd -eq 'uninstall') {",
        "  $run = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'",
        "  $v = (Get-ItemProperty $run -Name 'PQC Gate' -ErrorAction SilentlyContinue).'PQC Gate'",
        "  if ($v -like '*\\apps\\pqcgate\\*') { Remove-ItemProperty $run -Name 'PQC Gate' }",
        "}",
    ],
    "notes": [
        "Open PQC Gate from the Start menu: its setup assistant writes a config and installs the service.",
        "Or from an elevated shell:",
        "  pqcgate service install -c C:\\ProgramData\\pqcgate\\pqcgate.yaml",
        "Example config: $dir\\deploy\\pqcgate.example.yaml. Or use $dir\\install.ps1 for a full service install.",
    ],
}, indent=2))
EOF
echo "wrote $dist/scoop/pqcgate.json"
