#!/usr/bin/env bash
# Add one release to the package site: the signed apt, dnf and apk repos, the
# public keys and the Scoop manifests. The release workflow runs it on the
# gh-pages checkout, which GitHub Pages serves.
#
# Usage: scripts/build-repo.sh SITE DIST BASE_URL
#   SITE      the site folder (created if missing; existing packages are kept)
#   DIST      output of scripts/build-release.sh for one version
#   BASE_URL  where SITE is served, e.g. https://silvieon.github.io/pqcgate
# Environment:
#   PQC_GPG_KEY_ID  GPG key in the current keyring; signs the apt and dnf metadata
#   PQC_APK_KEY     RSA private key file, named pqcgate-packages.rsa; signs APKINDEX
#   PQC_KEYS_DIR    folder with the public keys pqcgate.asc and pqcgate-packages.rsa.pub
#                   (default packaging/keys); every signature is checked against them
#   KEEP            versions to keep on the site (default 10)
# Needs Linux with apt-ftparchive (apt-utils), createrepo_c, rpm, gpg and docker.
#
# Channels: every version goes to "beta"; versions without a prerelease part
# (no "-") also go to "stable". A channel appears once it has a package.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
site=$(mkdir -p "$1" && cd "$1" && pwd)
dist=$(cd "$2" && pwd)
base=${3%/}
key=${PQC_GPG_KEY_ID:?set PQC_GPG_KEY_ID}
apkkey=$(cd "$(dirname "${PQC_APK_KEY:?set PQC_APK_KEY}")" && pwd)/$(basename "$PQC_APK_KEY")
keys=$(cd "${PQC_KEYS_DIR:-$root/packaging/keys}" && pwd)
keep=${KEEP:-10}
[ "$(basename "$apkkey")" = pqcgate-packages.rsa ] || { echo "PQC_APK_KEY must be named pqcgate-packages.rsa" >&2; exit 1; }

v=$(cd "$dist" && ls pqcgate_*_amd64.deb | sed -E 's/^pqcgate_(.*)_amd64\.deb$/\1/')
case $v in *-*) channels=beta ;; *) channels="beta stable" ;; esac
echo "adding $v to $site (channels: $channels)"
# The apk version nfpm writes (see build-release.sh): 0.2.0-beta.3 -> 0.2.0_beta3.
apkver() { case $1 in *-*) p=${1#*-}; echo "${1%%-*}_${p//./}" ;; *) echo "$1" ;; esac; }
gpgs() { gpg --batch --yes --local-user "$key" --digest-algo SHA512 "$@"; }

# Public keys, Jekyll off, landing page.
cp "$keys/pqcgate.asc" "$keys/pqcgate-packages.rsa.pub" "$site/"
gpg --batch --yes --dearmor -o "$site/pqcgate.gpg" "$site/pqcgate.asc"
touch "$site/.nojekyll"
sed "s#@BASE@#$base#g" "$root/packaging/site/index.html" > "$site/index.html"

# Packages, per channel (the same file in two channels is one git blob).
# Two packages: pqcgate, and the desktop app pqcgate-ui (from 0.2.0-beta.4).
mkdir -p "$site/apt/pool/main/p/pqcgate" "$site/apt/pool/main/p/pqcgate-ui"
cp "$dist"/pqcgate_"$v"_*.deb "$site/apt/pool/main/p/pqcgate/"
cp "$dist"/pqcgate-ui_"$v"_*.deb "$site/apt/pool/main/p/pqcgate-ui/" 2>/dev/null || true
for c in $channels; do
  mkdir -p "$site/rpm/$c"; cp "$dist"/pqcgate-"$v".*.rpm "$site/rpm/$c/"
  cp "$dist"/pqcgate-ui-"$v".*.rpm "$site/rpm/$c/" 2>/dev/null || true
  # apk fetches <pkgname>-<pkgver>.apk (e.g. pqcgate-0.2.0_beta.3.apk), so the
  # site uses that name, read from the package's own .PKGINFO.
  for f in "$dist"/pqcgate_"$v"_*.apk "$dist"/pqcgate-ui_"$v"_*.apk; do
    [ -f "$f" ] || continue
    a=${f##*_"$v"_}; a=${a%.apk}; mkdir -p "$site/apk/$c/$a"
    n=$(python3 -c '
import gzip, io, sys, tarfile
t = tarfile.open(fileobj=io.BytesIO(gzip.decompress(open(sys.argv[1], "rb").read())), ignore_zeros=True)
i = dict(l.split(" = ", 1) for l in t.extractfile(".PKGINFO").read().decode().splitlines() if " = " in l)
print(i["pkgname"] + "-" + i["pkgver"])' "$f")
    cp "$f" "$site/apk/$c/$a/$n.apk"
  done
  # Scoop names the app after the manifest file, so every channel's file is
  # pqcgate.json (scoop/beta/pqcgate.json installs an app called "pqcgate").
  if [ -f "$dist/scoop/pqcgate.json" ]; then
    mkdir -p "$site/scoop/$c"; cp "$dist/scoop/pqcgate.json" "$site/scoop/$c/"
  fi
done

# Keep the newest $keep versions (semver order: 1.0.0-beta.2 < 1.0.0).
old=$(cd "$site/apt/pool/main/p/pqcgate" && ls *_amd64.deb | sed -E 's/^pqcgate_(.*)_amd64\.deb$/\1/' |
  python3 -c '
import re, sys
def k(v):
    rel, _, pre = v.partition("-")
    num = lambda s: [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"[.]", s)]
    return (num(rel), 0 if pre else 1, num(pre) if pre else [])
vs = sorted(sys.stdin.read().split(), key=k)
print("\n".join(vs[:-int(sys.argv[1])]))' "$keep")
for o in $old; do
  echo "pruning $o"
  find "$site/apt" "$site/rpm" "$site/apk" -type f \
    \( -name "pqcgate_${o}_*" -o -name "pqcgate-$o.*" -o -name "pqcgate-$(apkver "$o").apk" \
       -o -name "pqcgate-ui_${o}_*" -o -name "pqcgate-ui-$o.*" -o -name "pqcgate-ui-$(apkver "$o").apk" \) -delete
done

# apt: one pool; the stable suite lists only versions without "~" (Debian's
# spelling of a prerelease). apt checks InRelease, not the .deb files.
cd "$site/apt"; tmp=$(mktemp)
suites=beta
for f in pool/main/p/pqcgate/*_amd64.deb; do case $f in *-*) ;; *) suites="beta stable" ;; esac; done
for s in $suites; do
  rm -rf "dists/$s"
  for a in amd64 arm64; do
    d=dists/$s/main/binary-$a; mkdir -p "$d"
    apt-ftparchive --arch $a packages pool |
      if [ $s = stable ]; then awk 'BEGIN{RS=""; ORS="\n\n"} !/(^|\n)Version: [^\n]*~/'; else cat; fi > "$d/Packages"
    gzip -9nc "$d/Packages" > "$d/Packages.gz"
  done
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=pqcgate -o APT::FTPArchive::Release::Label=pqcgate \
    -o APT::FTPArchive::Release::Suite=$s -o APT::FTPArchive::Release::Codename=$s \
    -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
    -o APT::FTPArchive::Release::Components=main \
    -o "APT::FTPArchive::Release::Description=pqcgate $s channel" \
    release "dists/$s" > "$tmp"
  mv "$tmp" "dists/$s/Release"
  gpgs --clearsign -o "dists/$s/InRelease" "dists/$s/Release"
  gpgs --armor --detach-sign -o "dists/$s/Release.gpg" "dists/$s/Release"
  gpgv --keyring "$site/pqcgate.gpg" "dists/$s/InRelease" 2>/dev/null || { echo "apt $s: InRelease doesn't verify against $keys/pqcgate.asc" >&2; exit 1; }
done

# dnf: repo metadata signed (repo_gpgcheck) and every .rpm signed (gpgcheck).
rpmdb=$(mktemp -d); rpmkeys --dbpath "$rpmdb" --import "$keys/pqcgate.asc"
for d in "$site"/rpm/*/; do
  c=$(basename "$d")
  for f in "$d"*.rpm; do
    rpmkeys --dbpath "$rpmdb" --checksig "$f" | grep -q 'signatures OK' ||
      { echo "$f: rpm signature doesn't verify against $keys/pqcgate.asc" >&2; exit 1; }
  done
  createrepo_c --quiet --update "$d"
  gpgs --armor --detach-sign -o "$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml"
  cat > "$site/rpm/pqcgate-$c.repo" <<EOF
[pqcgate-$c]
name=pqcgate ($c channel)
baseurl=$base/rpm/$c
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$base/pqcgate.asc
EOF
done
rm -rf "$rpmdb"

# apk: index and sign each channel/arch with Alpine's own tools. The public key
# goes into the container's /etc/apk/keys, so "apk index" also checks that
# every package is signed by it.
docker run --rm -e U="$(id -u):$(id -g)" \
  -v "$site/apk:/apk" -v "$apkkey:/k/pqcgate-packages.rsa:ro" \
  -v "$keys/pqcgate-packages.rsa.pub:/etc/apk/keys/pqcgate-packages.rsa.pub:ro" \
  alpine:3.22 sh -euc '
    apk add -q abuild >/dev/null
    for d in /apk/*/*/; do
      cd "$d"; rm -f APKINDEX.tar.gz
      apk index --quiet -d "pqcgate $(basename "$(dirname "$d")")" -o APKINDEX.tar.gz *.apk
      abuild-sign -q -k /k/pqcgate-packages.rsa APKINDEX.tar.gz
    done
    chown -R "$U" /apk'

echo "site updated: $base"
