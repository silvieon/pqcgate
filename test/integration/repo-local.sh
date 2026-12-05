#!/usr/bin/env bash
# CI test of the signed package repos, without touching the real site or keys.
# Makes throwaway keys the same way as the real ones (offline primary, CI gets
# only the signing subkey), builds 0.9.0-beta.1, 0.9.0-beta.2 and 0.9.0, and
# publishes them as growing sites: s1 = beta.1; s2 = + beta.2; s3 = + 0.9.0;
# s4 = s3 pruned to one version. Serves them on localhost and installs and
# upgrades from them in distro containers.
# Run from the repo root on Ubuntu with docker: bash test/integration/repo-local.sh
set -euo pipefail
w=${RUNNER_TEMP:-/tmp}/repotest; rm -rf "$w"; mkdir -p "$w/keys" "$w/www"
port=8765; url=http://127.0.0.1:$port
sudo apt-get install -y -qq rpm apt-utils createrepo-c >/dev/null

# Keys.
export GNUPGHOME=$w/gpg-offline; mkdir -m 700 "$GNUPGHOME"
P=(--batch --pinentry-mode loopback --passphrase test-pass)
gpg "${P[@]}" --quiet --quick-gen-key "pqcgate test <test@example.invalid>" rsa3072 cert 1d
fpr=$(gpg --list-keys --with-colons | awk -F: '$1=="fpr"{print $10; exit}')
gpg "${P[@]}" --quiet --quick-add-key "$fpr" rsa3072 sign 1d
gpg --armor --export "$fpr" > "$w/keys/pqcgate.asc"
PQC_GPG_SECRET=$(gpg "${P[@]}" --armor --export-secret-subkeys "$fpr")
gpgconf --kill gpg-agent
openssl genrsa -out "$w/apk.pem" 3072 2>/dev/null
openssl rsa -in "$w/apk.pem" -pubout -out "$w/keys/pqcgate-packages.rsa.pub" 2>/dev/null
PQC_APK_SECRET=$(cat "$w/apk.pem")
export PQC_GPG_SECRET PQC_APK_SECRET PQC_GPG_PASSPHRASE=test-pass PQC_KEYS_DIR=$w/keys
export GNUPGHOME=$w/gpg-ci
eval "$(bash scripts/load-signing-keys.sh "$w/k")"; export PQC_GPG_KEY_ID PQC_APK_KEY
gpg --list-secret-keys | grep -q '^sec#' || { echo "the CI keyring should hold only the subkey"; exit 1; }

# Three releases, growing sites.
i=0; prev=
for v in 0.9.0-beta.1 0.9.0-beta.2 0.9.0; do
  i=$((i+1))
  TARGETS=linux/amd64 bash scripts/build-release.sh $v "$w/dist-$v" >/dev/null
  [ -n "$prev" ] && cp -a "$w/www/$prev" "$w/www/s$i"
  bash scripts/build-repo.sh "$w/www/s$i" "$w/dist-$v" "$url/s$i"
  prev=s$i
done
cp -a "$w/www/s3" "$w/www/s4"
KEEP=1 bash scripts/build-repo.sh "$w/www/s4" "$w/dist-0.9.0" "$url/s4" >/dev/null

pass=0; fail=0
t() { if eval "$2"; then echo "PASS: $1"; pass=$((pass+1)); else echo "FAIL: $1"; fail=$((fail+1)); fi; }
s2=$w/www/s2 s3=$w/www/s3 s4=$w/www/s4
pk=main/binary-amd64/Packages
t "prerelease-only site has no stable channel" "[ ! -e $s2/apt/dists/stable ] && [ ! -e $s2/rpm/stable ] && [ ! -e $s2/apk/stable ]"
t "stable apt suite lists 0.9.0 only" "grep -qx 'Version: 0.9.0' $s3/apt/dists/stable/$pk && ! grep -q '~' $s3/apt/dists/stable/$pk"
t "beta apt suite lists all three versions of pqcgate and pqcgate-ui" "[ \$(grep -cx 'Package: pqcgate' $s3/apt/dists/beta/$pk) = 3 ] && [ \$(grep -cx 'Package: pqcgate-ui' $s3/apt/dists/beta/$pk) = 3 ]"
t "stable rpm and apk hold 0.9.0 only (pqcgate and pqcgate-ui)" "[ \$(ls $s3/rpm/stable/*.rpm | wc -l) = 2 ] && [ \$(ls $s3/apk/stable/x86_64/*.apk | wc -l) = 2 ] && ! ls $s3/rpm/stable $s3/apk/stable/x86_64 | grep -q beta"
t "InRelease signed by the subkey" "gpgv --keyring $s3/pqcgate.gpg $s3/apt/dists/beta/InRelease 2>&1 | grep -q 'Good signature'"
t "repomd.xml signature verifies" "gpgv --keyring $s3/pqcgate.gpg $s3/rpm/beta/repodata/repomd.xml.asc $s3/rpm/beta/repodata/repomd.xml 2>/dev/null"
t "no Scoop manifest without Windows builds" "[ ! -e $s3/scoop ]"
t "KEEP=1 prunes the older versions" "! find $s4 -name '*0.9.0?beta*' | grep -q . && [ \$(grep -c '^Version:' $s4/apt/dists/beta/$pk) = 2 ]"
t "landing page has the base URL" "grep -q '$url/s3/apt' $s3/index.html"

python3 -m http.server $port --bind 127.0.0.1 --directory "$w/www" >/dev/null 2>&1 & srv=$!
trap 'kill $srv' EXIT
sleep 1
run() { docker run --rm --network host -v "$PWD/test/integration:/t:ro" "$@"; }
for img in debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 fedora:42 rockylinux:9 alpine:3.22; do
  t "$img: install beta.1, upgrade to beta.2, then to 0.9.0" \
    "run $img sh /t/repo.sh $url/s1 beta 0.9.0-beta.1 $url/s2 0.9.0-beta.2 $url/s3 0.9.0"
done
for img in debian:13 fedora:42 alpine:3.22; do
  t "$img: install from stable" "run $img sh /t/repo.sh $url/s3 stable 0.9.0"
done
echo "=== signed repos: $pass passed, $fail failed ==="
[ $fail -eq 0 ]
