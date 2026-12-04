#!/usr/bin/env bash
# Load the package signing keys for a CI job (the release workflow and the repo test).
# In:  PQC_GPG_SECRET      ASCII-armored export of the secret signing subkey
#      PQC_GPG_PASSPHRASE  its passphrase
#      PQC_APK_SECRET      PEM RSA private key for Alpine
#      DIR (argument)      where to write the apk key file
# Out: "PQC_GPG_KEY_ID=..." and "PQC_APK_KEY=..." lines on stdout, for $GITHUB_ENV or eval.
# The passphrase is preset in gpg-agent, so gpg and rpmsign sign without a prompt.
set -euo pipefail
dir=$1; mkdir -p "$dir"; chmod 700 "$dir"
gh=${GNUPGHOME:-$HOME/.gnupg}; mkdir -p "$gh"; chmod 700 "$gh"
echo allow-preset-passphrase >> "$gh/gpg-agent.conf"
gpgconf --kill gpg-agent
printf '%s\n' "${PQC_GPG_SECRET:?}" | gpg --batch --quiet --import 2>/dev/null
preset=$(gpgconf --list-dirs libexecdir)/gpg-preset-passphrase
for g in $(gpg --list-secret-keys --with-colons --with-keygrip | awk -F: '$1=="grp"{print $10}'); do
  "$preset" --preset -P "${PQC_GPG_PASSPHRASE:?}" "$g"
done
fpr=$(gpg --list-secret-keys --with-colons | awk -F: '$1=="fpr"{print $10; exit}')
[ -n "$fpr" ] || { echo "no secret key in PQC_GPG_SECRET" >&2; exit 1; }
echo check | gpg --batch --local-user "$fpr" --clearsign >/dev/null ||
  { echo "can't sign with $fpr (wrong passphrase?)" >&2; exit 1; }
(umask 077; printf '%s\n' "${PQC_APK_SECRET:?}" > "$dir/pqcgate-packages.rsa")
openssl rsa -in "$dir/pqcgate-packages.rsa" -check -noout >/dev/null
echo "PQC_GPG_KEY_ID=$fpr"
echo "PQC_APK_KEY=$dir/pqcgate-packages.rsa"
