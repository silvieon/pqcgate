#!/bin/sh
# Install pqcgate from the signed package repos the way the README says, then
# (optionally) point the repo at newer sites in turn and upgrade each time.
# Runs in a distro container:
#   docker run --rm --network host -v "$PWD/test/integration:/t:ro" debian:12 \
#     sh /t/repo.sh BASE_URL CHANNEL VERSION [NEXT_BASE_URL NEXT_VERSION]...
base=$1 ch=$2 want=$3; shift 3
pass=0; fail=0
ok()  { echo "PASS: $*"; pass=$((pass+1)); }
bad() { echo "FAIL: $*"; fail=$((fail+1)); }
. /etc/os-release
echo "=== $PRETTY_NAME: $ch repo at $base ==="
log=/tmp/repo.log

if command -v apt-get >/dev/null; then
  kind=deb; export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null && apt-get install -y -qq curl ca-certificates >/dev/null 2>&1
  list=/etc/apt/sources.list.d/pqcgate.list
  install -d /etc/apt/keyrings
  echo "deb [signed-by=/etc/apt/keyrings/pqcgate.gpg] $base/apt $ch main" > $list
  # Before the key is installed, apt must refuse the repo.
  if apt-get update >$log 2>&1 && apt-get install -y -qq pqcgate >>$log 2>&1; then bad "apt installed without the key"
  else ok "apt refuses the repo without its key"; fi
  curl -fsSLo /etc/apt/keyrings/pqcgate.gpg "$base/pqcgate.gpg"
  setup_ok() { apt-get update >$log 2>&1 && ! grep -qi 'NO_PUBKEY\|not signed\|BADSIG' $log; }
  install()  { apt-get install -y -qq pqcgate >>$log 2>&1; }
  repoint()  { sed -i "s#$base#$base2#" $list; }
  upgrade()  { apt-get update >$log 2>&1 && apt-get install -y -qq --only-upgrade pqcgate >>$log 2>&1; }
  sigcheck() { true; }   # apt verifies InRelease; .debs carry no signature
elif command -v dnf >/dev/null; then
  kind=rpm; repo=/etc/yum.repos.d/pqcgate-$ch.repo
  curl -fsSLo $repo "$base/rpm/pqcgate-$ch.repo"
  grep -q '^gpgcheck=1' $repo && grep -q '^repo_gpgcheck=1' $repo && ok "repo file turns on gpgcheck and repo_gpgcheck" || bad "repo file checks"
  setup_ok() { dnf -y makecache >$log 2>&1; }
  install()  { dnf install -y -q pqcgate >>$log 2>&1; }
  repoint()  { sed -i "s#$base#$base2#" $repo; dnf clean all >/dev/null 2>&1; }
  upgrade()  { dnf upgrade -y -q pqcgate >$log 2>&1; }
  sigcheck() { rpm -q --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}\n' pqcgate | grep -qi 'key id'; }
elif command -v apk >/dev/null; then
  kind=apk
  echo "$base/apk/$ch" >> /etc/apk/repositories
  # Before the key is installed, apk must refuse the index.
  if apk update >$log 2>&1 && apk add -q pqcgate >>$log 2>&1; then bad "apk installed without the key"
  else ok "apk refuses the repo without its key"; fi
  wget -qO /etc/apk/keys/pqcgate-packages.rsa.pub "$base/pqcgate-packages.rsa.pub"
  setup_ok() { apk update >$log 2>&1 && ! grep -qi 'untrusted' $log; }
  install()  { apk add -q pqcgate >>$log 2>&1; }
  repoint()  { sed -i "s#$base#$base2#" /etc/apk/repositories; }
  upgrade()  { apk update >$log 2>&1 && apk add -q -u pqcgate >>$log 2>&1; }
  sigcheck() { true; }   # apk add verified the package signature (no --allow-untrusted)
else
  echo "no supported package manager"; exit 1
fi

if setup_ok; then ok "$kind repo metadata verifies"; else bad "$kind repo metadata"; cat $log; fi
if install; then ok "install pqcgate from the $ch repo"; else bad "install"; cat $log; fi
got=$(pqcgate version 2>/dev/null)
[ "$got" = "pqcgate $want" ] && ok "installed $got" || bad "version: got '$got', want 'pqcgate $want'"
sigcheck && ok "$kind package signature recorded" || bad "$kind package signature"
getent passwd pqcgate >/dev/null && ok "pqcgate account created" || bad "pqcgate account"
[ -f /etc/pqcgate/pqcgate.yaml ] && ok "example config installed" || bad "example config"

[ $# -gt 0 ] && echo "# local edit" >> /etc/pqcgate/pqcgate.yaml
while [ $# -ge 2 ]; do
  base2=$1 want2=$2; shift 2
  repoint; base=$base2
  if upgrade; then ok "upgrade from the repo"; else bad "upgrade"; cat $log; fi
  got=$(pqcgate version 2>/dev/null)
  [ "$got" = "pqcgate $want2" ] && ok "upgraded to $got" || bad "after upgrade: got '$got', want 'pqcgate $want2'"
  grep -q '# local edit' /etc/pqcgate/pqcgate.yaml && ok "edited config kept on upgrade" || bad "edited config lost"
done

echo "=== $PRETTY_NAME ($ch repo): $pass passed, $fail failed ==="
[ $fail -eq 0 ]
