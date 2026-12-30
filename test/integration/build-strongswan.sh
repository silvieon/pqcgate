#!/bin/bash
# Build a small strongSwan with ML-KEM into /opt/ss, for
# debian-xmpp-ldap-ipsec.sh. Debian 13 ships 6.0.1 without the ml plugin.
# Run as root in a debian:13 container. Takes about 30 seconds.
set -euo pipefail
v=6.2.0
sum=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq --no-install-recommends curl ca-certificates gcc make libc6-dev libssl-dev pkg-config bzip2 >/dev/null
d=$(mktemp -d); cd "$d"
curl -fsS --retry 3 -O "https://download.strongswan.org/strongswan-$v.tar.bz2"
echo "$sum  strongswan-$v.tar.bz2" | sha256sum -c
tar xjf "strongswan-$v.tar.bz2"; cd "strongswan-$v"
./configure --prefix=/opt/ss --sysconfdir=/opt/ss/etc --disable-defaults --enable-charon --enable-ikev2 \
  --enable-swanctl --enable-vici --enable-openssl --enable-ml --enable-nonce --enable-random --enable-kdf \
  --enable-pem --enable-pkcs1 --enable-pubkey --enable-socket-default --enable-kernel-netlink >"$d/log" 2>&1 || { tail -20 "$d/log"; exit 1; }
make -j"$(nproc)" >"$d/log" 2>&1 && make install >>"$d/log" 2>&1 || { tail -20 "$d/log"; exit 1; }
cd /; rm -rf "$d"
