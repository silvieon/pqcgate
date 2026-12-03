# Images for the pqcgate attack bench. Build context: a directory holding the
# static linux binaries (pqcgate, pqcadv, pqctest), testcert.pem/testkey.pem,
# advcert.pem/advkey.pem (the attacker's own certificate),
# gw.yaml and this file. Targets: gateway, adversary, testkit.
FROM alpine:3.22 AS base
COPY pqcgate pqcadv pqctest /usr/local/bin/
COPY testcert.pem testkey.pem advcert.pem advkey.pem /etc/pqcgate/
RUN mkdir -p /var/log/pqcgate /var/log/bench

FROM base AS gateway
COPY gw.yaml /etc/pqcgate/pqcgate.yaml
ENTRYPOINT ["/usr/local/bin/pqcgate", "run", "-c", "/etc/pqcgate/pqcgate.yaml"]

FROM base AS adversary
# Attacks are started per scenario with `docker exec bench-adv pqcadv ...`.
# pqcadv refuses non-private targets, so it only works on the bench network.
ENTRYPOINT ["sleep", "infinity"]

FROM base AS testkit
ENTRYPOINT ["sleep", "infinity"]
