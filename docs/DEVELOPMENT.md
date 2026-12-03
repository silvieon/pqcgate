# Developing pqcgate

## Layout

```
cmd/pqcgate/        CLI: run, check, status, probe, report, config-path, service (Windows)
  confpath.go       config search (XDG on Linux, APPDATA/ProgramData on Windows)
  os_unix.go / os_windows.go   SIGHUP, Windows service (service-run subcommand)
cmd/pqcadv/         attacker for the bench; CheckLocal refuses public addresses
internal/policy/    config schema + validation, switches/modes, global-raise rule,
                    allowlist, schedules, Evaluate/EvaluateCustom; logcfg.go = log/status config
internal/gateway/   listeners + adapters: smtp.go smtpout.go mailaccess.go (imap/pop3/xmpp)
                    ldap.go dns.go kerberos.go; server.go (TCP+UDP loops, logDecision);
                    status.go (HTTP status endpoint)
internal/logx/      JSON-lines logger with reduction: level, batch->decision_summary,
                    sample, token-bucket rate limit, off; counters + recent ring
internal/krb/       minimal Kerberos ASN.1 (AS-REQ/TGS-REQ parse, PKINIT detection, KRB-ERROR)
internal/adversary/ strip/block/downgrade/intercept/rrsig-strip/ad-forge/etype-downgrade
internal/audit/     swanctl / wg show parsers + audits
internal/probe/     STARTTLS-aware TLS prober (pqcgate probe)
ui/                 pqcgate-gtk: Python 3 + PyGObject, GTK 4 (tests in ui/tests, no GTK needed)
test/pqctest/       test clients/servers (vulnerable servers for the bench, SMTP sender, ...)
test/gencert/       writes a throwaway test certificate and key
test/bench/         attack bench: Dockerfile + gw.yaml + backend.sh + bench.sh
test/integration/   ubuntu.sh (Postfix+Dovecot), ubuntu-dns-krb.sh (BIND+Unbound+MIT KDC),
                    ui-gtk.sh (panel under Xvfb), smoke.sh (any distro),
                    wine.sh (Windows build under Wine), windows.ps1 (real Windows host)
deploy/             example config, systemd unit, Postfix/Dovecot/Unbound/strongSwan/... snippets
scripts/            build-release.sh
docs/test-results/  logs and screenshots from the recorded test runs
```

## Build and test

Go 1.26 or newer is required: the hybrid ML-KEM groups in `crypto/tls` and
ServeMux method patterns both need it. If your default Go is older, set
`GOTOOLCHAIN=go1.26.4`.

```sh
go vet ./...
go test -count=1 ./...
CGO_ENABLED=1 go test -race ./internal/logx ./internal/gateway
PQCGATE_BIN=$(pwd)/pqcgate python3 -m unittest discover -s ui/tests
```

The integration scripts each say at the top what they expect (usually binaries
in `/opt/pqc` inside a fresh container). `.github/workflows/ci.yml` shows the
exact invocations. `windows.ps1` runs on a real Windows host. Run it elevated
to include the service install/start/stop/uninstall checks.

Release binaries: `scripts/build-release.sh 0.2.0-beta.1` writes static,
trimmed builds for linux and windows (amd64 and arm64), as archives with the
README, LICENSE and `deploy/`, plus `SHA256SUMS`, to `dist/0.2.0-beta.1/`.
The version is stamped with `-X main.version=...`. Plain `go build` reports
`0.2.0-dev`.

## Invariants: don't "fix" these by accident

- **`pqcadv` must keep refusing** any listen or target address that isn't
  loopback, private or link-local (`adversary.CheckLocal`). This is a hard
  requirement.
- **Status endpoint:** it listens on loopback or a unix socket only, and
  config validation enforces that. Host must be a loopback name. `/reload`
  needs the `X-Pqcgate` header and no `Origin`. Keep all of these for any new
  endpoint. Before adding write endpoints beyond reload, add real
  authentication (for example a token file only the admin group can read).
- **The global switch only raises** protocol switches, never lowers them.
- **`intercept` isn't blocked, by design.** A PQC-speaking MITM looks like a
  PQC client. Only certificate verification stops it. The bench reports it as
  a known limitation.
- **DNSSEC: `dnssec_pqc_algorithms` stays empty by default** until IANA
  assigns a PQ algorithm. 253/254 are private-use, for experiments only.

## Gotchas

- **YAML 1.1 vs 1.2.** The gateway (yaml.v3) reads `mode: off` as the string
  "off", while PyYAML's default loader reads it as `False`. `config_edit.py`
  has a custom loader for this, so keep it.
- **Windows PowerShell 5.1 splits `-test.count=1` at the dot** when it is
  passed to a native program unquoted. Quote such arguments in `.ps1` scripts.
- **Wine 9.0 doesn't implement `SIO_UDP_NETRESET`.** Go calls it for every
  UDP socket on Windows, so under Wine all UDP listens and dials fail with
  WSAEOPNOTSUPP (10045). To run `wine.sh`, build the Windows binaries with a
  GOROOT copy whose `src/net/fd_windows.go` ignores that one ioctl error, or
  expect the DNS and Kerberos UDP checks to fail. Real Windows is fine, and
  release binaries use the stock toolchain.
- **PyGObject before 3.44** (Ubuntu 22.04) can't pass a GskRenderNode back to
  GTK. The selftest's screenshots fall back to ImageMagick `import`.
- **bench.sh:** the port counter must live outside `$(...)` subshells.

## Ideas for later

1. Test against real Prosody, OpenLDAP and strongSwan (configs are in
   `deploy/`).
2. Keep counters across restarts, or add Prometheus `/metrics` to the status
   endpoint.
3. Package the panel (.deb/.rpm or Flatpak), possibly with a polkit helper for
   editing `/etc/pqcgate/pqcgate.yaml`.
4. Add the IANA numbers for PQ DNSSEC algorithms (ML-DSA, SLH-DSA, FN-DSA) to
   the defaults once they are assigned.
