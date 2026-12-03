# Changelog

## 0.2.0-beta.1 (2026-12-03)

The first public release. Feature-wise it is 0.2.0, released as a beta
because some integrations are still untested (see README, "Testing").

Repository and packaging:
- The Go module path is now `github.com/silvieon/pqcgate`, so
  `go install github.com/silvieon/pqcgate/cmd/pqcgate@...` works.
- Released under the Apache License 2.0.
- The version is set at build time (`-X main.version=...`), and plain builds
  report `0.2.0-dev`. `scripts/build-release.sh` builds the release archives
  and `SHA256SUMS`.
- Test logs and screenshots moved to `docs/test-results/`, and developer notes
  to `docs/DEVELOPMENT.md`.

Testing:
- First run on a real Windows host (Windows 10 22H2): the Go test suites,
  inbound/outbound SMTP enforcement, allowlist, schedule and file-watch reload
  all pass (`docs/test-results/windows-10-host-nonelevated.txt`).
- First CI run (GitHub Actions): the Windows service install, start, stop and
  uninstall pass on real Windows Server 2022 and 2025 (22/22 each), and the
  Ubuntu 22.04/24.04 Postfix+Dovecot (23/23) and GTK panel (25/25) suites
  pass.
- Fixed `test/integration/windows.ps1`: Windows PowerShell 5.1 split the
  unquoted `-test.count=1`, so the test binaries never ran.
- The panel's unit tests now run on Windows too: the XDG search test is
  POSIX-only, and a new test checks the APPDATA/ProgramData search order.
- CI also runs the race detector and the panel's unit tests.

## 0.2.0 (unreleased build)

- DNSSEC gate (`protocol: dns`, switch `dnssec`) in front of a validating
  resolver, and Kerberos gate (`protocol: kerberos`) in front of a KDC: refuses
  classical PKINIT and non-AES first-choice etypes.
- `pqcadv` on-path attacker (local and private networks only) and the
  container attack bench under `test/bench`.
- Log reduction: batching into `decision_summary`, level filter, sampling,
  rate limit, presets, and `enabled: false`.
- Local status endpoint (`GET /status`, `GET /recent`, `POST /reload`).
- Config lookup in `~/.config/pqcgate` (XDG) and `%APPDATA%`.
- `pqcgate-gtk`, a GTK 4 control panel styled with CSS.

## 0.1.0 (unreleased build)

- SMTP inbound/outbound, submission, IMAP, POP3, XMPP, LDAP and implicit-TLS
  proxies that refuse anything except TLS 1.3 with a hybrid ML-KEM group.
- Per-protocol switches (off/report/enforce), an opt-in global switch that can
  only raise others, an allowlist with expiry, and clock-driven schedules.
- IKEv2 (strongSwan) and WireGuard audits.
- Windows service support.
