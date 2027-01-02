# Developing pqcgate

## Layout

```
cmd/pqcgate/        CLI: run, check, status, probe, report, config-path, service (Windows)
  confpath.go       config search (wraps internal/confpath)
  os_unix.go / os_windows.go   SIGHUP, Windows service (service-run subcommand)
cmd/pqcadv/         attacker for the bench; CheckLocal refuses public addresses
cmd/pqcgate-ui/     Windows desktop app (Win32 controls via github.com/tailscale/walk):
                    app (window, menus, save, gateway control), pages, listener dialog,
                    setup assistant, tray; helper_windows.go = the elevated half (UAC).
                    On Linux it builds pqcgate-ui-helper (main_linux.go, helper_linux.go),
                    which the Linux app runs through pkexec
internal/uicore/    UI logic with no UI code, tested on every OS: comment-keeping YAML
                    edits, validation, safe writes, first config, status client, icon
internal/confpath/  config search order, shared by the CLI and the app
internal/tools/winres/  writes the app's .syso resources (manifest, icon, version info)
internal/policy/    config schema + validation, switches/modes, global-raise rule,
                    allowlist, schedules, Evaluate/EvaluateCustom; logcfg.go = log/status config
internal/gateway/   listeners + adapters: smtp.go smtpout.go mailaccess.go (imap/pop3/xmpp)
                    ldap.go dns.go kerberos.go; server.go (TCP+UDP loops, logDecision);
                    status.go (HTTP status endpoint); limits.go (connection limits, timeouts)
internal/logx/      JSON-lines logger with reduction: level, batch->decision_summary,
                    sample, token-bucket rate limit, off; counters + recent ring
internal/krb/       minimal Kerberos ASN.1 (AS-REQ/TGS-REQ parse, PKINIT detection, KRB-ERROR)
internal/adversary/ strip/block/downgrade/intercept/rrsig-strip/ad-forge/etype-downgrade
internal/audit/     swanctl / wg show parsers + audits
internal/probe/     STARTTLS-aware TLS prober (pqcgate probe)
ui/                 Linux app pqcgate-ui: Python 3 + PyGObject, GTK 4 + libadwaita 1.1+
                    (app.py window and pages, dialogs.py listener editor and setup,
                    widgets.py rows, config_edit.py YAML edits + polkit helper calls,
                    selftest.py scripted run under Xvfb; tests in ui/tests, no GTK needed);
                    desktop entry, icon, polkit action, install.sh for source installs
test/pqctest/       test clients/servers (vulnerable servers for the bench, SMTP sender, ...)
test/gencert/       writes a throwaway test certificate and key
test/bench/         attack bench: Dockerfile + gw.yaml + backend.sh + bench.sh
test/integration/   ubuntu.sh (Postfix+Dovecot, also on Debian), ubuntu-dns-krb.sh (BIND+Unbound+MIT KDC),
                    debian-xmpp-ldap-ipsec.sh (Prosody+OpenLDAP+strongSwan),
                    ui-gtk.sh (Linux app under Xvfb), smoke.sh (any distro),
                    wine.sh (Windows build under Wine), windows.ps1 (real Windows host)
deploy/             example config, systemd unit, OpenRC script, Postfix/Dovecot/Unbound/strongSwan/... snippets
packaging/          install.sh / install.ps1 (shipped in the archives), nfpm.yaml + linux/ maintainer
                    scripts (.deb/.rpm/.apk), nfpm-ui.yaml (the pqcgate-ui package), keys/ (public signing keys), site/ (package site landing page)
scripts/            build-release.sh, build-repo.sh (package site), load-signing-keys.sh (CI)
docs/test-results/  logs and screenshots from the recorded test runs
```

## Build and test

Go 1.26 or newer is required: the hybrid ML-KEM groups in `crypto/tls` and
ServeMux method patterns both need it. If your default Go is older, set
`GOTOOLCHAIN=go1.26.12`.

```sh
go vet ./...
go test -count=1 ./...
CGO_ENABLED=1 go test -race ./internal/logx ./internal/gateway
PQCGATE_BIN=$(pwd)/pqcgate python3 -m unittest discover -s ui/tests
```

The Windows app needs its resources generated once (they're gitignored),
otherwise it builds without an icon or manifest and gets the old
non-themed controls:

```sh
go generate ./cmd/pqcgate-ui
go build -ldflags "-H=windowsgui" -o pqcgate-ui.exe ./cmd/pqcgate-ui
```

build-release.sh regenerates them with the release version.

The Linux app runs straight from the source tree. Build the helper next to it
first, or the setup assistant can't write certificates:

```sh
go build -o ui/pqcgate-ui-helper ./cmd/pqcgate-ui     # gitignored
PQCGATE_BIN=$(pwd)/pqcgate ui/pqcgate-ui -c /tmp/test.yaml
```

The integration scripts each say at the top what they expect (usually binaries
in `/opt/pqc` inside a fresh container). `.github/workflows/ci.yml` shows the
exact invocations. `windows.ps1` runs on a real Windows host. Run it elevated
to include the service install/start/stop/uninstall checks.

Install tests: `test/integration/packages.sh` (any distro container, with the
release output at `/pkgs`), `systemd-host.sh` (a real systemd machine, as
root: it installs, starts on port 25, upgrades and purges), and
`install-windows.ps1` (an elevated real Windows host). CI runs all three.
`repo-local.sh` builds three versions signed with throwaway keys, publishes
them as local package sites, and installs and upgrades from them through
apt, dnf and apk (`repo.sh`, in seven distro containers). The release
workflow runs `repo.sh` again against the live site.

CI's `vulncheck` job runs `govulncheck` for Linux and Windows. When it fails on
the standard library, move to the fixed Go release in three places: `toolchain`
in `go.mod`, and twice in `release.yml` (the job checks that they agree).

## Releasing

Releases are built and signed by GitHub Actions, never on a laptop:

1. Add a `## X.Y.Z[-pre.N] (date)` section to `CHANGELOG.md` and bump the
   version in the README's status line. Commit and push to main, then wait for
   CI to pass.
2. `git tag -a vX.Y.Z-pre.N -m "pqcgate X.Y.Z-pre.N" && git push origin vX.Y.Z-pre.N`

`.github/workflows/release.yml` then:
- builds everything with `scripts/build-release.sh` (pinned Go 1.26.12):
  - static, trimmed Linux and Windows builds (amd64 and arm64) as archives,
    with the README, LICENSE, `deploy/` and the matching install script;
  - `.deb`, `.rpm` and `.apk` packages (nfpm), with the `.apk` signed by nfpm
    and the `.rpm` signed by `rpmsign`;
  - `SHA256SUMS` and the Scoop manifest;
- creates the GitHub release, with the notes taken from the CHANGELOG section;
  a version with a `-` is marked as a prerelease;
- adds the release to the package site with `scripts/build-repo.sh`, checking
  every signature against `packaging/keys/`, and force-pushes the site to
  `gh-pages` as a single commit;
- waits for Pages to serve it, then installs it from the live repos in distro
  containers on amd64 and arm64.

`build-release.sh VERSION [OUTDIR]` also works locally (unsigned, for
testing). The version is stamped with `-X main.version=...`. Without it,
`go install ...@vX` reports the module version and a checkout build reports
the git version.

### Package site and channels

The site is <https://silvieon.github.io/pqcgate/>, served from `gh-pages`:
- `apt/`: one pool, suites `beta` and `stable`;
- `rpm/<channel>/`: repodata with `repomd.xml.asc`, plus `pqcgate-<channel>.repo`;
- `apk/<channel>/<arch>/`: signed `APKINDEX.tar.gz`;
- `scoop/<channel>/pqcgate.json`: Scoop names the app after the file, so it is
  always `pqcgate.json`;
- the public keys.

Every release goes to `beta`; a release without a prerelease part also goes
to `stable`. The site keeps the newest 10 versions (`KEEP`).

### Signing keys

- **GPG key `07F3E61E2F666B58F13C03468C09BE450C21DC97`** signs the apt
  `InRelease` and `Release.gpg`, the dnf `repomd.xml.asc` and the `.rpm`
  files. Only its signing subkey (`CD1B0C276DA48AB6C50FC89EC3F1F259A478FA9D`,
  which expires 2028-12-03) is in CI. The certify-only primary key, which
  expires 2031-12-03, stays offline with the owner, along with the
  revocation certificate.
- **The RSA key `pqcgate-packages`** signs the `.apk` files and the
  `APKINDEX`.
- **Secrets:** `PKG_GPG_KEY` (the `--export-secret-subkeys` output),
  `PKG_GPG_PASSPHRASE` and `PKG_APK_KEY`.

**Before the subkey expires,** extend it from the offline keyring with
`gpg --quick-set-expire 07F3E61E2F666B58F13C03468C09BE450C21DC97 2y '*'`, then
re-export the public key to `packaging/keys/pqcgate.asc` and re-set
`PKG_GPG_KEY`. Users with the old public key get the new expiry from the
published `pqcgate.gpg`. apt reads the keyring file each time, so they only
need to fetch the key again.

**If the subkey leaks,** revoke it and add a new one from the offline
primary. The fingerprint users trust stays the same.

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
- **libadwaita 1.1** (Ubuntu 22.04) has no EntryRow, SwitchRow, SpinRow,
  MessageDialog, AboutWindow or NavigationSplitView. `widgets.py` builds rows
  that work on 1.1 and uses EntryRow and MessageDialog when they exist. Row
  titles and subtitles are Pango markup: pass text through `esc()`.
- **The polkit action** names the helper's packaged path
  (`/usr/libexec/pqcgate-ui/pqcgate-ui-helper`). A helper elsewhere (from
  `ui/install.sh`) still works through pkexec's generic "run as root" prompt.
- **nfpm can't sign an .rpm with a GPG subkey whose primary is offline**
  ("signing key is encrypted"), so the .rpm is signed with `rpmsign` instead.
- **gpg agent sockets** live in `GNUPGHOME`. On Windows, a deep path makes
  the socket name too long and key generation fails with "No agent running".
- **GitHub renames `~` in release file names**, so build-release.sh names the
  packages explicitly. The package metadata keeps the distro's spelling:
  deb `0.2.0~beta.3`, rpm `0.2.0~beta.3`, apk `0.2.0_beta3`. apk needs that
  dot-free form to order prereleases (`_beta.2` and `_beta.3` compare wrong),
  so build-release.sh gives nfpm a split version for the .apk.
- **bench.sh:** the port counter must live outside `$(...)` subshells.
- **walk and hidden windows.** `SetVisible` compares against
  `IsWindowVisible`, which is false for every child of a hidden window, so
  it does nothing before the main window is first shown (or while it's in the
  tray). Use `setVisible` in `winapi_windows.go`, which calls `ShowWindow`
  directly. Don't call `RequestLayout` on the main window before its first
  `Show`, either: walk then has no proposed size and shrinks the window to
  its minimum.
- **walk layout.** A VBox centres anything that isn't greedy, so app pages
  use near alignment. Spare width is split between greedy items, so the page
  pane has a large stretch factor; otherwise it shares the space with the
  capped sidebar. A label's `TextColor` only shows when some ancestor has a
  background brush. The main window and the dialogs set one.

## Ideas for later

1. Test against real Prosody, OpenLDAP and strongSwan (configs are in
   `deploy/`).
2. Keep counters across restarts, or add Prometheus `/metrics` to the status
   endpoint.
3. A Flatpak of the Linux app. It would need the helper outside the sandbox
   (or `flatpak-spawn --host pkexec`), so the packages come first.
4. Add the IANA numbers for PQ DNSSEC algorithms (ML-DSA, SLH-DSA, FN-DSA) to
   the defaults once they are assigned.
