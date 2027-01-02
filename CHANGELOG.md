# Changelog

## Unreleased

- **Dovecot 2.4 (Debian 13):** Dovecot refused to start with our
  `deploy/dovecot/99-pqcgate.conf`, because 2.4 renamed settings that it uses.
  Use the new `99-pqcgate-2.4.conf` instead. Dovecot 2.3 setups don't change.

## 0.2.0-beta.7 (2026-12-30)

### Gateway

- **New connection limits,** so that a few clients can't use up the gateway:
  2000 connections in total and 500 per client address. If many of your users
  share one address, check `max_per_client` before you upgrade. See
  "Connection limits" in the README.
- **Clients can no longer hold a connection without using it.** An IMAP or
  POP3 client has 3 minutes to send its first real command (it was 30 and 10).
  A client that stays after the real server has hung up is dropped after 30
  seconds, and one that stops reading after 10 minutes.
- **Refused clients can read why.** A client that was still sending when it was
  refused got a connection reset instead of the reason, at least on Windows.
- **Long IMAP and POP3 sessions without TLS are no longer cut off.** In report
  mode they ended after 30 (IMAP) or 10 (POP3) minutes, even while in use.
- **XMPP refusals include a stream ID,** so that Prosody shows the reason
  instead of "Missing stream ID".

### Prosody and OpenLDAP: check your setup

These came up in the first tests against the real servers.

- **Prosody:** the settings in `deploy/prosody` made Prosody 13 refuse every
  login. They relied on `secure_interfaces`, which stock Prosody doesn't have.
  Copy the new ones.
- **OpenLDAP:** `backend_proxy_protocol: true` didn't work with slapd, which
  only accepts version 2 of the PROXY protocol. `ldap` listeners now send
  version 2, and the new `backend_proxy_version` (1 or 2) sets it for any
  listener. If your LDAP server only accepts version 1, set it to 1.
- **strongSwan:** `deploy/strongswan` now says which versions have ML-KEM.
  Debian 13's doesn't.

### Windows

- **"Just for me" setups can start the gateway at sign-in.** Until now only the
  notification-area icon came back, not the gateway. The setup assistant now
  does both. For an existing setup, check **File > Start the gateway at
  sign-in**.
- **Uninstalling removes the sign-in entry** (`install.ps1` and Scoop).
- **The app no longer offers to run the system config without the service.**
  That needed administrator rights, so it failed.
- The README explains the firewall rule that other machines need to reach the
  gateway, and why Windows may warn about the programs: they aren't code-signed.

### Planned for 1.0

- The README now says what will stay the same in every 1.x release: commands,
  log events and their fields, and configs that work in 1.0. If one of those
  needs to change for you, say so before 1.0.

## 0.2.0-beta.6 (2026-12-30)

### Security

- **Built with Go 1.26.12.** Releases up to 0.2.0-beta.5 used Go 1.26.4, whose
  standard library has known vulnerabilities that the gateway can reach,
  several of them in its TLS code. Upgrade to get the fixes. CI now fails on
  any known vulnerability that pqcgate's code can reach.
- **Windows service: ordinary users can no longer read the private key.** The
  installer and the setup assistant let every local user read all of
  `C:\ProgramData\pqcgate`, including keys kept there. Now:
  - the service removes that access from each key its config names in that
    folder, when it starts and at every reload, so upgrading fixes existing
    installs once the service restarts. It logs `key_permissions_fixed`;
  - the `tls` folder in it is closed to ordinary users from the start.

  If other people have accounts on the machine, replace the key and
  certificate: upgrading doesn't undo a copy someone already made. If another
  program reads the same key, give its account access by name; that is kept.
  "Just for me" setups weren't affected.
- **Windows service: the data folder must belong to an administrator.** If
  `C:\ProgramData\pqcgate`, or something in it, was created by an ordinary
  user, that user could have changed the service's config. `install.ps1`, the
  setup assistant and `pqcgate service install` now stop and name the file or
  folder. A service that is already installed keeps running and logs
  `data_folder_not_trusted` when it starts: look for that after upgrading.

## 0.2.0-beta.5 (2026-12-28)

### Check your config if it started as the example

- **The example config no longer enforces anything.** In 0.2.0-beta.4 and
  earlier it enforced submission, IMAP and POP3, and **switched inbound SMTP
  to `enforce` on 2027-01-01**, although the package said every switch started
  off or in report mode. Now every switch in it is off or `report`, with no
  dated change.
- **An upgrade doesn't change a config you've edited.** If yours began as a
  copy of the example, look at it for that date:
  `pqcgate status -c /etc/pqcgate/pqcgate.yaml -at 2027-01-04`. To stay in
  report mode, remove the `schedule` under `smtp_inbound` and set the switches
  you want to `report`.

### Windows

- **Stop and Restart work on any gateway you can stop.** In the desktop app
  they did nothing when the gateway wasn't the service and wasn't started from
  that window (for example, from a Startup shortcut). The app now finds the
  process behind the status endpoint and stops it if it is `pqcgate.exe`.
  After a restart, the gateway belongs to the app's window.
- **Notifications about connections.** The app shows one when a session is
  refused, or allowed without PQC in report mode. It appears 3 seconds
  after the first such session, so a burst is announced once with its full
  count; after that at most one every 5 minutes, with the number of sessions
  since the last. Click it to open the Activity page. To turn them
  off: **File > Notify me about connections without PQC**. The app has to be
  running, in its window or in the notification area.
- **The setup assistant offers to start the app at sign-in,** in the
  notification area. The checkbox is on for a first setup; running the
  assistant again keeps your current choice. **File > Show in the notification
  area at sign-in** still changes it.

## 0.2.0-beta.4 (2026-12-05)

Native desktop apps: Win32 on Windows, GTK 4 + libadwaita on Linux.

### Linux

- **`pqcgate-ui`**, a new package in the apt, dnf and apk repositories.
  It replaces `pqcgate-gtk` with a GNOME app (GTK 4 + libadwaita 1.1 or
  later) that has the same pages as the Windows app: overview, switches,
  allowlist, listeners (with an editor), logging and activity. It also has
  the setup assistant and service control.
- **polkit instead of running the panel as root.** The system config is
  readable only by root and `pqcgate`, so the app asks to Unlock it. Saving
  it and controlling the service run a small helper,
  `/usr/libexec/pqcgate-ui/pqcgate-ui-helper`, through `pkexec`. The helper
  writes only `/etc/pqcgate/pqcgate.yaml` (after the gateway's own check)
  and a self-signed pair in `/etc/pqcgate`.
- The setup assistant's "just for me" choice writes
  `~/.config/pqcgate/pqcgate.yaml` and runs the gateway while the app is
  open, on ports above 1024.
- Saving a config as root now keeps the file's owner and group
  (`root:pqcgate`).
- Removed: the `pqcgate-gtk` command and `ui/themes/dark-terminal.css`.
  libadwaita follows the desktop's dark style instead.

### Windows

- **`pqcgate-ui.exe`** (Start menu: **PQC Gate**) is a Win32 window, with a
  page each for:
  - overview;
  - switches;
  - allowlist;
  - listeners, with an add/edit dialog;
  - logging;
  - activity.

  It also has a notification-area icon that shows enforce, report or down,
  and service control from the Gateway menu. It runs as the user. Windows asks
  for administrator approval (UAC) only to save the ProgramData config or to
  change the service.
- **Setup assistant** on first run. It writes a commented config for one
  listener (with a self-signed certificate if wanted), then installs and
  starts the service. Choose "just for me" to try it without a service.
- **Saves keep the file's formatting.** An edit rewrites only the lines that
  changed; comments, blank lines, aligned columns and wrapped lines stay as
  they were. Every save is checked with the gateway's own parser first.
- The zip, Scoop and install.ps1 ship the app. install.ps1 adds a Start menu
  entry, closes a running copy before upgrading, and removes both on
  uninstall.
- `pqcgate.exe` is still the console program. The README now says so, because
  double-clicking it only flashes a console window.

## 0.2.0-beta.3 (2026-12-04)

Signed package repositories, so upgrades come through the package manager.

- **Package repositories** at <https://silvieon.github.io/pqcgate/> for apt,
  dnf and apk, plus a Scoop manifest. There are two channels: `beta` gets
  every release, and `stable` gets only final releases. The README has the
  setup for each distro.
- **Signing:**
  - apt `InRelease`, dnf `repomd.xml` and every `.rpm` are signed with GPG key
    `07F3 E61E 2F66 6B58 F13C  0346 8C09 BE45 0C21 DC97`;
  - every `.apk` and `APKINDEX` is signed with the RSA key
    `pqcgate-packages.rsa.pub`;
  - the public keys are in `packaging/keys/`.
- **Releases are now built, signed and published by GitHub Actions** from the
  tag, not on a workstation. After publishing, the workflow installs the
  release from the live repos in distro containers on amd64 and arm64.
- **The Scoop manifest** moved from the repository to the package site
  (`scoop/beta/pqcgate.json`; the app is called `pqcgate`).
- **CI:** builds three versions signed with throwaway keys, serves them as
  local package sites, and in Debian 12/13, Ubuntu 22.04/24.04, Fedora 42,
  Rocky 9 and Alpine 3.22:
  - installs beta.1, then upgrades to beta.2 and to the final release;
  - checks that apt and apk refuse the repo until its key is installed;
  - checks the stable channel and pruning.

## 0.2.0-beta.2 (2026-12-03)

Installation is now done by scripts and packages.

- **Packages:** `.deb`, `.rpm` and `.apk` for amd64 and arm64. They create a
  `pqcgate` system account, install the systemd unit (OpenRC on Alpine),
  install `/etc/pqcgate/pqcgate.yaml` as a config file that's never
  overwritten, and create `/var/log/pqcgate`. Nothing is enabled or started
  on a fresh install. On upgrade, a running gateway is restarted. Removing the
  package stops and disables the service.
- **`install.sh`** in the Linux archives does the same on any distro
  (systemd, OpenRC or neither). Options: `--start`, `--config`, `--prefix`,
  `--uninstall [--purge]`.
- **`install.ps1`** in the Windows archives installs to Program Files and
  adds it to PATH. It writes a Windows-path example config to ProgramData,
  restricts that folder to Administrators and SYSTEM, and registers the
  service (Manual until started with `-Start`). It also upgrades in place and
  uninstalls (`-Uninstall [-Purge]`).
- **Scoop manifest:** `packaging/scoop/pqcgate.json`.
- OpenRC service script `deploy/pqcgate.openrc`.
- `pqcadv` is no longer installed by any route; it ships in the archives only.
- `pqcgate version` reports the module version for `go install` builds and
  the git version for checkout builds.
- CI builds the release on Linux and Windows. It installs the packages and
  `install.sh` in Debian 12/13, Ubuntu 22.04/24.04, Fedora 42, Rocky 9 and
  Alpine 3.22 containers. On a real systemd host it runs the service as
  `pqcgate` on port 25 (from the `.deb` and from `install.sh`), checks mail,
  reload, upgrade and purge. It also runs `install.ps1` end to end on
  Windows Server 2022 and 2025.

## 0.2.0-beta.1 (2026-12-03)

The first public release. Feature-wise it is 0.2.0, released as a beta
because some integrations are still untested (see README, "Testing").

Repository and packaging:
- The Go module path is now `github.com/silvieon/pqcgate`, so
  `go install github.com/silvieon/pqcgate/cmd/pqcgate@...` works.
- Released under the Apache License 2.0.
- The version is set at build time (`-X main.version=...`).
  `scripts/build-release.sh` builds the release archives and `SHA256SUMS`.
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
