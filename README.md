# pqcgate

pqcgate checks that connections to your servers are protected against future
quantum computers, and can refuse the ones that aren't.

## What is this?

**The problem.** Someone can record encrypted traffic today and decrypt it
years from now, once quantum computers can break the key exchange most
connections still use. TLS 1.3 has a fix, *hybrid post-quantum key exchange*
(ML-KEM). But when one side doesn't support it, or an attacker on the network
interferes, the connection quietly falls back to something weaker.

**What pqcgate does.** It runs in front of your server, on the port clients
connect to. For each connection it completes the TLS handshake, looks at which
key exchange was used, and then does what you chose for that protocol:

| Mode | What happens to a connection without post-quantum key exchange |
|---|---|
| `off` | Allowed, not checked |
| `report` | Allowed, and logged as a violation. Start here |
| `enforce` | Refused before it reaches your server |

Because pqcgate handles the TLS itself, clients that support post-quantum key
exchange get it even if your server software doesn't.

**What it covers.** Mail (SMTP in and out, submission, IMAP, POP3), XMPP, LDAP
and any service that uses TLS from the first byte, such as IMAPS or HTTPS. It
applies similar checks to DNSSEC and Kerberos, and audits IKEv2 and WireGuard
VPNs.

**Who it's for.** People who run those servers, on Linux or Windows. It
doesn't protect your own web browsing, and it isn't a VPN.

**What it can't do.** It checks how the connection is encrypted, not who is on
the other end. An attacker who intercepts a connection and speaks post-quantum
TLS on both sides passes the check; only a client that verifies the server's
certificate stops that. See [Limitations](#limitations).

> **Status: beta (`v0.2.0-beta.7`).** It has been tested against real Postfix,
> Dovecot, BIND, Unbound, MIT Kerberos, Prosody, OpenLDAP and strongSwan, and the
> attack bench passes. Its Windows arm64 build has never been run (see [Testing](#testing)).

It's a single program with no OpenSSL dependency, plus an optional desktop app
for [Windows](#windows-app-pqcgate-ui) and [Linux](#linux-app-pqcgate-ui).

## Install

| Your system | Go to |
|---|---|
| Windows | [Windows](#windows) |
| Debian, Ubuntu | [Debian / Ubuntu](#debian--ubuntu) |
| Fedora, RHEL, Rocky | [Fedora / RHEL / Rocky](#fedora--rhel--rocky) |
| Alpine | [Alpine](#alpine) |
| Another Linux, or no package manager | [From the release files](#from-the-release-files) |

Installing doesn't start the gateway. You set it up first: with the desktop
app's setup assistant, or by hand as in [First setup on Linux](#first-setup-on-linux).

### Windows

With [Scoop](https://scoop.sh):

```powershell
scoop install https://silvieon.github.io/pqcgate/scoop/beta/pqcgate.json
```

Then open **PQC Gate** from the Start menu. Its setup assistant asks what to
protect, writes the config and starts the gateway (see
[Windows app](#windows-app-pqcgate-ui)). `pqcgate.exe` itself is a command-line
program: double-clicking it only flashes a console window.

Without Scoop, use the `.zip` [from the release files](#from-the-release-files).

**The Windows programs aren't code-signed,** so Windows may warn about an
unknown publisher, or show "Windows protected your PC" the first time you run
one. Before you choose **More info > Run anyway**, check that the output of
`Get-FileHash` on the `.zip` you downloaded matches its line in `SHA256SUMS`.
Scoop checks this for you.

### Debian / Ubuntu

```sh
sudo install -d /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/pqcgate.gpg https://silvieon.github.io/pqcgate/pqcgate.gpg
echo "deb [signed-by=/etc/apt/keyrings/pqcgate.gpg] https://silvieon.github.io/pqcgate/apt beta main" | sudo tee /etc/apt/sources.list.d/pqcgate.list
sudo apt update && sudo apt install pqcgate
```

### Fedora / RHEL / Rocky

dnf asks you to confirm the [signing key](#package-channels-and-signing-keys)
on first use.

```sh
sudo curl -fsSLo /etc/yum.repos.d/pqcgate-beta.repo https://silvieon.github.io/pqcgate/rpm/pqcgate-beta.repo
sudo dnf install pqcgate
```

### Alpine

```sh
wget -qO- https://silvieon.github.io/pqcgate/pqcgate-packages.rsa.pub | sudo tee /etc/apk/keys/pqcgate-packages.rsa.pub >/dev/null
echo "https://silvieon.github.io/pqcgate/apk/beta" | sudo tee -a /etc/apk/repositories
sudo apk update && sudo apk add pqcgate
```

### First setup on Linux

**On a desktop,** also install `pqcgate-ui` from the same repository and open
**PQC Gate**. Its setup assistant writes the config and starts the service for
you (see [Linux app](#linux-app-pqcgate-ui)).

**On a server,** write the config yourself. This example puts pqcgate in front
of an IMAP server, on the usual IMAPS port, in `report` mode.

1. Add a certificate the `pqcgate` account can read. For a trial, make a
   self-signed one; mail clients will warn about it:

   ```sh
   sudo install -d -m 0750 -g pqcgate /etc/pqcgate/tls
   sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
     -subj "/CN=mail.example.com" \
     -keyout /etc/pqcgate/tls/privkey.pem -out /etc/pqcgate/tls/fullchain.pem
   sudo sh -c 'chgrp pqcgate /etc/pqcgate/tls/*.pem && chmod 0640 /etc/pqcgate/tls/*.pem'
   ```

2. Replace the contents of `/etc/pqcgate/pqcgate.yaml` with:

   ```yaml
   log: {file: /var/log/pqcgate/events.jsonl}
   status: {listen: "127.0.0.1:8787"}
   switches:
     implicit_tls: {mode: report}
   listeners:
     - name: imaps
       protocol: tls
       listen: "0.0.0.0:993"         # where clients connect
       backend: "127.0.0.1:1143"     # your IMAP server, without TLS, on this machine only
       cert: /etc/pqcgate/tls/fullchain.pem
       key: /etc/pqcgate/tls/privkey.pem
   ```

   Your IMAP server has to give up port 993 and listen on `127.0.0.1:1143`
   instead.

   > **Don't start the installed example config unchanged.** It listens for
   > every protocol, so use it as a reference. In 0.2.0-beta.4 and earlier it
   > also enforces on submission, IMAP and POP3, and switches inbound SMTP to
   > `enforce` on 2027-01-01. If your config started as a copy of it, check it
   > with `pqcgate status -c /etc/pqcgate/pqcgate.yaml -at 2027-01-04`.

3. Check the config and start the service:

   ```sh
   sudo pqcgate check -c /etc/pqcgate/pqcgate.yaml
   sudo systemctl enable --now pqcgate      # Alpine: sudo rc-update add pqcgate && sudo rc-service pqcgate start
   ```

4. Test it, then see who connects without post-quantum key exchange:

   ```sh
   pqcgate probe -starttls tls 127.0.0.1:993
   sudo pqcgate report -log /var/log/pqcgate/events.jsonl
   ```

Switch to `enforce` once the report shows nobody you need would be refused.
For a full mail server, see
[Deploying in front of Postfix + Dovecot](#deploying-in-front-of-postfix--dovecot-linux).

### Upgrading and removing

Upgrades come through your package manager (`apt upgrade`, `dnf upgrade`,
`apk upgrade`, `scoop update pqcgate`). They never overwrite a config you've
edited.

To remove pqcgate, use the package manager, `install.sh --uninstall`, or
`install.ps1 -Uninstall`. With the scripts, add `--purge` / `-Purge` to also
delete the config and logs.

What changed in each version: [CHANGELOG.md](CHANGELOG.md).

### From the release files

All files are on the [Releases](https://github.com/silvieon/pqcgate/releases)
page. Check them against `SHA256SUMS`. The `.rpm` and `.apk` files are signed
with the [keys below](#package-channels-and-signing-keys). In these commands,
replace `VERSION` with the release (for example `0.2.0-beta.7`).

- **Debian / Ubuntu:** `sudo apt install ./pqcgate_VERSION_amd64.deb`
- **Fedora / RHEL / Rocky:** `sudo dnf install ./pqcgate-VERSION.x86_64.rpm`
- **Alpine:** with the key installed as above, `sudo apk add ./pqcgate_VERSION_x86_64.apk`

**Any other Linux** (systemd, OpenRC, or no init system), from the `.tar.gz`

```sh
tar xzf pqcgate-VERSION-linux-amd64.tar.gz && cd pqcgate-VERSION-linux-amd64
sudo ./install.sh                # options: --start, --config FILE, --prefix DIR, --uninstall [--purge]
```

**Windows** (service), from the `.zip`, in an elevated PowerShell

```powershell
Expand-Archive pqcgate-VERSION-windows-amd64.zip .; cd pqcgate-VERSION-windows-amd64
powershell -ExecutionPolicy Bypass -File .\install.ps1     # options: -Start, -Config FILE, -Uninstall [-Purge]
```

This also installs the desktop app, with a **PQC Gate** Start menu entry for
all users. Or skip the script: run `pqcgate-ui.exe` from the extracted folder,
and its setup assistant does the same job.

arm64 files are next to the amd64 ones (`arm64` for deb, `aarch64` for rpm and apk).
The `pqcadv` attack tool is in the archives only; the packages and install
scripts leave it out.

### From source

Go 1.26 or newer; this installs the binary only, without a service or config:
`go install github.com/silvieon/pqcgate/cmd/pqcgate@latest`

How to build and test: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

### Package channels and signing keys

Packages are served from <https://silvieon.github.io/pqcgate/>. There are two
channels: `beta` gets every release, including prereleases, and `stable` gets
only final releases. Until 0.2.0 is final, only `beta` exists.

The apt and dnf repos are signed with this GPG key. Check its fingerprint
before you trust it:

```
pqcgate packages <silvieon@proton.me>
07F3 E61E 2F66 6B58 F13C  0346 8C09 BE45 0C21 DC97
```

The Alpine repo is signed with the RSA key `pqcgate-packages.rsa.pub`. Both
keys are also in [packaging/keys/](packaging/keys/).

## What "PQC-secured" means here, and what the switch can and cannot see

A session passes only if it is **TLS 1.3 with a hybrid post-quantum key exchange**
(by default `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).
Anything else fails: plaintext, TLS 1.2, or TLS 1.3 that settled on a classical
group such as plain `X25519` or `P-256`.

A receiving server **cannot tell** whether STARTTLS was stripped in transit,
or whether a hybrid key share was removed, versus a peer that simply doesn't
support it. Both look the same on the wire. So the switch doesn't try to detect
stripping. It refuses every session that didn't end up on TLS 1.3 + hybrid
ML-KEM, which covers the stripped cases along with everything else. Sending
mail out works the same way: the gateway runs STARTTLS to the remote MX itself
and won't hand over the envelope unless the negotiated group is a PQC hybrid.

Group checks don't authenticate the peer. On outbound, the default
`verify: none` matches normal opportunistic SMTP. That means an active attacker
who terminates TLS with their own ML-KEM-capable server still gets through.
Set `verify: pkix` where the destinations have real certificates. DANE and
MTA-STS aren't implemented in the gateway yet.

## Architecture: one layer over all protocols

```
                    ┌──────────────────────── pqcgate ─────────────────────────┐
 Internet ──:25────▶│ smtp adapter  ─┐                                         │──▶ Postfix 127.0.0.1:2525
          ──:587───▶│ submission    ─┤   shared policy core                    │──▶ Postfix 127.0.0.1:2587
          ──:143───▶│ imap adapter  ─┤   • switches (per protocol + global)    │──▶ Dovecot 127.0.0.1:1143
          ──:110───▶│ pop3 adapter  ─┼─▶ • allowlist (domains, CIDRs, expiry)  │──▶ Dovecot 127.0.0.1:1110
          ──:5222──▶│ xmpp adapter  ─┤   • schedule (dates + weekly windows)   │──▶ Prosody 127.0.0.1:15222
          ──:389───▶│ ldap adapter  ─┤   • decision + JSON event log           │──▶ slapd   127.0.0.1:1389
          ──:993…──▶│ implicit TLS  ─┤                                         │──▶ any implicit-TLS service
          ──:53────▶│ dns (DNSSEC)  ─┤                                         │──▶ Unbound / BIND resolver
          ──:88────▶│ kerberos      ─┘                                         │──▶ MIT / Heimdal / AD KDC
 Postfix ─:10025──▶ │ smtp-outbound ──▶ MX lookup, STARTTLS, group check ──────│──▶ remote MX :25
                    │ audits: strongSwan IKEv2 (swanctl), WireGuard (wg)       │
                    └──────────────────────────────────────────────────────────┘
```

Each adapter does three things. It handles the protocol's own STARTTLS step
(SMTP `STARTTLS`, IMAP `STARTTLS`, POP3 `STLS`, XMPP `<starttls/>`, LDAP
extended op `1.3.6.1.4.1.1466.20037`). It runs the TLS handshake itself, so the
negotiated group is visible. Then it asks the shared core for a decision. The
real server is only contacted once the session is allowed, and over loopback,
optionally with a PROXY protocol header so it still sees the client's address. Before
TLS, the adapters add STARTTLS to the capability list (and `LOGINDISABLED` for
IMAP when enforcing). After TLS, they remove it from the backend's answers.

I chose a gateway over a Postfix policy daemon or milter for two reasons.
Postfix doesn't pass the negotiated key-exchange group to policy servers or
milters. And a separate plug-in per server (Postfix, Dovecot, Prosody, slapd)
would mean separate policies. With the gateway, one config and one log cover
every protocol.

IKEv2 and WireGuard can't be proxied this way. They're covered by **audit
adapters** that use the same switches, allowlist, schedule and log. The IKEv2
audit reads `swanctl --list-sas`, and when enforcing it terminates IKE SAs
without ML-KEM. The WireGuard audit reads `wg show all dump` and only reports:
removing a peer would cut a live tunnel, and having a PSK doesn't prove the key
is post-quantum.

**DNSSEC and Kerberos** aren't TLS, so their adapters check something
different. Each one inspects every message, over both UDP and TCP.

- **DNSSEC (`protocol: dns`, switch `dnssec`).** The gateway sits in front of a
  validating resolver (Unbound, BIND, Knot Resolver) and asks it for DNSSEC
  records. Validators accept an answer if *any one* supported algorithm
  verifies (RFC 6840), so once classical signatures can be forged, a forged
  ECDSA signature is enough. The gate closes that at the policy level. Every
  answer RRset, or the denial-of-existence proof, must carry an RRSIG whose
  algorithm is listed in `defaults.dnssec_pqc_algorithms`, and the resolver
  must have set the AD bit. Refusals go out as SERVFAIL with an RFC 8914
  Extended DNS Error (code 1, with the reason). **IANA has not assigned any
  post-quantum DNSSEC algorithm yet, so the default list is empty.** That means
  every signed zone counts as classical today, and enforcing refuses all of
  them. Use report mode to see which zones depend on classical signatures. The
  tests use private-use algorithm 253 as a stand-in for a future PQ algorithm.
  The gate checks which algorithms are present; checking a PQ signature
  itself is the resolver's job once resolvers support one.
- **Kerberos (`protocol: kerberos`, switch `kerberos`).** The gateway sits in
  front of the KDC (port 88). Plain Kerberos runs on symmetric keys, which
  Grover's algorithm only weakens. The quantum risk sits in two places the gate
  can see in each AS-REQ/TGS-REQ:
  - **PKINIT** (certificate or smart-card logon) with Diffie-Hellman, ECDH or
    RSA key transport is refused while enforcing; ML-KEM PKINIT
    (draft-bokovoy-kitten-pkinit-pqc) passes. No KDC ships ML-KEM PKINIT yet,
    so enforcing blocks all PKINIT today.
  - **Encryption-type downgrade.** The client's first-choice etype must be AES
    (`defaults.kerberos_etypes`), and DES is never allowed. This catches a
    client configured for RC4, and an attacker who rewrites the
    unauthenticated request body to RC4.

  Refusals are KRB-ERROR `KDC_ERR_POLICY` (12) or `KDC_ERR_ETYPE_NOSUPP` (14)
  with the reason in e-text. PKINIT detection works by looking for the
  key-agreement OIDs in the PA-PK-AS-REQ, and FAST-armored contents aren't
  inspected.

## Switches

| switch | covers |
|---|---|
| `smtp_inbound` | listeners with `protocol: smtp` (MX, port 25) |
| `smtp_outbound` | `protocol: smtp-outbound` (Postfix relays to the gateway) |
| `submission` | `protocol: submission` (587) |
| `imap`, `pop3` | 143, 110 |
| `xmpp` | `xmpp-c2s` (5222), `xmpp-s2s` (5269) |
| `ldap` | 389 StartTLS |
| `implicit_tls` | any `protocol: tls` listener (465, 993, 995, 636, 5223, 443…) |
| `dnssec` | `protocol: dns` (53, UDP+TCP), in front of a validating resolver |
| `kerberos` | `protocol: kerberos` (88, UDP+TCP), in front of a KDC |
| `ikev2`, `wireguard` | audits |
| `global` | all of the above, including switches you never configured |

Modes:
- `off`: nothing is checked, but the TLS details are still logged.
- `report`: everything is allowed. Non-PQC sessions are logged as
  `verdict: violation`, and inbound mail gets an `X-PQC-Gate:` header. Any
  `X-PQC-Gate:` header that arrives from outside is removed first.
- `enforce`: non-PQC sessions are refused. Every switch defaults to `off`.

**The global "cover everything" switch.** It can only raise a protocol switch
(off → report → enforce), never lower one. It's `off` by default, and leaving it
there is the recommendation. Enforcing it today would refuse most real peers:
Microsoft 365, Proton, Yahoo and most gateways don't send hybrid key exchange
yet. Set it to `report` first and look at `pqcgate report`. A sensible use is a
schedule that tracks NIST IR 8547: report from 2030, enforce from 2035.

How each protocol refuses:

| protocol | non-PQC TLS | plaintext |
|---|---|---|
| SMTP in | `454 4.7.0` (or `554 5.7.0` with `reject: permanent`) to every command | `530 5.7.0 Must issue a STARTTLS command first` |
| SMTP out | `450 4.7.0` / `550 5.7.0` on RCPT (Postfix defers or bounces, with the reason in the DSN). The gateway tries the next MX first | same |
| IMAP | `* BYE [PRIVACYREQUIRED]` right after the handshake, before credentials | `NO [PRIVACYREQUIRED]` to LOGIN/AUTHENTICATE |
| POP3 | `-ERR [SYS/PERM]` after the handshake | `-ERR [AUTH]` to USER/AUTH |
| XMPP | `<policy-violation/>` stream error | same |
| LDAP | Notice of Disconnection, `strongerAuthRequired` | same |
| implicit TLS | connection closed after the handshake | n/a |
| DNS | SERVFAIL + Extended DNS Error 1 with the reason | n/a |
| Kerberos | KRB-ERROR 12 (classical PKINIT) or 14 (non-AES etype) | n/a |

`strict_handshake: true` goes further while enforcing: the gateway offers only
PQC groups, so classical clients fail at the handshake itself. Allowlisted IPs
are still offered classical groups.

## Allowlist

```yaml
allowlist:                      # global; each switch can add its own
  domains:
    - legacy.example            # exact
    - .bank.example             # domain + subdomains
    - {name: "*.vendor.example", until: "2027-06-30", note: "migration"}   # expires on the clock
  cidrs: [192.0.2.0/24, 2001:db8::1]
```

Allowlisted sessions are still logged (`verdict: allowlisted` plus the entry
that matched).
- **Outbound:** domains are matched against the recipient domain and the MX
  hostname.
- **Inbound:** domains are matched against forward-confirmed reverse DNS of the
  client IP. The EHLO name and envelope sender are never trusted, because anyone
  can forge them.
- **CIDRs:** matched before the handshake.

## Schedules from the system clock

```yaml
timezone: Europe/Berlin            # or Local; IANA zones are embedded, so this works on Windows too
switches:
  smtp_inbound:
    mode: off
    schedule:
      phases:                      # the latest phase whose start has passed wins
        - {from: "2027-01-01", mode: report}
        - {from: "2030-01-01", mode: enforce}
      windows:                     # weekly overrides while open (end < start runs past midnight)
        - {days: [sat, sun], start: "00:00", end: "24:00", mode: report}
```

Schedules are checked on every new session and every 15 seconds, and each
change is logged as a `switch_state` event. To preview any moment, run
`pqcgate status -c pqcgate.yaml -at 2035-01-01`.

## Connection limits

So that a few clients can't use up the gateway, it limits how many
connections are open at once. These are the defaults:

```yaml
limits:
  max_connections: 2000   # all listeners together
  max_per_client: 500     # per IPv4 address or IPv6 /64
```

`0` turns a limit off. Changes apply to new connections after a reload.
Connections from the machine itself count only towards `max_connections`. If
many users reach the gateway through one address (an office behind NAT, a load
balancer), raise `max_per_client`.

A connection over a limit is closed, on mail listeners with a temporary error
first. The log gets a `connection_limit` event, at most one every 10 seconds
per limit, with the number refused, and `connections` in the
[status endpoint](#status-endpoint) shows how many are open. For DNS and
Kerberos over UDP, `max_connections` limits the requests being answered at
once, and further requests are dropped.

An IMAP or POP3 client also has 3 minutes to send its first real command.
After that, the real server decides how long it may stay idle.

## Where the config lives

With no `-c`, `pqcgate` and the desktop apps look in this order and use the first
file that exists (`pqcgate config-path` prints the list):

1. `$PQCGATE_CONFIG`
2. `$XDG_CONFIG_HOME/pqcgate/pqcgate.yaml` (default `~/.config/pqcgate/pqcgate.yaml`)
3. each `$XDG_CONFIG_DIRS` entry (default `/etc/xdg`) + `/pqcgate/pqcgate.yaml`
4. `/etc/pqcgate/pqcgate.yaml`

On Windows: `$PQCGATE_CONFIG`, `%APPDATA%\pqcgate\pqcgate.yaml`, then
`%ProgramData%\pqcgate\pqcgate.yaml`. The systemd unit and the Windows service
pass `-c` explicitly, so a root service never picks up someone's `~/.config`
by accident.

## Logging and log reduction

Every session is one `decision` line, so a busy MX writes a lot. The `log`
section reduces that without hiding what matters. Yes, batching is the usual
answer. It's the same idea as syslog's "last message repeated N times",
Postfix's anvil summaries and the sampling/throttle filters in Envoy and
Fluent Bit. pqcgate combines four mechanisms and an off switch:

| setting | what it does |
|---|---|
| `batch: {interval: 60s, verdicts: [pass, allowlisted, off]}` | those decisions aren't written one by one. Every interval there's one `decision_summary` line per switch, protocol, verdict, group and reason, with `count`, `first`, `last`, `clients_distinct` and up to 5 sample clients. Pending counts are flushed on reload and shutdown. |
| `level: warn` | drops info lines (passes). Keeps refusals, violations and handshake failures. `error` keeps only backend and config errors. Lifecycle lines (`started`, `switch_state`, reloads, summaries) are always kept. |
| `sample: {pass: 100}` | keeps 1 in N individual lines per verdict, each tagged `sampled_1_in`. Applies to verdicts that aren't batched. |
| `rate_limit: {per_second: 500, burst: 1000}` | a token bucket over everything except lifecycle lines. Drops are counted and reported in a `log_dropped` line. |
| `enabled: false` | writes nothing at all |

Presets are a starting point (`reduction:`), and explicit settings override
them:

| preset | effect |
|---|---|
| `none` (default) | every event |
| `balanced` | passes, allowlisted and off batched every minute; max 500 lines/s |
| `quiet` | level warn; passes, allowlisted, off and violations batched every 5 min; max 100 lines/s |
| `off` | nothing written |

Each change writes a `log_settings` line, so a quiet stretch in the log can be
told apart from a summarized one. The gateway keeps per-switch and per-verdict
counters and the last `log.recent` decisions (default 200) in memory whatever
the log settings are, so `pqcgate report` loses detail with reduction on, but
the apps and the status endpoint don't. The counters reset when the gateway
restarts.

## Status endpoint

`status: {listen: "127.0.0.1:8787"}` (or `unix:/run/pqcgate/status.sock`)
serves `GET /status` (switches with their effective modes, listeners, the
allowlist, log settings and counters), `GET /recent?n=100`, and
`POST /reload`. It accepts only loopback addresses or a unix socket (the config
check enforces this), refuses requests whose Host header isn't a loopback name
(blocking DNS rebinding), and refuses `/reload` unless the request carries an
`X-Pqcgate` header and no `Origin` (blocking a web page that tries it). It's
off by default.

## Windows app (`pqcgate-ui`)

A native Windows window, built from the standard Win32 controls, so it looks
and behaves like any other Windows tool. It comes with every Windows install
(zip, Scoop, `install.ps1`).

**Opening it:** Start menu > **PQC Gate**, or run `pqcgate-ui.exe`.
(`pqcgate.exe` is the command-line program; double-clicking it only flashes a
console window.) Only one copy runs per user: opening it again brings up the
window that's already open.

**First run:** with no config yet, the setup assistant opens by itself. It
asks:

1. this computer (a Windows service) or just you;
2. which service to protect (inbound SMTP, submission, IMAP, ...);
3. the addresses: where the gateway listens, and where the real server
   moves to;
4. a certificate: yours, or a self-signed one for testing;
5. how strict to start (report is recommended), and whether to show PQC Gate
   in the notification area when you sign in (on for a first setup). If the
   gateway is just for you, that starts the gateway too. You get
   [notifications](#notification-area) only while the app is running.

It shows the config before writing it. Then it writes the config and installs
and starts the service, with a single UAC prompt. You can run it again later
from **File > Setup assistant**.

### The window

```
+-----------------------------------------------------------------------+
| File  Gateway  Help                                                   |
+--------------+--------------------------------------------------------+
| Overview     |                                                        |
| Switches     |   the selected page                                    |
| Allowlist    |                                                        |
| Listeners    |                                                        |
| Logging      |                                                        |
| Activity     |                                                        |
+--------------+--------------------------------------------------------+
| last message                               [Revert] [Save and reload] |
+-----------------------------------------------------------------------+
| gateway state      | service state     | config file (click: Explorer) |
+-----------------------------------------------------------------------+
```

The sidebar on the left switches pages (click, or the arrow keys):

- **Overview:** service state, gateway version, the config in use, the clock,
  log mode, session counters and listeners. When the gateway is down, it has
  **Start the gateway** and, if the config has none, **Turn on the status
  endpoint** (the app needs it to see the gateway).
- **Switches:** a mode (off, report, enforce) per switch, next to the mode in
  effect now. Raising the global switch asks first.
- **Allowlist:** add and remove domains and networks.
- **Listeners:** **Add**, **Edit** and **Remove**. The editor fills in the
  usual addresses for each protocol and only asks for what that protocol
  needs.
- **Logging:** everything in [Logging](#logging-and-log-reduction), plus the
  reduction counters.
- **Activity:** recent decisions, with a verdict filter and **Pause**.

Edits aren't written until you click **Save and reload** (Ctrl+S).
**Revert** throws them away. Saving checks the file with the gateway's own
parser, and won't save a file `pqcgate check` would refuse. It keeps the
previous version as `.bak`, writes atomically, then asks the gateway to
reload. Comments, blank lines, aligned columns and hand-wrapped lines are
kept; only the lines that changed are rewritten. Closing the window keeps
unsaved edits (the app stays in the notification area); **File > Exit** asks
before throwing them away.

The status bar at the bottom shows whether the gateway is reachable, the
service's state, and the config file in use. Click the file name to show it
in Explorer.

### Menus

| Menu | Items |
|---|---|
| **File** | Setup assistant; Open a config file (edit another file); Show the config folder; Save and reload (Ctrl+S); Revert to the saved file; Show in the notification area at sign-in; Start the gateway at sign-in; Notify me about connections without PQC; Exit |
| **Gateway** | Start, Stop, Restart; Install as a Windows service; Uninstall the Windows service; Open the event log |
| **Help** | Documentation (this page); About PQC Gate |

Every menu has the usual Alt keys (Alt+F, Alt+G, Alt+H).

With the system config (`C:\ProgramData\pqcgate`), the Gateway menu controls
the `pqcgate` service. With a per-user config (`%APPDATA%\pqcgate`), Start
runs the gateway in your session, without a service, until you stop it or
exit the app. To have it start again when you sign in, check **File > Start the
gateway at sign-in**. If a gateway is already running then, the app leaves it
alone.

### Notification area

Closing the window (X) keeps PQC Gate running as an icon in the notification
area. **File > Exit** quits it. The icon is green when a switch is enforcing,
blue when only reporting, and grey when the gateway is down, and a balloon
says when that changes. Click the icon to open the window. Right-click it for
Open PQC Gate, Start the gateway, Stop the gateway and Exit. With **File >
Show in the notification area at sign-in** checked, the app starts there
(`--tray`) when you sign in.

While the app runs, in its window or in the notification area, it notifies
you when a connection is refused, or allowed without PQC in `report` mode: the
first 3 seconds after it happens, counting everything in those 3 seconds, then
at most once every 5 minutes with the count since.
Click a notification to open the Activity page. To turn these off, uncheck
**File > Notify me about connections without PQC**. A session that an attacker
intercepts while speaking PQC on both sides counts as PQC, so it isn't
announced.

### Administrator rights

The app runs as you, not as an administrator. Windows asks for approval (UAC)
only for:

- saving `C:\ProgramData\pqcgate\pqcgate.yaml`;
- installing, starting, stopping or removing the service.

The elevated part (`pqcgate-ui.exe --elevated-job`) only ever writes that one
config path and files under `C:\ProgramData\pqcgate`.

### Command line

```powershell
pqcgate-ui                       # the installed service's config, else the usual search order
pqcgate-ui -c D:\pqc\test.yaml --page switches   # pages: overview switches allowlist listeners logging activity
pqcgate-ui --setup                # open the setup assistant
pqcgate-ui --tray                 # start in the notification area, no window
pqcgate-ui --tray --start-gateway # ... and start the gateway, unless one is running or the service is installed
pqcgate-ui --status 127.0.0.1:8787   # another status endpoint than the config's status.listen
```

## Linux app (`pqcgate-ui`)

A GNOME app (GTK 4 + libadwaita), light or dark as your desktop is set. It
has the same pages as the [Windows app](#windows-app-pqcgate-ui): overview,
switches, allowlist, listeners (with an editor), logging and activity, in a
sidebar like GNOME Settings. It needs libadwaita 1.1 or later (Ubuntu 22.04,
Debian 12, Fedora, Alpine 3.22). Open **PQC Gate** from the app grid.

```sh
sudo apt install pqcgate-ui        # dnf install pqcgate-ui, apk add pqcgate-ui (same repositories as pqcgate)
pqcgate-ui                          # the usual search order; or: pqcgate-ui -c FILE --page listeners
pqcgate-ui --setup                  # the setup assistant
```

Saves work as in the Windows app: the edited file is checked with
`pqcgate check` first, the previous one is kept as `.bak`, the write is
atomic, and the gateway is asked to reload. With `python3-ruamel.yaml`
(installed with the package on Debian, Ubuntu and Fedora), comments and
layout are kept. With PyYAML only (Alpine), comments are lost.

The app runs as you. The system config, `/etc/pqcgate/pqcgate.yaml`, is
readable only by root and the `pqcgate` group, so the app shows **Unlock**
first. Unlocking, saving it, and starting, stopping or enabling the service
run `pqcgate-ui-helper` through `pkexec`, and polkit asks for an
administrator password (remembered for a few minutes). The helper only
ever writes that one file, after the gateway's own check, and a self-signed
certificate pair in `/etc/pqcgate`.

**Setup assistant:** opens with `--setup`, from the main menu, or when there's
no config anywhere. It asks the same questions as on Windows. "For this
computer" writes `/etc/pqcgate/pqcgate.yaml` and enables and starts the
service, with one password prompt. "Just for me" writes
`~/.config/pqcgate/pqcgate.yaml` and runs the gateway while the app is open.
Ports below 1024 aren't available that way, so it suggests 20000 + the port
(20025 for SMTP).

There's no tray icon, because GNOME doesn't have a tray.

**From a source checkout** (other distros): `ui/install.sh` installs into
`~/.local` (or `/usr/local` with `--system`) and builds the helper if Go is
installed. It needs `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1` and
`python3-ruamel.yaml` (Fedora: `python3-gobject gtk4 libadwaita
python3-ruamel-yaml`).

**Styling:** the app's `style.css` uses libadwaita's colors, so it follows the
light and dark styles. `~/.config/pqcgate/ui.css`, then `--css FILE`, are
loaded on top. The classes are listed at the top of `style.css`.

## Deploying in front of Postfix + Dovecot (Linux)

1. Install pqcgate (see [Install](#install)) and edit
   `/etc/pqcgate/pqcgate.yaml`. Packaged installs also put the snippets below
   under `/usr/share/doc/pqcgate/examples/`.
2. Postfix: apply `deploy/postfix/*.snippet`. smtpd moves to 127.0.0.1:2525
   with `smtpd_upstream_proxy_protocol=haproxy`, and outbound mail goes to the
   gateway with `pqcgate_destination_recipient_limit = 1`.
3. Dovecot: copy the file for your version (`dovecot --version`) to
   `/etc/dovecot/conf.d/`: `deploy/dovecot/99-pqcgate-2.4.conf` for 2.4 and
   later, which Debian 13 has, or `deploy/dovecot/99-pqcgate.conf` for 2.3. It
   sets up loopback listeners with `haproxy = yes`. With the wrong one, Dovecot
   doesn't start; `doveconf -n` shows the error.
4. Run `pqcgate check -c /etc/pqcgate/pqcgate.yaml`, then
   `systemctl enable --now pqcgate` (or `sudo ./install.sh --start` from the
   archive).
5. Start with every switch on `report`. After a week, run
   `pqcgate report -log /var/log/pqcgate/events.jsonl` to see who would break.

Reloading: `systemctl reload pqcgate` (SIGHUP), or just save the file. The
gateway notices the change within 15 seconds, which is the only reload method on
Windows. Switch, allowlist, schedule, group and certificate changes apply
straight away. Changed listen addresses need a restart.

## Windows service

**Windows Firewall:** the installer doesn't open any ports, and Windows blocks
incoming connections by default. If other machines should reach the gateway,
allow its ports in an elevated PowerShell, for example:

```powershell
New-NetFirewallRule -DisplayName 'PQC Gate' -Direction Inbound -Action Allow `
  -Program "$env:ProgramFiles\pqcgate\pqcgate.exe" -Protocol TCP -LocalPort 25,993
```

DNS and Kerberos listeners need a second rule with `-Protocol UDP`. The
firewall doesn't limit how many connections a client opens; the gateway's own
[limits](#connection-limits) do.

The [Windows app](#windows-app-pqcgate-ui) does everything in this section from
its Gateway menu and setup assistant. From the command line:

`install.ps1` (see [Install](#install)) copies `pqcgate.exe` and
`pqcgate-ui.exe` to `C:\Program Files\pqcgate`, adds a Start menu entry,
and puts the folder on PATH. It writes the example config
to `C:\ProgramData\pqcgate\pqcgate.yaml` with Windows paths, and limits
changes in that folder to Administrators and SYSTEM, because the service runs
as LocalSystem. Other users can read the config and the log, but not the `tls`
folder: keep private keys there. The service also removes ordinary users'
access to any key its config names under `C:\ProgramData\pqcgate`; a key kept
elsewhere is yours to protect. The script then registers the `pqcgate`
service. The service stays **Manual** until you start it with `-Start`, after
which it's Automatic.
Rerunning the script upgrades in place: it stops the service and closes the app,
replaces the binaries, keeps the config, and restarts the service if it was
running.

Without the script, the service is the binary's own subcommand (elevated):

```powershell
pqcgate service install -c C:\ProgramData\pqcgate\pqcgate.yaml
pqcgate service start          # also: stop, uninstall
```

The service runs as `pqcgate.exe service-run -c <config>`. Logs go to the
`log.file` set in the config.

## Other commands

- `pqcgate probe -starttls smtp|imap|pop3|xmpp-c2s|xmpp-s2s|ldap|tls [-groups all|pqc|classical] host:port`
  tests any server and prints the TLS version, group, and whether it counts as
  PQC.
- `pqcgate report -log events.jsonl` summarizes sessions by switch, verdict and
  group. It counts `decision_summary` lines by their `count`.
- `pqcgate config-path` shows the config search order and which file is used.

## Attack bench (`pqcadv` + containers)

`pqcadv` is an on-path attacker for testing. It **refuses any listen or target
address that isn't loopback, private (RFC 1918 / RFC 4193) or link-local**, so
it can't be pointed at the Internet. Attacks:

| protocol | attacks |
|---|---|
| SMTP | `strip` (drop STARTTLS from EHLO), `block` (answer STARTTLS with 454), `downgrade` (remove hybrid groups and key shares from the ClientHello), `intercept` (terminate TLS with the attacker's own certificate) |
| IMAP, POP3, XMPP | `strip`, `block`, `downgrade` |
| LDAP | `block` (refuse the StartTLS extended op), `downgrade` |
| implicit TLS | `downgrade`, `intercept` |
| DNS | `rrsig-strip` (remove the PQ-algorithm RRSIGs, keep AD), `ad-forge` (remove all RRSIGs, set AD) |
| Kerberos | `etype-downgrade` (rewrite the requested etypes to RC4) |

`test/bench/bench.sh` builds three images from one Dockerfile (`gateway`,
`adversary`, `testkit`) and puts a client, the adversary, the gateway and
deliberately vulnerable servers on an **internal** Docker network (no route
off the host). Each attack runs twice, against the vulnerable server directly
and through the gateway, and the bench checks whether the client's secret
reached the server. The clients behave like real MTAs and mail clients: they
use TLS if offered and otherwise fall back to plaintext, including after a
failed handshake.

Results (`docs/test-results/attack-bench-containers.txt`):
- **Blocked through the gateway:** every strip, block and downgrade attack on
  SMTP in and out, IMAP, POP3, XMPP and LDAP; the implicit-TLS downgrade; both
  DNSSEC attacks; and the Kerberos etype downgrade. Without the gateway the
  same attacks delivered the secret in plaintext, or got an RC4-only request or
  a forged-AD answer accepted.
- **Not blocked, by design: `intercept`.** An interceptor that speaks PQC on
  both sides looks like a normal PQC client to the gateway. Only a client that
  verifies the server certificate stops it (DANE, MTA-STS or PKIX), and the
  bench shows such a client aborting. This is the same limitation described
  above for `verify: none`.

## Testing

What was run, and the results in `docs/test-results/`:

| where | what | result |
|---|---|---|
| Linux host | `go test ./...` (policy, every adapter end to end, outbound MX walk, audits, log reduction, status endpoint), race detector on logx and gateway, panel unit tests (`ui/tests`) | all pass |
| Linux host | an independent client (Python + OpenSSL 3.5.9) against the gateway | hybrid accepted; X25519 and P-256 refused; a Postfix-3.11-style client (supports hybrid, sends only an X25519 key share) was moved onto X25519MLKEM768 by a HelloRetryRequest |
| Ubuntu 24.04 container | **real Postfix 3.8 + Dovecot 2.3.21** behind the gateway; inbound, outbound via Postfix, IMAP, POP3, reload, allowlist, schedule; `openssl s_client` (3.0, classical only) as a real legacy client | 23/23 |
| Ubuntu 22.04 container | the same with Postfix 3.6.4 + Dovecot 2.3.16 | 23/23 |
| Debian 13 | the same with Postfix 3.10.13 + Dovecot 2.4.1; the legacy client is `openssl s_client` 3.5 limited to P-256 | 23/23 |
| Ubuntu 24.04 and 22.04 containers | **real BIND 9 + Unbound** (zone signed with ECDSAP256SHA256) and **real MIT Kerberos KDC + kinit** behind the gateway, report/enforce/allowlist, and `pqcadv` etype downgrade against real kinit | 12/12 each |
| Ubuntu 24.04 (GTK 4.14) and 22.04 (GTK 4.6) containers, Xvfb | **GTK panel** driving the real widgets against a running gateway (switch change, global-switch confirmation, allowlist add, log preset, save → `pqcgate check` → reload, verified via the status endpoint; comments kept); dark theme + `ui.css`; **XDG lookup** (`~/.config`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, `PQCGATE_CONFIG`); **log reduction on the live log** (40 passes → 1 summary of 40, level warn, sampling 1-in-5, rate limit with `log_dropped`, log off with counters still moving) | 25/25 each |
| Debian 12, Debian 13, Rocky 9, Fedora 42, Alpine 3.22, Ubuntu 24.04/22.04 containers | static binary: full Go test suite + inbound/outbound smoke test | 14/14 each |
| Windows build under Wine 9.0 (in an Ubuntu container) | windows/amd64 Go test suite, gateway with Windows paths and an IANA zone, inbound/outbound, DNSSEC, Kerberos, `pqcadv.exe` downgrade blocked, log batching, status endpoint + reload, config search, schedule, file-watch reload, **service install/start/stop/uninstall** | 34/34 (see the Wine note below) |
| Internal Docker network | attack bench: client, adversary, gateway and vulnerable servers in separate containers | 45 pass, 0 fail, 2 known limitations (`intercept`) |
| **Real Windows 10 22H2 host** (0.2.0-beta.1) | `go test ./...`, race detector on logx and gateway, cross-build and vet for linux/windows/darwin; `test/integration/windows.ps1`: all six Go test suites, config with Windows paths and an IANA zone, inbound PQC/classical/plaintext, outbound PQC/classical/allowlisted, event log, schedule, file-watch reload; panel unit tests | 16/16 (non-elevated, so the service section was skipped); unit tests all pass |

Wine note: Wine 9.0 doesn't implement the `SIO_UDP_NETRESET` socket option,
and Go's Windows `net` package requires it for every UDP socket. So for the
Wine run only, the Windows binaries were built with a toolchain copy that
ignores that one error. Release binaries use the stock toolchain, and real
Windows supports the option.

CI (`.github/workflows/ci.yml`, GitHub Actions) runs on every push. As of
0.2.0-beta.1 it passes on:
- **Windows Server 2022 and 2025:** `windows.ps1` elevated, including service
  install, start, PQC mail through the service, stop and uninstall (22/22 each).
- **Ubuntu 22.04 and 24.04:** the Go tests, the race detector, the panel's
  unit tests, real Postfix + Dovecot (23/23), and the GTK panel under Xvfb
  (25/25).
- **Debian 13:** real Prosody 13.0 (client logins, and messages from another
  Prosody), OpenLDAP 2.6 with `ldapsearch`, and two strongSwan 6.2 with and
  without ML-KEM (19/19).

Not tested:
- **Real PKINIT.** The PKINIT check was tested with crafted AS-REQs carrying
  each key-agreement type, not a smart-card logon against a real KDC.
- **IKEv2 and WireGuard attacks.** These are audits, not proxies, so the bench
  has no attacks for them. The WireGuard audit hasn't been run against a real
  WireGuard interface.
- arm64 on Windows: cross-compiled but not run. (The release workflow installs
  and starts the Linux arm64 packages.)
- The Linux app's polkit steps (unlocking and saving the system config,
  service control, the "for this computer" setup): they need someone to type
  a password. CI runs the helper itself as root, and the app and its "just
  for me" setup under Xvfb.
- The Windows app's UAC steps: saving the ProgramData config, service
  actions, and the "this computer" setup. They need someone to click the UAC
  prompt, so neither CI nor the non-elevated local run covers them. CI's
  `install-windows.ps1` covers installing the app and upgrading while it's
  open.

## What stays the same in 1.x

This promise starts with 1.0. Until then, anything can still change, and the
[changelog](CHANGELOG.md) says what did.

From 1.0 on, in every 1.x release:

- **Commands:** `pqcgate` and `pqcgate-ui` commands and options keep their
  names and meaning.
- **Log events:** event names, and the names and meaning of their fields, stay
  the same.
- **Config:** a config that works in 1.0 keeps loading and means the same.

New commands, options, events, fields and settings can be added, so log
parsers should ignore what they don't know.

**Security defaults are the exception.** The default for a setting you left out
can become stricter, for example when a key exchange group is no longer
considered safe. The changelog will say so.

**Not covered:**

- the text that commands print for people to read, and the wording of
  messages inside log events;
- the status endpoint's JSON;
- the `pqcadv` attack tool;
- the WireGuard audit, with its settings and events. It is experimental: it
  hasn't been tested against a real WireGuard interface yet.

## Limitations

- **TLS ends at the gateway.** Keep the backends on loopback or the same host.
  Client certificates (XMPP s2s certificate auth, SMTP client certs) don't
  reach the backend.
- **SMTP:** CHUNKING/BINARYMIME aren't advertised. Outbound handles one
  destination domain per transaction, so set Postfix's recipient limit to 1 as
  in the snippet.
- **XMPP between servers:** Prosody 13 offers other servers only classical key
  exchange unless its config says otherwise, even with an OpenSSL that supports
  ML-KEM. Expect to refuse most servers when you enforce `xmpp` on port 5269.
- **LDAP clients may not show why they were refused.** OpenLDAP's tools only
  say "Can't contact LDAP server"; the gateway's log has the reason.
- **IKEv2 enforce** tears an SA down after it is established. The real fix is
  proposals that require ML-KEM (`deploy/strongswan/swanctl-pqc.conf`); the
  audit catches anything that slips through.
- **DNSSEC enforce today refuses every signed zone** (there are no PQ
  algorithms yet) and every unsigned one. Allowlist zones, or keep the switch
  on report.
- **Authentication is still classical.** Certificates and DNSSEC still use
  RSA/ECDSA. That's fine against harvest-now-decrypt-later, but not against a
  future forger. NIST IR 8547 retires those signatures on the same 2030/2035
  clock.

## Reporting a security problem

Please report it privately: see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
