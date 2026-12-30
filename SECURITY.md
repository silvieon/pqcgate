# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue: open the repository's
[Security tab](https://github.com/silvieon/pqcgate/security) and choose
**Report a vulnerability**. Only you and the maintainer can see the report.

Useful to include:

- the version (`pqcgate version`) and operating system;
- the config, with names, addresses and keys removed;
- the steps, or a packet capture, that show the problem.

pqcgate has one maintainer, so please allow a week for a first answer. Once a
fix is released, the report is published as a security advisory. You are
credited in it unless you'd rather not be.

## Supported versions

Only the newest release gets security fixes. While pqcgate is in beta, that is
the newest beta.

## What counts

For example:

- a session without post-quantum key exchange that is allowed while its switch
  enforces and its peer isn't on the allowlist;
- a way to read private keys, change the config, or gain rights through the
  service, the installers or the desktop apps;
- a way for a client to crash the gateway or use up its resources despite the
  `limits` in the config.

These are known and documented, so they don't need a report: an attacker who
speaks post-quantum TLS on both sides passes the check, and certificates and
DNSSEC signatures are still classical. See
[Limitations](README.md#limitations).
