# Security Policy

## Threat Model & Hardening Boundaries

`syszen` splits privileges strictly between two binaries:
- **`syszen`** (unprivileged user daemon & CLI): manages only the user's own `cgroup v2` subtree, reads public `/proc`/`/sys` telemetry, and serves optional localhost Web Cockpit telemetry (`127.0.0.1` only, `Host` allowlist against DNS-rebinding, constant-time `#token=` check, strict `Content-Security-Policy`).
- **`syszen-helper`** (privileged system daemon via systemd socket activation): authenticates callers over `AF_UNIX` `SOCK_SEQPACKET` using `SO_PEERCRED` + `pidfd` (`SCM_RIGHTS`) + `/proc/<pid>/stat` `starttime` verification, refuses `VmLck > 0` locked processes, validates all write targets against fixed allowlists, and enforces automatic heartbeat/disconnect rollback inside a hardened systemd sandbox.

## Reporting a Vulnerability

If you discover a privilege escalation, TOCTOU, symlink, DNS-rebinding, or crash vulnerability:
1. **Do not** open a public issue with exploit details before coordination.
2. Open a private GitHub Security Advisory on the repository or contact the maintainer directly with reproduction steps and `syszen report` output.
