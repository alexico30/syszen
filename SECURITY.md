# Security Policy

## Threat Model & Hardening Boundaries

`syszen` splits privileges strictly between two binaries:
- **`syszen`** (unprivileged user daemon & CLI): manages only the user's own `cgroup v2` subtree, reads public `/proc`/`/sys` telemetry, and serves optional localhost Web Cockpit telemetry (`127.0.0.1` only, `Host` allowlist against DNS-rebinding, constant-time `#token=` check, strict `Content-Security-Policy`).
- **`syszen-helper`** (privileged system daemon via systemd socket activation): authenticates callers over `AF_UNIX` `SOCK_SEQPACKET` using `SO_PEERCRED` + `pidfd` (`SCM_RIGHTS`) + `/proc/<pid>/stat` `starttime` verification, refuses `VmLck > 0` locked processes, validates all write targets against fixed allowlists, and enforces automatic heartbeat/disconnect rollback inside a hardened systemd sandbox.

Global hardware actions have a single non-root owner. System accounts below UID 1000 cannot request them, another ordinary user cannot replace or reset the active owner's boost, and the boost is restored after the heartbeat timeout. ZRAM global actions use the same authorization boundary without taking ownership of the gaming hardware boost.

Restore is conservative and crash-aware. Before the first Linux cgroup mutation, the daemon writes a runtime write-ahead journal containing the boot ID, scope identity (relative path plus `st_dev`/`st_ino`), originals, previous values, and intended values for cgroup fields, `io.latency`/`io.max`, and `cpuset.cpus`. After `SIGKILL` or a crash, recovery runs after the daemon lock and before new policy; it restores only values that still match what `syszen` wrote, preserves foreign changes and recreated scopes, and keeps failed restores pending for a later retry. The helper similarly journals EPP, AMD GPU level/profile, watermark, and THP originals in `/var/lib/syszen/hw-state` under a systemd `StateDirectory` with mode `0600` and boot-ID validation, writes the journal before the first hardware mutation, fails closed if the journal cannot be written, and recovers before accepting clients. A newer value set by an administrator or another tool is preserved instead of being overwritten by a stale snapshot.

Deferrable-scope freezing is bounded by configuration and policy guardrails, excludes protected and whitelisted work, uses a duty cycle with staggered resume, and is cleared on mode transitions, configuration changes that disable it, dry-run, shutdown, or rollback. It never uses process injection, remote memory access, or unconditional process termination.

On Windows, `syszen` runs as a limited interactive Scheduled Task rather than as a privileged service. Priority, EcoQoS, timer-resolution, and working-set changes are applied only through documented Win32 APIs to processes the current user can open, with saved state restored on mode exit and shutdown where Windows still permits access. The PowerShell bootstrap is a trust boundary: it can install Git, MSVC Build Tools, and Rust through `winget`/`rustup`, clone or fast-forward the repository, build locally, preserve an existing configuration, and register the Scheduled Task. Review the script and run it only from the official repository source you intend to trust.

The helper socket is mode `0666` deliberately: the daemon is a per-user service and no dedicated `syszen` group is provisioned, so any desktop user must be able to connect, and tightening the mode without group provisioning would break the daemon's access. Connection alone grants nothing. Every request is strictly validated per command (magic, version, flags, field ranges and attached-descriptor rules) before authorization, rate limiting or any side effect; malformed, truncated or oversized packets are rejected without changing state. Expensive work is flood-bounded: `process_madvise` has a per-peer token bucket, ZRAM compact/recompress and a fresh hardware apply have cooldowns returning `EAGAIN` (which the daemon treats as a batch-stopping backoff), while ping, the current owner's heartbeat and restore are exempt so rollback is never delayed.

## Supported Versions

Only the latest published release is supported with security fixes. Older releases should upgrade before reporting an issue that may already be fixed.

## Reporting a Vulnerability

If you discover a privilege escalation, TOCTOU, symlink, DNS-rebinding, or crash vulnerability:
1. **Do not** open a public issue with exploit details before coordination.
2. Open a private GitHub Security Advisory on the repository or contact the maintainer directly with reproduction steps and `syszen report` output.
