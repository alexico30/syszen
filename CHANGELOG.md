# Changelog

## v1.0.0 (2026-12-16)

First public release of `syszen` rewritten cleanly in zero-dependency pure-std Rust.

### Added
- **Event-driven user daemon** (`syszen daemon`) using `epoll`, `timerfd`, `signalfd`, `POLLPRI` PSI triggers, and `inotify` on `app.slice`.
- **Socket-activated privileged helper** (`syszen-helper`) over `AF_UNIX` `SOCK_SEQPACKET` with `SO_PEERCRED`, `pidfd` (`SCM_RIGHTS`), `starttime` verification, `VmLck` guard, and strict systemd sandboxing.
- **Live state IPC snapshot** (`$XDG_RUNTIME_DIR/syszen-state.json`) powering `syszen status`, `syszen watch`, and `syszen doctor`.
- **Per-app working-set learning** (`~/.local/state/syszen/profiles.tsv`) with EWMA tracking, refault-sensitivity marking, and bounded `memory.low` protection.
- **Auto-scaled RAM thresholds** (`0 = auto`) adapting to total system memory, plus multi-vendor CPU/GPU sensor discovery.
- **Thermal hysteresis guard** in Gaming mode and idle ZRAM recompression (`lzo-rle` -> `zstd`).
- **Diagnostic CLI suite**: `status`, `watch`, `doctor` (`OK`/`WARN`/`SKIP`/`FAIL`), `latency`, `history`, `explain`, `config check|show|init`, `clean --dry-run|--apply`.
- **Atomic `SIGHUP` config reload** rejecting invalid configurations while preserving active settings.
