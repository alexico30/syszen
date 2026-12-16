# Changelog

## Unreleased

- Coalesce chronic IO PSI wakeups and rate-limit incident recording so the idle daemon does not repeatedly perform full process scans or flood `incidents.jsonl`.
- Exclude the foreground application scope from stutter CPU/IO/reclaim actions, cache heavy `/proc` enrichment briefly, and make verified rollbacks reliably teach Policy Memory.
- Honor `game_whitelist` and `protect_whitelist` on Linux with the same config keys as Windows; warn on duplicate or unreadable config entries.
- Require an interactive-user UID for helper zram/gaming-hardware actions without letting zram maintenance claim hardware ownership.
- Sandbox the user systemd service, make `make check` enforce formatting and clippy, and align CI/release handling for `main`, `my-pc`, and `windows` branches.
- On Windows, honor whitelist classification in daemon snapshots, exclude the foreground app from stutter actions, throttle profile/runtime JSON writes, prune stale process tracking, and harden the release/autostart PowerShell scripts.
- Add a Windows bootstrap installer and prerequisites-first README so Git, Rust/MSVC, the `windows` checkout, config, build, and logon task can be set up with one PowerShell command.

## v1.0.0 (2026-12-16)

First stable public release of `syszen` — built from the ground up in **zero-dependency pure-std Rust** (`0` external crates, `--offline --locked`).

### Core Architecture & Control Engines
- **Event-driven user daemon (`syszen daemon`)**: sleeps on `epoll` (`timerfd`, `signalfd`, `POLLPRI` PSI pressure triggers, `inotify` on `app.slice` for instant game/compile launch detection).
- **Socket-activated privileged helper (`syszen-helper`)**: communicates over `AF_UNIX` `SOCK_SEQPACKET` with `SO_PEERCRED`, `pidfd` (`SCM_RIGHTS`), `starttime` verification, `VmLck` guard, strict systemd sandboxing, and automatic heartbeat/disconnect rollback.
- **7-Axis Stutter DNA (`src/stutter.rs`)**: decomposes latency events across `cpu_runqueue_contention`, `direct_reclaim_stall`, `swap_thrash_refault`, `vram_gtt_spill`, `io_wait_contention`, `irq_dpc_latency`, and `thermal_limit` using `schedstat` (`run_delay`), PSI, `vmstat`, DRM/VRAM telemetry, and counterfactual Difference-in-Differences against the `psi_irq` control channel.
- **Causal Policy Memory (`src/profile.rs`)**: tracks outcome-driven action effectiveness per app (`profiles.tsv` `pol1=`) with 21-day half-life decay, LCB/UCB shrinkage (`W0 = 2.0`), 14d/30d suppression of counterproductive actions, and 3-session dose escalation.
- **WorkloadPhase State Machine (`src/policy.rs`)**: distinguishes active `Gameplay`, `Loading`, `ShaderCompile`, and `MenuIdle` states to protect loading screens from counter-productive memory trimming.
- **Predictive PSI + Refault PD Governor (`src/policy.rs`)**: smooth predictive pressure response with instant halt whenever `workingset_refault_anon > 100 pages/s`.
- **Core/SMT + IRQ `cpuset` Steering (`src/topology.rs`, `src/cgroup.rs`)**: builds `OnceLock<CpuTopology>` (`SMT`, `L3`, hybrid `P+E` scoring) and reads `/proc/interrupts` deltas to steer background scopes onto quieter cores while respecting foreign `cpuset` settings via RAII restore.
- **Thermal-Trajectory Horizon Governor (`src/policy.rs`)**: computes thermal time-to-limit (`TTL <= 60s / 30s / 15s`) and applies graduated pre-emptive throttling before hitting hard `83°C` backoff.
- **MangoHud + DRM `fdinfo` + Logistic `ResponsivenessRisk` (`src/telemetry.rs`)**: dynamic MangoHud CSV tailing (when present) and Linux DRM client metrics combined into a `0–100` responsiveness risk score.

### Observability, UI & Tooling
- **Live IPC & Telemetry Snapshots**: `$XDG_RUNTIME_DIR/syszen-state.json`, `syszen-stutter.json`, `syszen-telemetry.json`, plus append-only `incidents.jsonl` Flight Recorder.
- **Built-in Web Cockpit (`syszen ui` + `assets/cockpit.html`)**: localhost-only `127.0.0.1` HTTP server with SSE live streaming (`/api/events`), `?mini=1` Mini-HUD, DNS-rebinding `Host` protection, `#token=` auth, strict CSP, and standalone `syszen export-html`.
- **Cinnamon Desktop Applet (`packaging/cinnamon/syszen@local`)**: panel indicator displaying live mode, Stutter DNA peak, and Responsiveness Risk (`make install-applet`).
- **Full Diagnostic CLI**: `status`, `watch` TUI, `doctor`, `latency`, `history`, `explain [last|live|policy|<ts>]`, `bench` (ABBA scheduler contention benchmark), `config <check|show|init>`, `completions <bash|zsh|fish>`, `report`, `clean`.
- **Zero-Alloc Hot Path**: streamed `/proc/<pid>/stat` parser without extra per-PID file opens, `OnceLock` static hardware caches, and reused scratch buffers (~`4 MiB` daemon RSS, ~`2.5 MiB` helper RSS).
- **Atomic `SIGHUP` Config Reload**: rejects invalid configurations without interrupting running policy enforcement.

### Multi-Branch Support
- **`main`**: portable `x86_64` Linux build, auto-scaled memory thresholds (`0 = auto`), generic distro/sensor discovery.
- **`my-pc`**: tuned CachyOS profile for Ryzen 7 7800X3D (`-C target-cpu=znver4`), RX 6700, `sched_ext`, and hybrid ZRAM.
- **`windows`**: native pure-std Win32 FFI port (`EmptyWorkingSet`, `EcoQoS`, `SetPriorityClass`, `timeBeginPeriod` / High-Res Waitable Timer RAII, PowerShell scheduled task installer & Web Cockpit).
