<img src="../assets/design.svg" width="100%" alt="Architecture">

[← syszen](../README.md) · [Релизы](https://github.com/alexico30/syszen/releases) · [Issues](https://github.com/alexico30/syszen/issues)

# syszen — Next-Level Systems Architecture (Big Tech Roadmap)

This document captures the production systems design developed for **syszen** while keeping **zero external Rust crates** (`std`-only + minimal OS FFI) and strict **anti-cheat safety** (never injecting DLLs/`LD_PRELOAD`, Vulkan layers, `ptrace`, or remote memory reads).

---

## Implemented Foundation (v1.x)

### 1. Outcome-Driven Per-App Causal Policy Memory ([`src/profile.rs`](../src/profile.rs))
- **Tuple model:** Each `(app_key, cause, action)` cell stores exponentially decayed sufficient statistics (`W`, `mean_reward`, `m2`, Beta-Bernoulli `alpha`/`beta`, `consecutive_failures`, `decisive_failures`, `escalation_level`, `distinct_sessions`, `cooldown_until_unix`).
- **21-day half-life decay:** Effective evidence weight `W`, deviance `m2`, and Beta pseudo-counts decay exponentially over elapsed days without zeroing observed sample means until shrinkage pulls weak/old cells toward zero (`W0 = 2.0`).
- **Safety asymmetry (`LCB` vs `UCB`, 80% one-sided z = 1.28):**
  - **Suppression:** Only when `W >= 1.25`, `decisive_failures >= 2`, `shrunk_mean < -5.0%`, and optimistic `UCB < 0%` -> 14-day cooldown, followed by a single lowest-dose probation test (extended to 30 days on repeat failure). A verified rollback always reaches policy memory with quality at least `0.65`, even if the Diff-in-Diff quality estimate is noisy.
  - **Escalation:** Only when `W >= 2.85`, pessimistic `LCB > +8.0%`, `p_success >= 65%`, `consecutive_failures == 0`, and `distinct_sessions >= 3` -> step up dose (`cpu.weight` `20 -> 15 -> 10`, `io.weight` `40 -> 20 -> 10`, `memory.reclaim` `64M -> 128M -> 192M`). Decisive failure immediately resets escalation to level `0`.
- **Backwards-compatible `profiles.tsv`:** Appends `pol1=...` trailing columns while preserving the first 6 columns and unknown trailing fields verbatim.

### 2. Three-Tier Honest Frame-Pacing & Responsiveness Telemetry ([`src/telemetry.rs`](../src/telemetry.rs))
1. **Real frame times (when user-enabled):** Dynamic header + incremental byte-offset tailer of MangoHud CSV logs (`frametime` / `fps` -> `median`, `p95`, `p99`, `fps_avg`, `1% low`). Reports `"unavailable"` explicitly when no CSV exists — never fabricates FPS.
2. **Kernel/OS responsiveness proxies:** Per-thread scheduler run-delay ratio (`schedstat`), memory/CPU/IO PSI, major page faults/sec, per-client Linux DRM `fdinfo` (`drm-engine-*` nanoseconds), and daemon wake jitter (`timerfd` overshoot). Combined via a logistic `Responsiveness Risk (0-100)` model.
3. **Desktop Mini-HUD + Cinnamon Panel Applet:** Built-in SSE stream (`/api/events`), compact `?mini=1` Cockpit HUD popup, and native [Cinnamon applet](../packaging/cinnamon/syszen@local/applet.js).

---

## Phase 2: Five Big Tech Breakthroughs (Implemented in v1.0.0)

### Innovation 1: Counterfactual Canary Difference-in-Differences ([`src/stutter.rs`](../src/stutter.rs))
Pair every policy intervention with unaffected control signals (`psi_irq` baseline channel):
$$\Delta_{\text{causal}} = (\text{target}_{\text{post}} - \text{target}_{\text{pre}}) - (\text{control}_{\text{post}} - \text{control}_{\text{pre}})$$
When background noise drops across the entire host equally, control-adjusted quality weights prevent false credit assignment in causal policy memory (`PolicyMemory`).

### Innovation 2: Predictive PSI + MGLRU Refault PD Memory Controller ([`src/policy.rs`](../src/policy.rs))
Combine memory PSI slope, foreground RSS velocity, `workingset_refault_anon`, ZRAM ratio, and cgroup `memory.events` to forecast reclaim pressure and trickle-reclaim cold background pages *before* the game triggers direct reclaim, immediately halting batches when `workingset_refault_anon > 100 pages/s`.

### Innovation 3: Real-Time Application Workload-Phase State Machine ([`src/policy.rs`](../src/policy.rs))
Classify the active process's current phase (`Gameplay`, `Loading`, `ShaderCompile`, `MenuIdle`) with dwell hysteresis from CPU/IO/DRM utilization slopes:
- **Loading:** maximize I/O weight & CPU burst, halt background trim.
- **Gameplay:** lock latency headroom and apply causal governors.
- **Menu / Idle:** gently catch up background ZRAM recompression and clean caches.
- **Shader compilation:** temporarily protect compiler/shader memory from aggressive trim even when CPU utilization saturates.

### Innovation 4: Core / SMT / IRQ Topology & Hybrid-Core Steering ([`src/topology.rs`](../src/topology.rs), [`src/cgroup.rs`](../src/cgroup.rs))
Parse `/sys/devices/system/cpu` cache/SMT/capacity topology (`OnceLock<CpuTopology>`) and `/proc/interrupts` NVMe/GPU/NIC IRQ hotspots on Linux (and hybrid Performance/Efficiency Core groupings on Windows) so managed background scopes (`cpuset.cpus`) step off hot L3/SMT/IRQ CPUs with RAII restore that never clobbers foreign limits.

### Innovation 5: Thermal-Trajectory Horizon Governor ([`src/policy.rs`](../src/policy.rs))
Track EWMA thermal derivative $dT/dt$ on GPU junction/edge and CPU sensors to estimate `time_to_throttle_s`: when throttling is projected within `TTL <= 60s / 30s / 15s`, apply graduated pre-emptive shedding and defer ZRAM recompression smoothly before hitting the hard `83°C` thermal latch.

---

## Freeze Black Box and Verified Micro-Experiments (v1.1.0)

The daemon keeps a bounded in-memory ring of recent stall evidence rather than writing a continuous trace. `syszen why` and `syszen explain live` expose the dominant recent cause, peak stall, confidence, and the latest micro-experiment without starting another sampler. An experiment records pre/post evidence, uses the existing Diff-in-Diff quality estimate, rolls back harmful changes, and feeds the verified outcome into Policy Memory. The Cockpit renders the same black-box and experiment state from the existing runtime JSON; it does not add a separate polling loop.

---

## Resource Arbitration and Daemon Overhead Control (v1.2.0)

### Resource Arbiter and Culprit Strike

Cgroup limits are owned overlays rather than anonymous writes. Role, phase, stutter, thermal, freeze, deferrable, and dynamic-memory decisions can coexist on the same scope; clearing one owner does not erase another owner's limit, foreign systemd/GameMode/administrator changes are not treated as `syszen` state, and failed multi-field transactions roll back. Culprit Strike uses fresh per-scope counter deltas to select the background scope most plausibly responsible for the dominant stall cause while excluding the foreground application.

### I/O Latency Shield and Deferrable Governor

Under sustained I/O pressure the governor escalates in stages through `io.latency`, per-device `io.max`, weights, `cpu.idle`, and bounded freezing of explicitly deferrable scopes. Existing caps are never weakened to install a shield. Frozen scopes resume with a duty cycle and staggered thaw so recovery does not create a second I/O burst. `deferrable_whitelist` is matched by process identity and marks a scope as deferrable only when every process in that scope is deferrable.

### Anonymous-PSS Attribution and THP Guard

Process memory attribution separates `Pss_Anon`, `Pss_File`, and `Pss_Shmem`. `MADV_COLD` and `MADV_PAGEOUT` budgets are bounded by real anonymous memory; file-heavy scopes are handled through cgroup reclaim instead of pretending file pages are anonymous. In Gaming mode the THP guard changes only synchronous `always`/`defer` defrag modes to `defer+madvise`, leaves explicit `madvise`/`never` policy alone, and restores the saved value only if the current value still matches what `syszen` wrote. `enable_thp_tuning = false` disables this behavior.

### Daemon Overhead Budget, Ready Room, and Janitor

The daemon measures its own tick duration, CPU use, and RSS. Runtime JSON writes are hash-coalesced with a heartbeat (with `syszen-state.json` interval-throttled via `OverheadBudget`), `epoll` sleeps until the next real deadline, and sustained overload gradually defers auxiliary work with hysteresis without delaying I/O-governor thaw/resume decisions. Ready Room (`enable_ready_room`) warms a bounded set of recent Mesa/RADV/NVIDIA shader-cache files on entry to Gaming, subject to memory budget and cooldown. Janitor (`enable_janitor`) cache cleanup is deferrable work: it does not compete with Gaming mode or daemon overload, respects dry-run, and reports aggregate results through the existing last-action state.

---

## Network Guard (Unreleased)

Network observability is passive by default. The daemon coalesces `/proc` and `/sys` network reads onto the existing tick (interface and link state, queues, IRQ/RPS, softnet, TCP retrans/timeouts, UDP errors, DNS, congestion control, qdisc and ECN) and exposes the same evidence through `syszen net status`, `status`, `doctor`, `report` and the Cockpit without another sampler, thread or wakeup source. `syszen net bench` is an explicit TCP-connect ABBA contention probe; it reports p50/p95/p99 and failures but explicitly does not prove router bufferbloat.

Active network changes are opt-in (`enable_network_guard = false` by default) and Gaming-only. A separate `syszen-net-helper` owns the privileged boundary with only `CAP_NET_ADMIN`. Its socket is `0660` in the dedicated `syszen-net` group, and beyond that group every peer is authorized from kernel data only: `SO_PEERCRED` pid/uid, the live `/proc/<pid>` owner, a non-zero session id whose leader owns the same uid, and membership of the peer's own `user.slice/user-<uid>.slice/`. Owner/heartbeat state and rate limits apply on top. The daemon sends bounded typed desired state, never commands, paths or shell fragments; the helper derives fixed `tc`/`nft`/`ip`/`iw` argv itself. The default active mechanisms are CAKE `diffserv4` flow isolation with ack-filter, DSCP CS1 demotion only for unanimously deferrable Background/Indexer cgroup scopes, RPS steering for single-queue NICs, and Wi-Fi power-save disable during Gaming. IRQ affinity is passive diagnostics only, because changing it would require `CAP_SYS_ADMIN` in the net-helper. Bufferbloat shaping is a separate opt-in and requires known up/down rates.

Before mutation the helper journals intent, before-state, readback and per-mechanism progress in `/var/lib/syszen/net-state`. The original root qdisc is restored exactly — with its handle and full option set for `fq` — and a qdisc whose parameters cannot be reproduced bit-for-bit is treated as foreign and fails closed. Foreign qdisc, nft, RPS and Wi-Fi values are preserved as fail-closed/Degraded state instead of being overwritten, and per-mechanism degraded state is tracked independently so one broken mechanism neither hides a healthy one nor keeps the guard degraded after recovery. Owned changes roll back on Gaming exit, dry-run, config disable, heartbeat timeout, shutdown and crash recovery. Windows QoS, live Wi-Fi behavior and shaping on a queue-heavy link remain separate validation work; no FPS improvement is claimed without comparable A/B evidence.
