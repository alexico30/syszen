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
