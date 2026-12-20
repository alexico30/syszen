use crate::cgroup::{
    default_journal_dir, read_boot_id, CgroupManager, ClampSource, IoLimits, ScopeCounters,
    ScopeRole,
};
use crate::clean::{
    clean_chromium_tmp_caches, clean_dir_max_bytes_budgeted, clean_dir_safe_budgeted,
    clean_user_tmp_top_budgeted, same_filesystem, CleanBudget, CleanStats, DEFAULT_CLEAN_DELETES,
    DEFAULT_CLEAN_ENTRIES,
};
use crate::config::{Aggressiveness, Config};
use crate::metrics::SystemMetrics;
use crate::net::{
    normalize_user_scope, send_net_guard, NetGuardCommand, NetGuardDesired,
    NET_GUARD_CLIENT_TIMEOUT_MS, NET_MAX_SCOPES,
};
use crate::procfs::{
    list_tids_into, read_proc_exe_into, read_proc_pss_into, ProcEntry, ProcfsScratch,
};
use crate::profile::{normalize_app_key, profiles_path, ProfileStore};
use crate::proto::{
    HelperCmd, HelperRequest, HelperResponse, HELPER_MAX_MADV_BYTES, HELPER_SOCKET_PATH,
    HW_FLAG_ACTIVE, HW_FLAG_DMA_LATENCY, HW_FLAG_EPP_PERF, HW_FLAG_GPU_BOOST, HW_FLAG_THP_DEFRAG,
    HW_FLAG_WATERMARK,
};
use crate::state::{
    AdvisedSnapshot, HelperSnapshot, LastActionSnapshot, NetSnapshot, RefaultSnapshot,
    ScopeSnapshot, StateSnapshot, ThermalSnapshot, ZramSnapshot,
};
use crate::stutter::{
    read_target_schedstat_ns, StutterActionKind, StutterIncident, StutterSample, StutterShares,
    StutterTracker, CAUSES,
};
use crate::sys::{
    current_pid, current_uid, disk_free_bytes, fadvise_willneed_path, ioprio_set_tid,
    notify_desktop, now_monotonic_ms, now_unix_secs, page_size_bytes, pidfd_open,
    seqpacket_connect, seqpacket_recv_fd, seqpacket_send_fd,
};
use crate::topology::{
    cached_topology, format_cpulist, parse_cpulist_mask, pick_bg_cpumask,
    pick_bg_cpumask_with_target, IrqMonitor,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
// Upper bound for one `systemctl --user set-property` call in the tick.
const OOMD_SET_PROPERTY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

const GAMING_CONFIRM_MS: u64 = 1_000;
const GAMING_EXIT_MS: u64 = 8_000;
const ROLE_APPLY_MS: u64 = 5_000;
const SCOPE_COUNTER_REFRESH_MS: u64 = 10_000;
const IOPRIO_REFRESH_MS: u64 = 60_000;
const STUTTER_CLAMP_TTL_MS: u64 = 45_000;
const IO_GOVERNOR_ESCALATE_MS: u64 = 2_000;
const IO_GOVERNOR_DEESCALATE_MS: u64 = 10_000;
const IO_GOVERNOR_RETRY_MS: u64 = 5_000;
const IO_DEVICES_REFRESH_MS: u64 = 30_000;
const IO_RESUME_STEP_MS: u64 = 2_000;
const IO_FREEZE_MAX_MS: u64 = 30_000;
const IO_THAW_MIN_MS: u64 = 5_000;
const LEVEL1_MS: u64 = 60_000;
const LEVEL2_MS: u64 = 30_000;
const LEVEL3_MS: u64 = 45_000;
const CLEAN_MS: u64 = 6 * 60 * 60 * 1_000;
const JANITOR_AFTER_GAMING_GRACE_MS: u64 = 2 * 60 * 1_000;
const READY_ROOM_COOLDOWN_MS: u64 = 10 * 60 * 1_000;
const ZRAM_MS: u64 = 30 * 60 * 1_000;
const PSS_TTL_CALM_MS: u64 = 15_000;
const PSS_TTL_ACTIVE_MS: u64 = 4_000;
const PSS_REFRESH_CALM: usize = 8;
const PSS_REFRESH_ACTIVE: usize = 4;
const NET_GUARD_DEBOUNCE_MS: u64 = 2_000;
const NET_GUARD_HEARTBEAT_MS: u64 = 20_000;
const NET_GUARD_RETRY_MS: u64 = 5_000;

fn janitor_run_due(pending_at_ms: Option<u64>, last_clean_ms: Option<u64>, now_ms: u64) -> bool {
    match pending_at_ms {
        Some(due_ms) => now_ms >= due_ms,
        None => last_clean_ms.is_some_and(|last| now_ms.saturating_sub(last) >= CLEAN_MS),
    }
}

fn janitor_continuation_at(stats: CleanStats, now_ms: u64) -> Option<u64> {
    // Continue a truncated pass soon only when it made progress; a tree
    // that is merely too deep or has nothing old must not be rescanned
    // every minute.
    (stats.truncated && stats.files_removed.saturating_add(stats.dirs_removed) > 0)
        .then_some(now_ms.saturating_add(60_000))
}

fn disk_io_totals(metrics: &SystemMetrics) -> (u64, u64) {
    metrics.nvmes.iter().fold((0, 0), |(bytes, ticks), nvme| {
        (
            bytes
                .saturating_add(nvme.read_bytes)
                .saturating_add(nvme.write_bytes),
            ticks.saturating_add(nvme.io_ticks_ms),
        )
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Desktop,
    Gaming,
    Build,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadPhase {
    Desktop,
    Gameplay,
    Loading,
    ShaderCompile,
    MenuIdle,
}

impl WorkloadPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Gameplay => "gameplay",
            Self::Loading => "loading",
            Self::ShaderCompile => "shader_compile",
            Self::MenuIdle => "menu_idle",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Protected,
    Game,
    Background,
    Indexer,
}

impl Role {
    fn priority(self) -> u8 {
        match self {
            Role::Protected => 4,
            Role::Game => 3,
            Role::Indexer => 2,
            Role::Background => 1,
        }
    }
    fn scope(self) -> ScopeRole {
        match self {
            Role::Protected => ScopeRole::Protected,
            Role::Game => ScopeRole::Game,
            Role::Background => ScopeRole::Background,
            Role::Indexer => ScopeRole::Indexer,
        }
    }
}

#[derive(Debug, Clone)]
struct ProcState {
    comm: String,
    cgroup: String,
    last_cpu_ticks: u64,
    last_active_ms: u64,
    last_seen_ms: u64,
    oom_sent: Option<i32>,
}

impl ProcState {
    fn idle_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.last_active_ms)
    }
}

struct Candidate<'a> {
    pid: i32,
    starttime: u64,
    comm: &'a str,
    cgroup: &'a str,
    role: Role,
    resident_pss_kb: u64,
    anon_pss_kb: u64,
    file_pss_kb: u64,
    idle_ms: u64,
}

impl Candidate<'_> {
    fn score(&self) -> u128 {
        // MADV_COLD/PAGEOUT act on anonymous pages; file PSS is mostly a
        // cgroup-reclaim opportunity, so it must not outrank real anon.
        self.idle_ms as u128 * (self.anon_pss_kb + self.file_pss_kb / 4) as u128
    }
}

fn attributed_anon_kb(proc_entry: &ProcEntry) -> u64 {
    let attributed = proc_entry
        .pss_anon_kb
        .saturating_add(proc_entry.pss_file_kb)
        .saturating_add(proc_entry.pss_shmem_kb);
    if attributed > 0 {
        // smaps_rollup Pss_Anon already tracks resident anonymous RAM only
        // (SwapPss tracks non-resident swap), so never subtract SwapPss twice.
        proc_entry.pss_anon_kb
    } else {
        // Pss is resident memory; SwapPss is separate non-resident swap
        // and must not be subtracted from it.
        proc_entry.pss_kb
    }
}

fn helper_backoff_blocks(request: &HelperRequest, now_ms: u64, until_ms: u64) -> bool {
    now_ms < until_ms && !request.is_hw_restore()
}

fn madv_bytes(anon_kb: u64, requested: u64, budget: u64, min_bytes: u64) -> u64 {
    let bytes = requested.min(budget).min(anon_kb.saturating_mul(1024));
    if bytes < min_bytes {
        0
    } else {
        bytes
    }
}

#[derive(Debug, Clone)]
struct CachedEnrichment {
    exe: String,
    pss_kb: u64,
    pss_anon_kb: u64,
    pss_file_kb: u64,
    pss_shmem_kb: u64,
    swap_pss_kb: u64,
    attempted_at_ms: u64,
}

fn pss_refresh_policy(calm: bool) -> (u64, usize) {
    if calm {
        (PSS_TTL_CALM_MS, PSS_REFRESH_CALM)
    } else {
        (PSS_TTL_ACTIVE_MS, PSS_REFRESH_ACTIVE)
    }
}

fn cached_pss_matches_exe(cached_exe: &str, fresh_exe: &str) -> bool {
    // A failed readlink proves nothing, so keep the cached identity. A
    // successful read of a different executable means execve reused the
    // PID/starttime pair, and the old program's PSS must not be reused.
    fresh_exe.is_empty() || cached_exe == fresh_exe
}

fn select_pss_refreshes(mut stale: Vec<(usize, u64, u64)>, budget: usize) -> Vec<usize> {
    stale.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)));
    stale.truncate(budget);
    stale.into_iter().map(|(idx, _, _)| idx).collect()
}

#[derive(Debug, Clone, Copy, Default)]
struct ScopeDelta {
    dt_ms: u64,
    cpu_usage_us: u64,
    cpu_throttled_us: u64,
    memory_current_bytes: u64,
    memory_growth_bytes: u64,
    memory_high_events: u64,
    io_read_bytes: u64,
    io_write_bytes: u64,
    io_ops: u64,
}

#[derive(Debug, Clone, Copy)]
struct ScopeCounterState {
    prev: ScopeCounters,
    prev_ms: u64,
    last_delta: Option<ScopeDelta>,
    last_delta_ms: u64,
    sustained_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IoGovernorApplied {
    role: Role,
    deferrable: bool,
    tier: u8,
    phase: WorkloadPhase,
    phase_since_ms: u64,
    devices_hash: u64,
    frozen: bool,
    ok: bool,
    next_retry_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct RetryState {
    next_ms: u64,
    attempts: u8,
}

#[derive(Debug, Clone, Copy)]
struct BackoffState {
    next_ms: u64,
    last_ms: u64,
    attempts: u8,
}

#[derive(Debug, Clone, Copy)]
struct StutterExpiry {
    deadline_ms: u64,
    attempts: u8,
}

#[derive(Debug, Clone, Default)]
struct TopoScopeState {
    applied_mask: Option<String>,
    blocked_mask: Option<String>,
    next_retry_ms: u64,
    attempts: u8,
    release_pending: bool,
}

// RULE failure-class-ipc: a transport failure that happened before any
// mutation was sent must never be reported as applied or unknown. Only a
// failure after a mutation may leave the guard in a possibly-applied state.
fn net_guard_error_never_started(kind: std::io::ErrorKind, needs_restore: bool) -> bool {
    !needs_restore
        && matches!(
            kind,
            std::io::ErrorKind::NotFound
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::ConnectionRefused
        )
}

fn retry_delay_ms(attempts: u8) -> u64 {
    match attempts {
        0 | 1 => 5_000,
        2 => 10_000,
        3 => 20_000,
        4 => 40_000,
        _ => 60_000,
    }
}

pub struct PolicyEngine {
    cfg: Config,
    mode: Mode,
    mode_since_ms: u64,
    cgroup_mgr: CgroupManager,
    profiles: ProfileStore,
    proc_states: HashMap<(i32, u64), ProcState>,
    proc_roles: Vec<Role>,
    clamped_cgroups: HashSet<String>,
    clamp_levels: HashMap<String, (u64, u64, u64)>,
    unclamp_good_since_ms: Option<u64>,
    gaming_candidate_since: Option<u64>,
    gaming_absent_since: Option<u64>,
    thermal_hot_since_ms: Option<u64>,
    thermal_cool_since_ms: Option<u64>,
    last_role_apply_ms: Option<u64>,
    last_level1_ms: Option<u64>,
    last_level2_ms: Option<u64>,
    last_level3_ms: Option<u64>,
    last_clean_ms: Option<u64>,
    pending_clean_at_ms: Option<u64>,
    last_ready_room_ms: Option<u64>,
    last_zram_ms: Option<u64>,
    last_zram_recomp_ms: Option<u64>,
    zram_recomp_skip_until_ms: u64,
    last_profile_sample_ms: Option<u64>,
    last_profile_save_ms: Option<u64>,
    last_psi_mem_full_us: Option<(u64, u64)>,
    psi_mem_full_stall_ms_s: u64,
    prev_refault: Option<(u64, u64, u64)>,
    refault_factor_permille: u64,
    refault_per_gib_x1000: u64,
    prev_swapfile_used_bytes: Option<u64>,
    last_avail_mb: u64,
    last_total_mb: u64,
    current_now_ms: u64,
    helper_backoff_until_ms: u64,
    helper_connected: bool,
    helper_calls_ok: u64,
    helper_calls_err: u64,
    helper_last_error: String,
    cold_bytes_total: u64,
    pageout_bytes_total: u64,
    zram_recompressed_saved_bytes_total: u64,
    recent_trimmed_apps: VecDeque<(u64, String)>,
    telemetry_ring: VecDeque<(u64, u64, u64, u64, u64)>,
    last_action: Option<LastActionSnapshot>,
    active_roles: Vec<(String, Role)>,
    deferrable_scopes: HashSet<String>,
    io_shield_active: bool,
    io_governor_tier: u8,
    io_governor_hot_since_ms: Option<u64>,
    io_governor_cool_since_ms: Option<u64>,
    io_governor_last_change_ms: u64,
    io_prev_psi: Option<(u64, u64, u64, u64, u64)>,
    fg_io_prev: Option<(String, u64, u64)>,
    fg_io_full_ms_s: Option<(u64, u64)>,
    io_devices: Vec<String>,
    io_devices_refreshed_ms: Option<u64>,
    io_governor_applied: HashMap<String, IoGovernorApplied>,
    io_frozen_scopes: HashSet<String>,
    io_resume_queue: VecDeque<String>,
    io_resume_next_ms: u64,
    overhead_poll_floor_ms: u64,
    maintenance_deferred: bool,
    scope_counters: HashMap<String, ScopeCounterState>,
    stutter_clamp_expiry: HashMap<String, [Option<StutterExpiry>; 2]>,
    // Scope -> narrowed cpuset mask owned by a CPU stutter clamp while
    // sched_ext makes cpu.weight ineffective. Cpuset has one value per
    // scope, so this map is the arbiter: topology steering skips these
    // scopes, and clearing the clamp restores the topology mask when
    // topology still wants the scope, otherwise the original value.
    stutter_cpuset_scopes: HashMap<String, String>,
    pending_role_clear: HashMap<String, RetryState>,
    pending_deferrable_clear: HashMap<String, RetryState>,
    pending_shield_clear: Option<RetryState>,
    pending_freeze_clear: Option<RetryState>,
    action_backoff: HashMap<(String, String, String), BackoffState>,
    reclaim_backoff: HashMap<(String, String), BackoffState>,
    reclaim_context: (Mode, WorkloadPhase),
    ioprio_applied_ms: HashMap<(i32, u64), u64>,
    hardware_applied: bool,
    last_hw_heartbeat_ms: u64,
    net_guard_connected: bool,
    net_guard_applied: bool,
    net_guard_degraded: bool,
    // The last apply outcome is uncertain (transport timeout/error after
    // the request may have reached the helper). The desired state is
    // recorded as possibly applied so exit/shutdown restore it and the
    // next heartbeat reconciles instead of forgetting it.
    net_guard_unknown: bool,
    net_guard_retry_attempts: u8,
    net_guard_scopes_skipped: usize,
    net_guard_key: String,
    net_guard_key_id: String,
    net_guard_pending_key: String,
    net_guard_pending_since_ms: u64,
    net_guard_interface: String,
    net_guard_priority: bool,
    net_guard_wifi_latency: bool,
    net_guard_rps_mask: u128,
    net_guard_bufferbloat_guard: bool,
    net_guard_scopes: usize,
    net_guard_calls_ok: u64,
    net_guard_calls_err: u64,
    net_guard_last_error: String,
    net_guard_backoff_until_ms: u64,
    net_guard_last_heartbeat_ms: u64,
    thermal_throttled: bool,
    thermal_prev: Option<(u64, f64)>,
    thermal_slope_c_s: f64,
    thermal_time_to_limit_s: Option<u32>,
    thermal_horizon_tier: u8,
    thermal_horizon_anchor: Option<(u64, f64)>,
    thermal_cool_exit_since_ms: Option<u64>,
    workload_phase: WorkloadPhase,
    phase_since_ms: u64,
    phase_cand: Option<(WorkloadPhase, u64)>,
    phase_prev: Option<(u64, u64, u64, i32, u64, u64)>,
    ewma_gpu_busy: f64,
    ewma_read_mb_s: f64,
    ewma_rss_v_mb_s: f64,
    ewma_cpu_cores: f64,
    ewma_majflt_s: f64,
    pred_prev_psi: Option<(u64, u64)>,
    pred_psi_slope: f64,
    pred_psi_ewma: f64,
    last_predictive_psi: f64,
    pred_last_trim_ms: u64,
    refault_prev_rate: Option<(u64, u64)>,
    refault_hot_since_ms: Option<u64>,
    refault_cool_since_ms: Option<u64>,
    refault_halt_until_ms: u64,
    predictive_gain_x1000: u32,
    irq_mon: IrqMonitor,
    last_topo_ms: u64,
    active_bg_cpuset: String,
    desired_bg_cpuset: String,
    topo_steered_scopes: HashMap<String, TopoScopeState>,
    on_battery: bool,
    oomd_avoid_applied: HashSet<String>,
    stutter: StutterTracker,
    enrich_cache: HashMap<(i32, u64), CachedEnrichment>,
    current_proc_keys: HashSet<(i32, u64)>,
    heavy_proc_indices: Vec<usize>,
    procfs_scratch: ProcfsScratch,
    shutdown_done: bool,
}

impl PolicyEngine {
    pub fn new(cfg: Config) -> Self {
        let now_ms = now_monotonic_ms();
        Self {
            cfg,
            mode: Mode::Desktop,
            mode_since_ms: now_ms,
            cgroup_mgr: CgroupManager::default(),
            profiles: ProfileStore::load_default(),
            proc_states: HashMap::new(),
            proc_roles: Vec::new(),
            clamped_cgroups: HashSet::new(),
            clamp_levels: HashMap::new(),
            unclamp_good_since_ms: None,
            gaming_candidate_since: None,
            gaming_absent_since: None,
            thermal_hot_since_ms: None,
            thermal_cool_since_ms: None,
            last_role_apply_ms: None,
            last_level1_ms: None,
            last_level2_ms: None,
            last_level3_ms: None,
            last_clean_ms: None,
            pending_clean_at_ms: None,
            last_ready_room_ms: None,
            last_zram_ms: None,
            last_zram_recomp_ms: None,
            zram_recomp_skip_until_ms: 0,
            last_profile_sample_ms: None,
            last_profile_save_ms: None,
            last_psi_mem_full_us: None,
            psi_mem_full_stall_ms_s: 0,
            prev_refault: None,
            refault_factor_permille: 1_000,
            refault_per_gib_x1000: 0,
            prev_swapfile_used_bytes: None,
            last_avail_mb: u64::MAX,
            last_total_mb: 16_384,
            current_now_ms: now_ms,
            helper_backoff_until_ms: 0,
            helper_connected: false,
            helper_calls_ok: 0,
            helper_calls_err: 0,
            helper_last_error: String::new(),
            cold_bytes_total: 0,
            pageout_bytes_total: 0,
            zram_recompressed_saved_bytes_total: 0,
            recent_trimmed_apps: VecDeque::new(),
            telemetry_ring: VecDeque::new(),
            last_action: None,
            active_roles: Vec::new(),
            deferrable_scopes: HashSet::new(),
            io_shield_active: false,
            io_governor_tier: 0,
            io_governor_hot_since_ms: None,
            io_governor_cool_since_ms: None,
            io_governor_last_change_ms: 0,
            io_prev_psi: None,
            fg_io_prev: None,
            fg_io_full_ms_s: None,
            io_devices: Vec::new(),
            io_devices_refreshed_ms: None,
            io_governor_applied: HashMap::new(),
            io_frozen_scopes: HashSet::new(),
            io_resume_queue: VecDeque::new(),
            io_resume_next_ms: 0,
            overhead_poll_floor_ms: 0,
            maintenance_deferred: false,
            scope_counters: HashMap::new(),
            stutter_clamp_expiry: HashMap::new(),
            stutter_cpuset_scopes: HashMap::new(),
            pending_role_clear: HashMap::new(),
            pending_deferrable_clear: HashMap::new(),
            pending_shield_clear: None,
            pending_freeze_clear: None,
            action_backoff: HashMap::new(),
            reclaim_backoff: HashMap::new(),
            reclaim_context: (Mode::Desktop, WorkloadPhase::Desktop),
            ioprio_applied_ms: HashMap::new(),
            hardware_applied: false,
            last_hw_heartbeat_ms: 0,
            net_guard_connected: false,
            net_guard_applied: false,
            net_guard_degraded: false,
            net_guard_unknown: false,
            net_guard_retry_attempts: 0,
            net_guard_scopes_skipped: 0,
            net_guard_key: String::new(),
            net_guard_key_id: String::new(),
            net_guard_pending_key: String::new(),
            net_guard_pending_since_ms: 0,
            net_guard_interface: String::new(),
            net_guard_priority: false,
            net_guard_wifi_latency: false,
            net_guard_rps_mask: 0,
            net_guard_bufferbloat_guard: false,
            net_guard_scopes: 0,
            net_guard_calls_ok: 0,
            net_guard_calls_err: 0,
            net_guard_last_error: String::new(),
            net_guard_backoff_until_ms: 0,
            net_guard_last_heartbeat_ms: 0,
            thermal_throttled: false,
            thermal_prev: None,
            thermal_slope_c_s: 0.0,
            thermal_time_to_limit_s: None,
            thermal_horizon_tier: 0,
            thermal_horizon_anchor: None,
            thermal_cool_exit_since_ms: None,
            workload_phase: WorkloadPhase::Desktop,
            phase_since_ms: now_ms,
            phase_cand: None,
            phase_prev: None,
            ewma_gpu_busy: 0.0,
            ewma_read_mb_s: 0.0,
            ewma_rss_v_mb_s: 0.0,
            ewma_cpu_cores: 0.0,
            ewma_majflt_s: 0.0,
            pred_prev_psi: None,
            pred_psi_slope: 0.0,
            pred_psi_ewma: 0.0,
            last_predictive_psi: 0.0,
            pred_last_trim_ms: 0,
            refault_prev_rate: None,
            refault_hot_since_ms: None,
            refault_cool_since_ms: None,
            refault_halt_until_ms: 0,
            predictive_gain_x1000: 1_000,
            irq_mon: IrqMonitor::default(),
            last_topo_ms: 0,
            active_bg_cpuset: String::new(),
            desired_bg_cpuset: String::new(),
            topo_steered_scopes: HashMap::new(),
            on_battery: false,
            oomd_avoid_applied: HashSet::new(),
            stutter: StutterTracker::default(),
            enrich_cache: HashMap::new(),
            current_proc_keys: HashSet::new(),
            heavy_proc_indices: Vec::new(),
            procfs_scratch: ProcfsScratch::default(),
            shutdown_done: false,
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn mode_since_ms(&self) -> u64 {
        self.mode_since_ms
    }

    pub fn refault_factor_permille(&self) -> u64 {
        self.refault_factor_permille
    }

    pub fn hardware_applied(&self) -> bool {
        self.hardware_applied
    }

    pub fn thermal_throttled(&self) -> bool {
        self.thermal_throttled
    }

    fn set_stutter_expiry(&mut self, cgroup: &str, cpu: bool, deadline_ms: u64) {
        let index = if cpu { 0 } else { 1 };
        let entry = self
            .stutter_clamp_expiry
            .entry(cgroup.to_string())
            .or_insert([None, None]);
        entry[index] = Some(StutterExpiry {
            deadline_ms,
            attempts: 0,
        });
    }

    fn remove_stutter_expiry_field(&mut self, cgroup: &str, cpu: bool) {
        let index = if cpu { 0 } else { 1 };
        let empty = if let Some(entry) = self.stutter_clamp_expiry.get_mut(cgroup) {
            entry[index] = None;
            entry.iter().all(|value| value.is_none())
        } else {
            false
        };
        if empty {
            self.stutter_clamp_expiry.remove(cgroup);
        }
    }

    /// Release a CPU stutter cpuset. When topology steering still wants
    /// this Background/Indexer scope, hand the cpuset back to the
    /// topology mask instead of the original value; the next topology
    /// tick reconciles it if the mode has meanwhile changed. Returns
    /// false only on a real write error, so the caller keeps a retry.
    fn release_stutter_cpuset(&mut self, cgroup: &str) -> bool {
        if !self.stutter_cpuset_scopes.contains_key(cgroup) {
            return true;
        }
        let target = (!self.desired_bg_cpuset.is_empty()
            && self.active_roles.iter().any(|(scope, role)| {
                scope == cgroup
                    && Self::topology_steer_eligible(*role, self.deferrable_scopes.contains(cgroup))
            }))
        .then(|| self.desired_bg_cpuset.clone());
        match self.cgroup_mgr.set_cpuset_cpus(cgroup, target.as_deref()) {
            Ok(applied) => {
                self.stutter_cpuset_scopes.remove(cgroup);
                match target {
                    Some(mask) if applied => {
                        self.topo_steered_scopes.insert(
                            cgroup.to_string(),
                            TopoScopeState {
                                applied_mask: Some(mask),
                                ..TopoScopeState::default()
                            },
                        );
                    }
                    Some(mask) => {
                        self.topo_steered_scopes.insert(
                            cgroup.to_string(),
                            TopoScopeState {
                                blocked_mask: Some(mask),
                                ..TopoScopeState::default()
                            },
                        );
                    }
                    None => {
                        self.topo_steered_scopes.remove(cgroup);
                    }
                }
                true
            }
            Err(_) => false,
        }
    }

    /// Hard clamps are reserved for Indexer and unanimously deferrable
    /// scopes. An ordinary Background scope may be the visible window on
    /// the second monitor or the alt-tab target, and Linux gives no
    /// reliable visible-window signal here, so it only ever receives
    /// doses with an interactive throughput floor.
    fn hard_clamp_eligible(&self, cgroup: &str) -> bool {
        self.active_roles.iter().any(|(scope, role)| {
            scope == cgroup
                && Self::topology_steer_eligible(*role, self.deferrable_scopes.contains(cgroup))
        })
    }

    /// Lower bound for cpu.weight of a Background scope, independent of which
    /// overlay owner writes the value.
    ///
    /// RULE overlay-floor-precedence: every restrictive overlay takes the
    /// minimum, so a softer floor from one owner silently loses against a
    /// harsher value from another. Applying the floor at every write site
    /// keeps an ordinary Background scope — which may be the visible window on
    /// the second monitor — from being squeezed below the interactive floor by
    /// a contextual phase overlay.
    fn background_cpu_weight_floor(&self, cgroup: &str) -> u32 {
        if self.deferrable_scopes.contains(cgroup) {
            // Indexer and unanimously deferrable work may go all the way down.
            1
        } else {
            // Ordinary background keeps an interactive throughput floor.
            20
        }
    }

    /// Clamp a requested Background cpu.weight up to the role floor.
    fn background_cpu_weight(&self, cgroup: &str, requested: u32) -> u32 {
        requested.max(self.background_cpu_weight_floor(cgroup))
    }

    fn ordinary_background(&self, cgroup: &str) -> bool {
        !self.deferrable_scopes.contains(cgroup)
            && self
                .active_roles
                .iter()
                .any(|(scope, role)| scope == cgroup && *role == Role::Background)
    }

    fn scope_sustained_active(&self, cgroup: &str, now_ms: u64) -> bool {
        self.scope_counters
            .get(cgroup)
            .filter(|state| now_ms.saturating_sub(state.last_delta_ms) <= 15_000)
            .is_some_and(|state| state.sustained_active)
    }

    /// CPU stutter dose while sched_ext makes cpu.weight, cpu.idle and
    /// uclamp unproven: narrow the culprit's cpuset below the topology
    /// background mask for the clamp TTL. Measured on lavd, cpuset really
    /// moves affinity while the proportional controls did not change CPU
    /// share at all. The dose keeps a throughput floor of two logical CPUs
    /// and respects a disabled topology steering setting as an opt-out
    /// from cpuset writes.
    fn apply_stutter_cpuset(&mut self, cgroup: &str, escalation: u64, now_ms: u64) -> bool {
        if self.cfg.dry_run || !self.cfg.enable_topology_steering {
            return false;
        }
        // An ordinary Background scope may be the visible window on the
        // second monitor or the alt-tab target. Linux gives no reliable
        // visible-window signal here, so a cpuset clamp is allowed only
        // for Indexer and unanimously deferrable work.
        if !self.hard_clamp_eligible(cgroup) {
            return false;
        }
        let topo = cached_topology();
        let base_mask = if self.desired_bg_cpuset.is_empty() {
            let effective = self
                .parent_cpuset_mask(cgroup)
                .filter(|mask| *mask != 0)
                .unwrap_or(topo.online_mask);
            pick_bg_cpumask_with_target(
                topo,
                effective,
                0,
                0,
                Self::topology_bg_target_count(
                    effective.count_ones() as usize,
                    self.cfg.aggressiveness,
                ),
            )
            .0
        } else {
            parse_cpulist_mask(&self.desired_bg_cpuset)
        };
        let base_count = base_mask.count_ones();
        if base_count < 2 {
            return false;
        }
        // Never narrow even deferrable work to one logical CPU: the
        // throughput floor is one full SMT pair for the clamp TTL.
        let target = match escalation {
            0 => (base_count / 2).max(2),
            _ => 2,
        }
        .min(base_count);
        // Keep SMT siblings together where the base mask allows it: a
        // split pair would leave the culprit on the sibling of a CPU the
        // foreground can still use at full width.
        let mut chosen = 0u128;
        for (cpu, sibling_mask) in topo.siblings.iter().enumerate() {
            if chosen.count_ones() >= target {
                break;
            }
            if (base_mask >> cpu) & 1 == 0 || (chosen >> cpu) & 1 == 1 {
                continue;
            }
            chosen |= 1u128 << cpu;
            let siblings = *sibling_mask & base_mask;
            for sibling in 0..128usize {
                if chosen.count_ones() >= target {
                    break;
                }
                if (siblings >> sibling) & 1 == 1 {
                    chosen |= 1u128 << sibling;
                }
            }
        }
        let mask = format_cpulist(chosen);
        if mask.is_empty()
            || self.stutter_cpuset_scopes.get(cgroup) == Some(&mask)
            || self
                .topo_steered_scopes
                .get(cgroup)
                .and_then(|state| state.applied_mask.as_ref())
                == Some(&mask)
        {
            // Already at least this narrow: no real dose to verify.
            return false;
        }
        match self.cgroup_mgr.set_cpuset_cpus(cgroup, Some(&mask)) {
            Ok(true) => {
                self.stutter_cpuset_scopes.insert(cgroup.to_string(), mask);
                true
            }
            // Foreign, unsupported or vanished cpuset is respected and
            // never becomes a recorded experiment.
            Ok(false) => false,
            Err(_) => {
                // The write may have landed before the error surfaced.
                // Track the mask with a bounded retry expiry so cleanup
                // is guaranteed, but do not verify an unproven dose.
                self.stutter_cpuset_scopes.insert(cgroup.to_string(), mask);
                self.set_stutter_expiry(cgroup, true, now_ms.saturating_add(retry_delay_ms(1)));
                false
            }
        }
    }

    /// IO stutter dose without iocost: bounded `io.max` caps plus a
    /// deprioritizing `io.latency` target, both owned by Stutter so the
    /// arbiter keeps the strongest value across Phase, Deferrable and
    /// this clamp. Measured on kyber without iocost, io.max really caps
    /// direct reads while io.weight has no executor. Hard caps are only
    /// for Indexer/deferrable work; an ordinary Background scope may be
    /// visible on the second monitor, so it keeps a much higher
    /// throughput floor. Unknown roles fail closed.
    fn apply_stutter_io_fallback(&mut self, cgroup: &str, escalation: u64, now_ms: u64) -> bool {
        if self.cfg.dry_run {
            return false;
        }
        let hard = self.hard_clamp_eligible(cgroup);
        if !hard && !self.ordinary_background(cgroup) {
            // Unknown or protected role: fail closed rather than guessing
            // a dose for a scope the policy no longer tracks.
            return false;
        }
        let devices = self.cgroup_mgr.io_devices(cgroup);
        if devices.is_empty() {
            return false;
        }
        // An ordinary Background scope can be the browser on the second
        // monitor. Its floor stays well above interactive use even at
        // the top escalation; only Indexer/deferrable work gets the hard
        // caps that really stop bulk IO from stalling the game.
        let (read_mib, write_mib, read_iops, write_iops, latency_us) = if hard {
            match escalation {
                0 => (8, 4, 1_000, 500, 150_000),
                1 => (4, 2, 500, 250, 250_000),
                _ => (2, 1, 250, 125, 400_000),
            }
        } else {
            match escalation {
                0 => (64, 32, 4_000, 2_000, 50_000),
                1 => (32, 16, 2_000, 1_000, 75_000),
                _ => (16, 8, 1_000, 500, 100_000),
            }
        };
        let limits = IoLimits {
            rbps: Some(read_mib * MIB),
            wbps: Some(write_mib * MIB),
            riops: Some(read_iops),
            wiops: Some(write_iops),
        };
        let capped = self
            .cgroup_mgr
            .set_io_max(cgroup, ClampSource::Stutter, Some(limits), &devices)
            .unwrap_or(0);
        let deprioritized = self
            .cgroup_mgr
            .set_io_latency(cgroup, ClampSource::Stutter, Some(latency_us), &devices)
            .unwrap_or(0);
        if capped == 0 && deprioritized == 0 {
            // Nothing executable landed; drop any partial overlay rather
            // than leaving an untracked dose without an expiry. If even
            // the cleanup fails, keep a bounded retry expiry instead.
            let cleared = self
                .cgroup_mgr
                .clear_io_source_scope(cgroup, ClampSource::Stutter)
                .is_ok()
                && !self
                    .cgroup_mgr
                    .has_source_io_overlay(cgroup, ClampSource::Stutter);
            if !cleared {
                self.set_stutter_expiry(cgroup, false, now_ms.saturating_add(retry_delay_ms(1)));
            }
            return false;
        }
        true
    }

    fn clear_stutter_field(&mut self, cgroup: &str, cpu: bool, now_ms: u64) -> bool {
        if self.cfg.dry_run {
            if cpu {
                self.stutter_cpuset_scopes.remove(cgroup);
            }
            self.remove_stutter_expiry_field(cgroup, cpu);
            return true;
        }
        // A clamp may live in either mechanism, and the mechanism may
        // have changed since it was installed, so clear whichever parts
        // still exist. Already cleared by a blanket clear, role change
        // or foreign takeover: do not write the base back over someone
        // else's value and do not recreate a retry for a clamp that no
        // longer exists.
        let mut existed = false;
        let mut cleared = true;
        if cpu {
            if self.stutter_cpuset_scopes.contains_key(cgroup) {
                existed = true;
                cleared = self.release_stutter_cpuset(cgroup) && cleared;
            }
            if self
                .cgroup_mgr
                .has_source_overlay_field(cgroup, ClampSource::Stutter, true)
            {
                existed = true;
                cleared = self
                    .cgroup_mgr
                    .set_cpu_weight(cgroup, ClampSource::Stutter, None)
                    .is_ok()
                    && cleared;
            }
        } else {
            if self
                .cgroup_mgr
                .has_source_overlay_field(cgroup, ClampSource::Stutter, false)
            {
                existed = true;
                cleared = self
                    .cgroup_mgr
                    .set_io_weight(cgroup, ClampSource::Stutter, None)
                    .is_ok()
                    && cleared;
            }
            if self
                .cgroup_mgr
                .has_source_io_overlay(cgroup, ClampSource::Stutter)
            {
                existed = true;
                cleared = self
                    .cgroup_mgr
                    .clear_io_source_scope(cgroup, ClampSource::Stutter)
                    .is_ok()
                    && cleared;
            }
        }
        if !existed || cleared {
            self.remove_stutter_expiry_field(cgroup, cpu);
            return true;
        }
        let index = if cpu { 0 } else { 1 };
        let entry = self
            .stutter_clamp_expiry
            .entry(cgroup.to_string())
            .or_insert([None, None]);
        let attempts = entry[index].map_or(1, |expiry| expiry.attempts.saturating_add(1));
        entry[index] = Some(StutterExpiry {
            deadline_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
            attempts,
        });
        false
    }

    /// Blanket-clear every Stutter clamp and reconcile expiry with what
    /// actually remains: cleared fields lose their expiry, fields whose
    /// clear failed keep (or regain) a bounded retry instead of being
    /// forgotten until shutdown restore.
    fn clear_all_stutter_clamps(&mut self, now_ms: u64) {
        if self.cfg.dry_run {
            self.stutter_clamp_expiry.clear();
            self.stutter_cpuset_scopes.clear();
            return;
        }
        self.cgroup_mgr.clear_source(ClampSource::Stutter);
        for cgroup in self
            .stutter_cpuset_scopes
            .keys()
            .cloned()
            .collect::<Vec<_>>()
        {
            self.release_stutter_cpuset(&cgroup);
        }
        let mut scopes: HashMap<String, [bool; 2]> = self
            .stutter_clamp_expiry
            .keys()
            .cloned()
            .map(|scope| (scope, [false, false]))
            .collect();
        for (scope, remaining) in self.cgroup_mgr.source_overlay_scopes(ClampSource::Stutter) {
            let entry = scopes.entry(scope).or_insert([false, false]);
            entry[0] |= remaining[0];
            entry[1] |= remaining[1];
        }
        for scope in self.stutter_cpuset_scopes.keys() {
            scopes.entry(scope.clone()).or_insert([false, false])[0] = true;
        }
        for (scope, remaining) in scopes {
            for (index, cpu) in [(0, true), (1, false)] {
                if remaining[index] {
                    let attempts = self
                        .stutter_clamp_expiry
                        .get(&scope)
                        .and_then(|fields| fields[index])
                        .map_or(1, |expiry| expiry.attempts.saturating_add(1));
                    let entry = self
                        .stutter_clamp_expiry
                        .entry(scope.clone())
                        .or_insert([None, None]);
                    entry[index] = Some(StutterExpiry {
                        deadline_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
                        attempts,
                    });
                } else {
                    self.remove_stutter_expiry_field(&scope, cpu);
                }
            }
        }
    }

    fn action_backoff_active(&self, key: &(String, String, String), now_ms: u64) -> bool {
        self.action_backoff
            .get(key)
            .is_some_and(|backoff| now_ms < backoff.next_ms)
    }

    fn reclaim_backoff_active(&self, key: &(String, String), now_ms: u64) -> bool {
        self.reclaim_backoff
            .get(key)
            .is_some_and(|backoff| now_ms < backoff.next_ms)
    }

    fn record_suppressed_backoff(
        &mut self,
        key: (String, String, String),
        now_ms: u64,
        state: &str,
    ) {
        if state != "suppressed" {
            return;
        }
        let attempts = self
            .action_backoff
            .get(&key)
            .map_or(1, |backoff| backoff.attempts.saturating_add(1));
        let delay = (60_000u64 << attempts.saturating_sub(1).min(4)).min(900_000);
        self.action_backoff.insert(
            key,
            BackoffState {
                next_ms: now_ms.saturating_add(delay),
                last_ms: now_ms,
                attempts,
            },
        );
    }

    fn record_reclaim_failure(&mut self, key: (String, String), now_ms: u64) {
        let attempts = self
            .reclaim_backoff
            .get(&key)
            .map_or(1, |backoff| backoff.attempts.saturating_add(1));
        let next_ms = if attempts >= 6 {
            u64::MAX
        } else {
            let delay = (10_000u64 << attempts.saturating_sub(1).min(5)).min(300_000);
            now_ms.saturating_add(delay)
        };
        self.reclaim_backoff.insert(
            key,
            BackoffState {
                next_ms,
                last_ms: now_ms,
                attempts,
            },
        );
    }

    fn refresh_active_bg_cpuset(&mut self) {
        let desired = self.desired_bg_cpuset.clone();
        if !desired.is_empty()
            && self
                .topo_steered_scopes
                .values()
                .any(|state| state.applied_mask.as_deref() == Some(desired.as_str()))
        {
            self.active_bg_cpuset = desired;
            return;
        }
        if let Some(mask) = self
            .topo_steered_scopes
            .values()
            .filter_map(|state| state.applied_mask.clone())
            .next()
        {
            self.active_bg_cpuset = mask;
        } else {
            self.active_bg_cpuset.clear();
        }
    }

    pub fn configure_cgroup_journal(&mut self) -> io::Result<usize> {
        self.cgroup_mgr.configure_journal(
            default_journal_dir(),
            read_boot_id(),
            current_uid(),
            !self.cfg.dry_run,
        )
    }

    pub fn cgroup_journal_degraded(&self) -> bool {
        self.cgroup_mgr.journal_degraded()
    }

    pub fn update_config(&mut self, cfg: Config) {
        let was_dry_run = self.cfg.dry_run;
        let freeze_enabled = cfg.enable_cgroup_freeze;
        self.cfg = cfg;
        if (self.cfg.dry_run || !self.cfg.enable_network_guard) && self.net_guard_needs_restore() {
            self.restore_network_guard(now_monotonic_ms(), true);
        }
        if !self.cfg.enable_janitor {
            self.pending_clean_at_ms = None;
        }
        // A reload may change whitelists or freeze policy: reclassify on
        // the next tick instead of waiting out the role-apply throttle,
        // and drop PSI anchors so a stale delta cannot escalate.
        self.last_role_apply_ms = None;
        self.io_prev_psi = None;
        self.fg_io_full_ms_s = None;
        self.io_governor_hot_since_ms = None;
        self.io_governor_cool_since_ms = None;
        if self.cfg.dry_run && !was_dry_run {
            self.stutter.bump_epoch(now_monotonic_ms());
            self.cgroup_mgr.restore_all();
            self.cgroup_mgr.deactivate_journal();
            self.active_roles.clear();
            self.deferrable_scopes.clear();
            self.reset_io_governor();
            self.scope_counters.clear();
            self.stutter_clamp_expiry.clear();
            self.stutter_cpuset_scopes.clear();
            self.topo_steered_scopes.clear();
            self.desired_bg_cpuset.clear();
            self.active_bg_cpuset.clear();
        } else if !self.cfg.dry_run && was_dry_run {
            if let Err(error) = self.cgroup_mgr.activate_journal() {
                eprintln!("syszen: cgroup journal recovery: {error}");
            }
            if !freeze_enabled {
                self.cgroup_mgr.clear_source(ClampSource::Freeze);
                if self.cgroup_mgr.has_source_overlay(ClampSource::Freeze) {
                    self.pending_freeze_clear = Some(RetryState {
                        next_ms: now_monotonic_ms().saturating_add(retry_delay_ms(1)),
                        attempts: 1,
                    });
                } else {
                    self.pending_freeze_clear = None;
                    self.refresh_io_frozen_scopes();
                }
                self.io_governor_tier = self.io_governor_tier.min(2);
            } else {
                self.pending_freeze_clear = None;
            }
        } else if !freeze_enabled && !self.cfg.dry_run {
            self.cgroup_mgr.clear_source(ClampSource::Freeze);
            if self.cgroup_mgr.has_source_overlay(ClampSource::Freeze) {
                self.pending_freeze_clear = Some(RetryState {
                    next_ms: now_monotonic_ms().saturating_add(retry_delay_ms(1)),
                    attempts: 1,
                });
            } else {
                self.pending_freeze_clear = None;
                self.refresh_io_frozen_scopes();
            }
            self.io_governor_tier = self.io_governor_tier.min(2);
        } else if freeze_enabled {
            self.pending_freeze_clear = None;
        }
        if was_dry_run != self.cfg.dry_run {
            self.probe_helper();
        }
        if self.mode == Mode::Gaming && !self.cfg.dry_run {
            self.apply_hardware(true);
        }
    }

    /// io_frozen_scopes holds only kernel-confirmed frozen scopes:
    /// a successful cgroup.freeze write is not completion.
    fn refresh_io_frozen_scope(&mut self, cgroup: &str) {
        match self.cgroup_mgr.scope_frozen(cgroup) {
            Some(true) => {
                self.io_frozen_scopes.insert(cgroup.to_string());
            }
            Some(false) => {
                self.io_frozen_scopes.remove(cgroup);
            }
            None => {
                if !self.cgroup_mgr.scope_exists(cgroup) {
                    self.io_frozen_scopes.remove(cgroup);
                }
            }
        }
    }

    fn refresh_io_frozen_scopes(&mut self) {
        // Scopes whose freeze write is awaiting kernel confirmation are
        // rechecked too, without reading events for every deferrable scope.
        let mut scopes: Vec<String> = self.io_frozen_scopes.iter().cloned().collect();
        for (cgroup, applied) in &self.io_governor_applied {
            if !applied.frozen {
                continue;
            }
            if !self.io_frozen_scopes.contains(cgroup) {
                scopes.push(cgroup.clone());
            }
        }
        for cgroup in scopes {
            self.refresh_io_frozen_scope(&cgroup);
        }
    }

    fn reset_io_governor(&mut self) {
        self.io_shield_active = false;
        self.io_governor_tier = 0;
        self.io_governor_hot_since_ms = None;
        self.io_governor_cool_since_ms = None;
        self.io_prev_psi = None;
        self.fg_io_full_ms_s = None;
        self.io_devices.clear();
        self.io_devices_refreshed_ms = None;
        self.io_governor_applied.clear();
        self.io_frozen_scopes.clear();
        self.io_resume_queue.clear();
        self.io_resume_next_ms = 0;
    }

    fn role_for(&self, proc_entry: &ProcEntry) -> Role {
        classify_role_cfg(proc_entry, &self.cfg)
    }

    pub fn poll_interval_ms(&self) -> u64 {
        let eff = self.cfg.effective_thresholds(self.last_total_mb);
        let io_governor_active = self.io_governor_tier > 0
            || !self.io_frozen_scopes.is_empty()
            || !self.io_resume_queue.is_empty();
        let base = if self.mode != Mode::Desktop
            || self.gaming_candidate_since.is_some()
            || self.gaming_absent_since.is_some()
            || io_governor_active
            || self.last_avail_mb < eff.low_mem_cold_mb
        {
            self.cfg.active_poll_ms.max(50)
        } else {
            self.cfg.idle_poll_ms.max(self.cfg.active_poll_ms).max(50)
        };
        // Overhead degradation may slow ordinary polling, but it must not
        // delay thaw/resume decisions while the I/O governor owns scopes.
        if io_governor_active {
            base
        } else {
            base.max(self.overhead_poll_floor_ms)
        }
    }

    pub fn set_overhead_poll_floor_ms(&mut self, floor_ms: u64) {
        self.overhead_poll_floor_ms = floor_ms;
    }

    pub fn set_maintenance_deferred(&mut self, deferred: bool) {
        self.maintenance_deferred = deferred;
    }

    pub fn janitor_enabled(&self) -> bool {
        self.cfg.enable_janitor
    }

    pub fn tick(&mut self, metrics: &SystemMetrics, procs: &mut [ProcEntry]) -> Mode {
        self.tick_at_mut(now_monotonic_ms(), metrics, procs)
    }

    pub fn tick_at(&mut self, now_ms: u64, metrics: &SystemMetrics, procs: &[ProcEntry]) -> Mode {
        let mut owned = procs.to_vec();
        self.tick_at_mut(now_ms, metrics, &mut owned)
    }

    fn tick_at_mut(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &mut [ProcEntry],
    ) -> Mode {
        self.current_now_ms = now_ms;
        self.shutdown_done = false;
        if self.cgroup_mgr.io_weight_effective() != metrics.io_weight_effective {
            // Mechanism appeared or vanished: governor doses recorded
            // under the old mechanism must be reapplied or cleared.
            self.io_governor_applied.clear();
        }
        self.cgroup_mgr
            .set_io_weight_effective(metrics.io_weight_effective);
        // sched_ext may not implement proportional CPU controls; do not
        // treat cpu.weight as an effective dose while it is enabled.
        self.cgroup_mgr
            .set_cpu_controls_effective(metrics.sched.sched_ext_state != "enabled");
        self.enrich_procs(now_ms, procs);
        let mut roles = std::mem::take(&mut self.proc_roles);
        roles.clear();
        roles.extend(procs.iter().map(|proc_entry| self.role_for(proc_entry)));
        self.update_proc_states(now_ms, procs);
        self.update_profiles(now_ms, procs);
        self.calibrate_refault(now_ms, metrics);

        if let Some((prev_us, prev_t)) = self.last_psi_mem_full_us {
            let dt_ms = now_ms.saturating_sub(prev_t);
            if dt_ms >= 200 {
                let du = metrics.psi_mem.full_total_us.saturating_sub(prev_us);
                self.psi_mem_full_stall_ms_s = du / dt_ms;
            }
        }
        self.last_psi_mem_full_us = Some((metrics.psi_mem.full_total_us, now_ms));

        let avail_mb = metrics.mem.avail_kb / 1024;
        self.last_avail_mb = avail_mb;
        if metrics.mem.total_kb > 0 {
            self.last_total_mb = (metrics.mem.total_kb / 1024).max(512);
        }
        let prev_battery = self.on_battery;
        self.on_battery = metrics.power.on_battery;
        let old_mode = self.mode;
        let new_mode = self.decide_mode(now_ms, metrics, procs, &roles);
        self.mode = new_mode;
        if old_mode != new_mode {
            self.mode_since_ms = now_ms;
        }

        self.apply_roles(now_ms, metrics, procs, &roles, old_mode != new_mode);

        if old_mode != new_mode {
            self.stutter.cancel_pending_verify(now_ms);
            if !self.cfg.dry_run {
                self.clear_all_stutter_clamps(now_ms);
                if new_mode != Mode::Gaming {
                    self.cgroup_mgr.clear_source(ClampSource::Phase);
                    self.cgroup_mgr.clear_source(ClampSource::Thermal);
                }
            }
            self.on_mode_transition(old_mode, new_mode, avail_mb, procs, &roles);
        } else if new_mode == Mode::Gaming && prev_battery != self.on_battery {
            self.apply_hardware(true);
        }

        self.update_workload_phase(now_ms, metrics, procs, &roles);
        self.update_io_governor(now_ms, metrics);
        self.update_refault_halt(now_ms, metrics);
        self.maybe_reset_memory_high(now_ms, metrics, avail_mb);
        self.apply_oom_scores(now_ms, procs, &roles);

        if new_mode == Mode::Gaming {
            self.update_thermal_backoff(now_ms, metrics);
        } else {
            self.thermal_throttled = false;
            self.thermal_hot_since_ms = None;
            self.thermal_cool_since_ms = None;
            self.thermal_horizon_tier = 0;
            self.memory_pressure_tick(now_ms, metrics, avail_mb, procs, &roles);
        }

        self.update_predictive_psi(now_ms, metrics, procs, &roles);
        self.update_topology_steering(now_ms, procs, &roles);
        self.update_network_guard(now_ms, metrics, procs, &roles);
        self.periodic_zram(now_ms, metrics);
        self.periodic_clean(now_ms);
        self.observe_stutter_sample(now_ms, metrics, procs, &roles);
        self.prune_states(now_ms);
        self.self_flush_profiles(now_ms);
        self.proc_roles = roles;
        self.mode
    }

    pub fn last_stutter(&self) -> &StutterShares {
        &self.stutter.last_shares
    }

    pub fn drain_stutter_incidents(&mut self) -> Vec<StutterIncident> {
        self.stutter.drain_closed_incidents()
    }

    pub fn stutter_live_json(&self) -> String {
        self.stutter.to_live_json()
    }

    pub fn policy_live_json(&self) -> String {
        self.profiles.policy_json(now_unix_secs())
    }

    pub fn policy_version(&self) -> u64 {
        self.profiles.policy_version()
    }

    pub fn policy_stats(&self) -> (usize, usize, usize) {
        self.profiles.policy_stats(now_unix_secs())
    }

    pub fn thermal_time_to_limit_s(&self) -> Option<u32> {
        self.thermal_time_to_limit_s
    }

    pub fn workload_phase_str(&self) -> &'static str {
        self.workload_phase.as_str()
    }

    pub fn thermal_horizon_tier(&self) -> u8 {
        self.thermal_horizon_tier
    }

    pub fn refault_halt_active(&self) -> bool {
        self.current_now_ms < self.refault_halt_until_ms || self.refault_cool_since_ms.is_some()
    }

    pub fn last_predictive_psi(&self) -> f64 {
        self.last_predictive_psi
    }

    pub fn active_bg_cpuset(&self) -> &str {
        if self.active_bg_cpuset.is_empty() {
            "auto"
        } else {
            &self.active_bg_cpuset
        }
    }

    fn observe_stutter_sample(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) {
        let mut game_target: Option<&ProcEntry> = None;
        let mut fallback_target: Option<&ProcEntry> = None;
        for (proc_entry, role) in procs.iter().zip(roles) {
            if *role == Role::Game
                && game_target.is_none_or(|target: &ProcEntry| proc_entry.rss_kb >= target.rss_kb)
            {
                game_target = Some(proc_entry);
            }
            if *role != Role::Protected
                && fallback_target.is_none_or(|target: &ProcEntry| {
                    proc_entry
                        .utime_ticks
                        .saturating_add(proc_entry.stime_ticks)
                        >= target.utime_ticks.saturating_add(target.stime_ticks)
                })
            {
                fallback_target = Some(proc_entry);
            }
        }
        let target = game_target.or(fallback_target);
        let (target_pid, target_starttime, target_name, target_cgroup, fg_majflt) = match target {
            Some(p) => (
                p.pid,
                p.starttime,
                p.comm.clone(),
                p.cgroup.clone(),
                p.majflt,
            ),
            None => (0, 0, String::new(), String::new(), 0),
        };
        let fg_run_delay_ns = if target_pid > 0 {
            read_target_schedstat_ns(target_pid).0
        } else {
            0
        };
        let (allocstall, pgsteal_direct, nr_writeback, nr_dirty) = (
            metrics.vmstat.allocstall,
            metrics.vmstat.pgsteal_direct,
            metrics.vmstat.nr_writeback,
            metrics.vmstat.nr_dirty,
        );
        let gpu = metrics.gpus.iter().max_by_key(|g| g.vram_total_b);
        let (vram_used, vram_total, gtt_used, edge_c) = gpu.map_or((0, 0, 0, 0.0), |g| {
            (g.vram_used_b, g.vram_total_b, g.gtt_used_b, g.temp_edge_c)
        });
        let temp_c = metrics.k10temp_c.unwrap_or(0.0).max(edge_c);
        let fg_app_key = {
            let k = normalize_app_key(&target_name);
            if k.is_empty() {
                "system".to_string()
            } else {
                k
            }
        };
        let (disk_io_bytes, disk_io_ticks_ms) = disk_io_totals(metrics);
        let fg_io_total = if target_cgroup.is_empty() {
            None
        } else {
            self.cgroup_mgr
                .read_io_pressure(&target_cgroup)
                .map(|pressure| pressure.full_total_us)
        };
        let prev_fg = self
            .fg_io_prev
            .as_ref()
            .map(|(cgroup, total, ms)| (cgroup == &target_cgroup, *total, *ms));
        let mut fg_io_psi_supported = false;
        let mut fg_io_rate = None;
        if let Some(total) = fg_io_total {
            match prev_fg {
                Some((true, prev_total, prev_ms)) if total >= prev_total => {
                    fg_io_psi_supported = true;
                    let dt_ms = now_ms.saturating_sub(prev_ms);
                    if (100..=15_000).contains(&dt_ms) {
                        fg_io_rate = Some((total - prev_total) / dt_ms);
                    }
                }
                Some(_) => {}
                None => fg_io_psi_supported = true,
            }
            self.fg_io_prev = Some((target_cgroup.clone(), total, now_ms));
        } else {
            self.fg_io_prev = None;
        }
        self.fg_io_full_ms_s = fg_io_rate.map(|rate| (rate, now_ms));
        let sample = StutterSample {
            t_mono_ns: now_ms.saturating_mul(1_000_000),
            target_pid,
            target_starttime,
            target_name,
            fg_run_delay_ns,
            psi_cpu_some_us: metrics.psi_cpu.some_total_us,
            psi_mem_some_us: metrics.psi_mem.some_total_us,
            psi_mem_full_us: metrics.psi_mem.full_total_us,
            psi_io_full_us: metrics.psi_io.full_total_us,
            fg_io_psi_full_us: fg_io_total.unwrap_or(0),
            fg_io_psi_supported,
            disk_io_bytes,
            disk_io_ticks_ms,
            disk_io_supported: !metrics.nvmes.is_empty(),
            psi_irq_us: metrics.psi_irq.some_total_us,
            pgsteal_direct,
            allocstall,
            refault_anon: metrics.vmstat.workingset_refault_anon,
            fg_pgmajfault: fg_majflt,
            writeback_bytes: nr_writeback.saturating_mul(page_size_bytes()),
            file_dirty_bytes: nr_dirty.saturating_mul(page_size_bytes()),
            vram_used,
            vram_total,
            gtt_used,
            temp_c,
            temp_crit_c: 95.0,
            thermal_throttled: self.thermal_throttled,
            psi_irq_supported: metrics.psi_irq.present,
            quality: if metrics.psi_mem.present && metrics.psi_cpu.present {
                0.95
            } else {
                0.6
            },
        };
        self.expire_stutter_clamps(now_ms);
        let _shares = self.stutter.observe(sample, now_ms);
        if let Some(out) = self.stutter.take_outcome() {
            if out.record_policy {
                let key = if out.app_key.is_empty() {
                    "system"
                } else {
                    out.app_key.as_str()
                };
                self.profiles.record_policy_outcome(
                    key,
                    &out.cause,
                    out.action.as_str(),
                    out.reward_pct,
                    out.quality,
                    now_unix_secs(),
                );
            }
            if !out.effective && !out.rolled_back {
                match out.action {
                    StutterActionKind::CpuClamp => {
                        self.clear_stutter_field(&out.scope, true, now_ms);
                    }
                    StutterActionKind::IoClamp => {
                        self.clear_stutter_field(&out.scope, false, now_ms);
                    }
                    StutterActionKind::DirectReclaim => {}
                }
            }
        }
        if let Some(rb) = self.stutter.take_rollback() {
            match rb.action {
                StutterActionKind::CpuClamp => {
                    self.clear_stutter_field(&rb.scope, true, now_ms);
                }
                StutterActionKind::IoClamp => {
                    self.clear_stutter_field(&rb.scope, false, now_ms);
                }
                StutterActionKind::DirectReclaim => {}
            }
            eprintln!(
                "syszen stutter-verify: rolled back {} on {} ({} median stall {:.1}ms -> {:.1}ms)",
                rb.action.as_str(),
                rb.scope,
                rb.cause,
                rb.pre_stall_ms,
                rb.post_stall_ms
            );
            return;
        }
        if !self.stutter.is_verifying() && !self.cfg.dry_run {
            let phase_allows = !matches!(
                self.workload_phase,
                WorkloadPhase::Loading | WorkloadPhase::ShaderCompile
            );
            if phase_allows && self.thermal_horizon_tier <= 1 && !self.refault_halt_active() {
                if let Some(cause_idx) = self.stutter.triggered_cause() {
                    let sh = self.stutter.last_shares.shares;
                    let top_s = sh[cause_idx];
                    let second_s = sh
                        .iter()
                        .enumerate()
                        .filter(|&(i, _)| i != cause_idx)
                        .map(|(_, &v)| v)
                        .fold(0.0f64, f64::max);
                    // Only intervene cleanly on single dominant cause (>=55%, clear lead over 2nd)
                    if top_s >= 0.55 && second_s < top_s * 0.70 {
                        let cause = CAUSES[cause_idx];
                        let fg_scopes: HashSet<&str> = procs
                            .iter()
                            .filter(|p| {
                                !p.cgroup.is_empty()
                                    && (p.cgroup == target_cgroup
                                        || normalize_app_key(&p.comm) == fg_app_key)
                            })
                            .map(|p| p.cgroup.as_str())
                            .collect();
                        let deltas = self.refresh_scope_deltas(now_ms, &fg_scopes, &fg_app_key);
                        if let Some(cg) = select_culprit_scope(
                            &self.active_roles,
                            &deltas,
                            &fg_scopes,
                            &fg_app_key,
                            cause_idx,
                        ) {
                            if self.stutter.can_act(&cg, cause, now_ms) {
                                let now_unix = now_unix_secs();
                                match cause_idx {
                                    0 => {
                                        let act = StutterActionKind::CpuClamp;
                                        let backoff_key = (
                                            fg_app_key.clone(),
                                            cause.to_string(),
                                            act.as_str().to_string(),
                                        );
                                        if !self.action_backoff_active(&backoff_key, now_ms) {
                                            let dec = self.profiles.policy_decision(
                                                &fg_app_key,
                                                cause,
                                                act.as_str(),
                                                now_unix,
                                            );
                                            if dec.allow {
                                                self.action_backoff.remove(&backoff_key);
                                                let ordinary = self.ordinary_background(&cg);
                                                let cap = match dec.escalation_level {
                                                    0 => 20,
                                                    1 => 15,
                                                    _ => 10,
                                                };
                                                let cap = if ordinary { cap.max(20) } else { cap };
                                                let applied =
                                                    if self.cgroup_mgr.cpu_controls_effective() {
                                                        self.cgroup_mgr
                                                            .effective_weight(&cg, true)
                                                            .and_then(|current| {
                                                                stutter_weight_dose(
                                                                    current,
                                                                    cap,
                                                                    if ordinary { cap } else { 1 },
                                                                )
                                                            })
                                                            .is_some_and(|w| {
                                                                self.cgroup_mgr
                                                                    .set_cpu_weight(
                                                                        &cg,
                                                                        ClampSource::Stutter,
                                                                        Some(w),
                                                                    )
                                                                    .is_ok()
                                                            })
                                                    } else {
                                                        self.apply_stutter_cpuset(
                                                            &cg,
                                                            dec.escalation_level as u64,
                                                            now_ms,
                                                        )
                                                    };
                                                if applied {
                                                    self.set_stutter_expiry(
                                                        &cg,
                                                        true,
                                                        now_ms.saturating_add(STUTTER_CLAMP_TTL_MS),
                                                    );
                                                    self.stutter.record_action_with_verify(
                                                        &fg_app_key,
                                                        &cg,
                                                        cause,
                                                        act,
                                                        now_ms,
                                                    );
                                                } else {
                                                    self.stutter.record_cooldown(&cg, now_ms);
                                                }
                                            } else {
                                                self.record_suppressed_backoff(
                                                    backoff_key,
                                                    now_ms,
                                                    dec.state,
                                                );
                                            }
                                        }
                                    }
                                    1 => {
                                        let act = StutterActionKind::DirectReclaim;
                                        let backoff_key = (
                                            fg_app_key.clone(),
                                            cause.to_string(),
                                            act.as_str().to_string(),
                                        );
                                        let reclaim_key = (cg.clone(), act.as_str().to_string());
                                        if !self.action_backoff_active(&backoff_key, now_ms)
                                            && !self.reclaim_backoff_active(&reclaim_key, now_ms)
                                        {
                                            let dec = self.profiles.policy_decision(
                                                &fg_app_key,
                                                cause,
                                                act.as_str(),
                                                now_unix,
                                            );
                                            if dec.allow {
                                                self.action_backoff.remove(&backoff_key);
                                                let mb = match dec.escalation_level {
                                                    0 => 64,
                                                    1 => 128,
                                                    _ => 192,
                                                };
                                                // A potentially visible scope gets only
                                                // the bounded first reclaim dose.
                                                let mb = if self.ordinary_background(&cg) {
                                                    mb.min(64)
                                                } else {
                                                    mb
                                                };
                                                if self.try_reclaim(&cg, mb * MIB) {
                                                    self.reclaim_backoff.remove(&reclaim_key);
                                                    self.stutter.record_action_with_verify(
                                                        &fg_app_key,
                                                        &cg,
                                                        cause,
                                                        act,
                                                        now_ms,
                                                    );
                                                } else {
                                                    self.record_reclaim_failure(
                                                        reclaim_key,
                                                        now_ms,
                                                    );
                                                }
                                            } else {
                                                self.record_suppressed_backoff(
                                                    backoff_key,
                                                    now_ms,
                                                    dec.state,
                                                );
                                            }
                                        }
                                    }
                                    4 => {
                                        let act = StutterActionKind::IoClamp;
                                        let backoff_key = (
                                            fg_app_key.clone(),
                                            cause.to_string(),
                                            act.as_str().to_string(),
                                        );
                                        if !self.action_backoff_active(&backoff_key, now_ms) {
                                            let dec = self.profiles.policy_decision(
                                                &fg_app_key,
                                                cause,
                                                act.as_str(),
                                                now_unix,
                                            );
                                            if dec.allow {
                                                self.action_backoff.remove(&backoff_key);
                                                let ordinary = self.ordinary_background(&cg);
                                                let cap = match dec.escalation_level {
                                                    0 => 40,
                                                    1 => 20,
                                                    _ => 10,
                                                };
                                                let cap = if ordinary { cap.max(40) } else { cap };
                                                let applied =
                                                    if self.cgroup_mgr.io_weight_effective() {
                                                        self.cgroup_mgr
                                                            .effective_weight(&cg, false)
                                                            .and_then(|current| {
                                                                stutter_weight_dose(
                                                                    current,
                                                                    cap,
                                                                    if ordinary { cap } else { 1 },
                                                                )
                                                            })
                                                            .is_some_and(|w| {
                                                                self.cgroup_mgr
                                                                    .set_io_weight(
                                                                        &cg,
                                                                        ClampSource::Stutter,
                                                                        Some(w),
                                                                    )
                                                                    .is_ok()
                                                            })
                                                    } else {
                                                        self.apply_stutter_io_fallback(
                                                            &cg,
                                                            dec.escalation_level as u64,
                                                            now_ms,
                                                        )
                                                    };
                                                if applied {
                                                    self.set_stutter_expiry(
                                                        &cg,
                                                        false,
                                                        now_ms.saturating_add(STUTTER_CLAMP_TTL_MS),
                                                    );
                                                    self.stutter.record_action_with_verify(
                                                        &fg_app_key,
                                                        &cg,
                                                        cause,
                                                        act,
                                                        now_ms,
                                                    );
                                                } else {
                                                    self.stutter.record_cooldown(&cg, now_ms);
                                                }
                                            } else {
                                                self.record_suppressed_backoff(
                                                    backoff_key,
                                                    now_ms,
                                                    dec.state,
                                                );
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn update_workload_phase(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) {
        if self.mode == Mode::Desktop {
            self.workload_phase = WorkloadPhase::Desktop;
            self.phase_cand = None;
            return;
        }
        let mut game_target: Option<&ProcEntry> = None;
        let mut fallback_target: Option<&ProcEntry> = None;
        for (proc_entry, role) in procs.iter().zip(roles) {
            if *role == Role::Game
                && game_target.is_none_or(|target: &ProcEntry| proc_entry.rss_kb >= target.rss_kb)
            {
                game_target = Some(proc_entry);
            }
            if (*role == Role::Game || self.mode == Mode::Build)
                && fallback_target.is_none_or(|target: &ProcEntry| {
                    proc_entry
                        .utime_ticks
                        .saturating_add(proc_entry.stime_ticks)
                        >= target.utime_ticks.saturating_add(target.stime_ticks)
                })
            {
                fallback_target = Some(proc_entry);
            }
        }
        let fg = game_target.or(fallback_target);
        let (fg_pid, fg_ticks, fg_rss) = fg.map_or((0, 0, 0), |p| {
            (p.pid, p.utime_ticks.saturating_add(p.stime_ticks), p.rss_kb)
        });
        let nvme_rd: u64 = metrics.nvmes.iter().map(|n| n.read_bytes).sum();
        let gpu_busy = metrics
            .gpus
            .iter()
            .map(|g| g.gpu_busy_pct.max(0) as f64)
            .fold(0.0f64, f64::max);

        if let Some((prev_ms, prev_rd, prev_maj, prev_pid, prev_ticks, prev_rss)) = self.phase_prev
        {
            let dt_s = now_ms.saturating_sub(prev_ms) as f64 / 1000.0;
            if dt_s >= 0.25 {
                let alpha = (dt_s / (2.0 + dt_s)).clamp(0.05, 0.7);
                let rd_mb_s = nvme_rd.saturating_sub(prev_rd) as f64 / 1_048_576.0 / dt_s;
                let maj_s = metrics.vmstat.pgmajfault.saturating_sub(prev_maj) as f64 / dt_s;
                let (cpu_cores, rss_v) = if fg_pid == prev_pid && fg_pid > 0 {
                    let dc = fg_ticks.saturating_sub(prev_ticks) as f64 / 100.0 / dt_s;
                    let rv = (fg_rss as f64 - prev_rss as f64) / 1024.0 / dt_s;
                    (dc, rv)
                } else {
                    (0.0, 0.0)
                };
                self.ewma_gpu_busy += (gpu_busy - self.ewma_gpu_busy) * alpha;
                self.ewma_read_mb_s += (rd_mb_s - self.ewma_read_mb_s) * alpha;
                self.ewma_rss_v_mb_s += (rss_v - self.ewma_rss_v_mb_s) * alpha;
                self.ewma_cpu_cores += (cpu_cores - self.ewma_cpu_cores) * alpha;
                self.ewma_majflt_s += (maj_s - self.ewma_majflt_s) * alpha;
                self.phase_prev = Some((
                    now_ms,
                    nvme_rd,
                    metrics.vmstat.pgmajfault,
                    fg_pid,
                    fg_ticks,
                    fg_rss,
                ));
            }
        } else {
            self.phase_prev = Some((
                now_ms,
                nvme_rd,
                metrics.vmstat.pgmajfault,
                fg_pid,
                fg_ticks,
                fg_rss,
            ));
            self.workload_phase = if self.mode == Mode::Build {
                WorkloadPhase::ShaderCompile
            } else {
                WorkloadPhase::Gameplay
            };
            self.phase_since_ms = now_ms;
            return;
        }

        let phys = cached_topology().physical_cores.max(2) as f64;
        let loading_cond = (self.ewma_read_mb_s >= 20.0
            || (self.ewma_read_mb_s >= 8.0 && self.ewma_majflt_s >= 50.0))
            && self.ewma_gpu_busy <= 70.0
            && (self.ewma_rss_v_mb_s >= 5.0 || self.ewma_majflt_s >= 20.0)
            && !(self.workload_phase == WorkloadPhase::Gameplay
                && self.ewma_gpu_busy >= 80.0
                && self.ewma_read_mb_s < 50.0);
        let shader_thresh = 3.5_f64.max(0.55 * phys);
        let shader_cond = self.mode == Mode::Build
            || (self.ewma_cpu_cores >= shader_thresh
                && self.ewma_gpu_busy <= 40.0
                && self.ewma_read_mb_s <= 10.0
                && self.ewma_majflt_s < 20.0);
        let gameplay_cond = self.mode == Mode::Gaming
            && (self.ewma_gpu_busy >= 65.0
                || (self.ewma_gpu_busy >= 55.0 && self.ewma_cpu_cores >= 1.5))
            && self.ewma_rss_v_mb_s.abs() < 20.0
            && self.ewma_majflt_s < 30.0;
        let menu_cond = self.mode == Mode::Gaming
            && ((self.ewma_gpu_busy <= 35.0 && self.ewma_cpu_cores <= 1.0)
                || (self.ewma_gpu_busy <= 60.0 && self.ewma_cpu_cores <= 0.7))
            && self.ewma_read_mb_s <= 2.0
            && self.ewma_rss_v_mb_s.abs() <= 2.0
            && self.ewma_majflt_s <= 5.0;

        let cand = if loading_cond {
            WorkloadPhase::Loading
        } else if shader_cond {
            WorkloadPhase::ShaderCompile
        } else if gameplay_cond {
            WorkloadPhase::Gameplay
        } else if menu_cond {
            WorkloadPhase::MenuIdle
        } else {
            self.workload_phase
        };

        if cand == self.workload_phase {
            self.phase_cand = None;
            return;
        }
        let fast_loading = cand == WorkloadPhase::Loading
            && self.ewma_read_mb_s >= 100.0
            && self.ewma_gpu_busy < 50.0;
        let fast_resume = self.workload_phase == WorkloadPhase::MenuIdle
            && cand == WorkloadPhase::Gameplay
            && (self.ewma_cpu_cores > 1.5 || self.ewma_gpu_busy > 70.0);
        let req_persist_ms = if fast_loading || fast_resume {
            1_000
        } else {
            match cand {
                WorkloadPhase::Loading => 1_500,
                WorkloadPhase::Gameplay => 2_000,
                WorkloadPhase::ShaderCompile => 3_000,
                WorkloadPhase::MenuIdle => 5_000,
                WorkloadPhase::Desktop => 1_000,
            }
        };
        let min_dwell_ms = if fast_loading || fast_resume {
            0
        } else if self.workload_phase == WorkloadPhase::Loading {
            3_000
        } else {
            5_000
        };
        if now_ms.saturating_sub(self.phase_since_ms) < min_dwell_ms {
            return;
        }
        match self.phase_cand {
            Some((prev_c, since)) if prev_c == cand => {
                if now_ms.saturating_sub(since) >= req_persist_ms {
                    let prev_ph = self.workload_phase;
                    self.workload_phase = cand;
                    self.phase_since_ms = now_ms;
                    self.phase_cand = None;
                    self.stutter.bump_epoch(now_ms);
                    if !self.cfg.dry_run && prev_ph != cand {
                        self.clear_all_stutter_clamps(now_ms);
                        self.cgroup_mgr.clear_source(ClampSource::Phase);
                        let loading_io_w = match self.cfg.aggressiveness {
                            Aggressiveness::Balanced => 800,
                            Aggressiveness::Aggressive => 1000,
                            Aggressiveness::Extreme => 1200,
                        };
                        let bg_idle_w = match self.cfg.aggressiveness {
                            Aggressiveness::Balanced => 40,
                            Aggressiveness::Aggressive => 15,
                            Aggressiveness::Extreme => 5,
                        };
                        for (cg, r) in &self.active_roles {
                            if *r == Role::Game {
                                if cand == WorkloadPhase::Loading {
                                    let _ = self.cgroup_mgr.set_io_weight(
                                        cg,
                                        ClampSource::Phase,
                                        Some(loading_io_w),
                                    );
                                }
                            } else if *r == Role::Background
                                && self.thermal_horizon_tier == 0
                                && self.mode == Mode::Gaming
                                && cand == WorkloadPhase::MenuIdle
                            {
                                // RULE overlay-floor-precedence: Phase is a
                                // restrictive overlay, so an ordinary
                                // Background scope must not drop below the
                                // interactive floor even here.
                                let dose = self.background_cpu_weight(cg, bg_idle_w);
                                let _ = self.cgroup_mgr.set_cpu_weight(
                                    cg,
                                    ClampSource::Phase,
                                    Some(dose),
                                );
                            }
                        }
                    }
                }
            }
            _ => self.phase_cand = Some((cand, now_ms)),
        }
    }

    fn update_refault_halt(&mut self, now_ms: u64, metrics: &SystemMetrics) {
        // 1. Track refault rate (pages/sec) for Refault Halt safety latch
        if let Some((p_ms, p_rf)) = self.refault_prev_rate {
            let dt_s = now_ms.saturating_sub(p_ms) as f64 / 1000.0;
            if dt_s >= 0.4 {
                let rate =
                    metrics.vmstat.workingset_refault_anon.saturating_sub(p_rf) as f64 / dt_s;
                self.refault_prev_rate = Some((now_ms, metrics.vmstat.workingset_refault_anon));
                if rate > 100.0 {
                    self.refault_cool_since_ms = None;
                    let since = *self.refault_hot_since_ms.get_or_insert(now_ms);
                    if now_ms.saturating_sub(since) >= 2_000 {
                        if now_ms >= self.refault_halt_until_ms {
                            self.predictive_gain_x1000 = (self.predictive_gain_x1000 / 2).max(250);
                            self.stutter.bump_epoch(now_ms);
                            self.clear_all_stutter_clamps(now_ms);
                            let _ = self.clear_dynamic_memory_high();
                        }
                        self.refault_halt_until_ms = now_ms.saturating_add(45_000);
                    }
                } else {
                    self.refault_hot_since_ms = None;
                    if now_ms >= self.refault_halt_until_ms
                        && rate < 25.0
                        && self.refault_cool_since_ms.is_some()
                    {
                        if let Some(cs) = self.refault_cool_since_ms {
                            if now_ms.saturating_sub(cs) >= 5_000 {
                                self.refault_cool_since_ms = None;
                            }
                        }
                    } else if now_ms < self.refault_halt_until_ms && rate < 25.0 {
                        let _ = self.refault_cool_since_ms.get_or_insert(now_ms);
                    }
                }
            }
        } else {
            self.refault_prev_rate = Some((now_ms, metrics.vmstat.workingset_refault_anon));
        }
    }

    fn update_predictive_psi(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) {
        // Predictive PSI PD controller
        if let Some((p_ms, p_us)) = self.pred_prev_psi {
            let dt_s = now_ms.saturating_sub(p_ms) as f64 / 1000.0;
            if dt_s >= 0.4 {
                let rate_ms_s =
                    (metrics.psi_mem.full_total_us.saturating_sub(p_us) as f64 / 1000.0) / dt_s;
                let a = (dt_s / (2.0 + dt_s)).clamp(0.05, 0.7);
                let prev_e = self.pred_psi_ewma;
                self.pred_psi_ewma += (rate_ms_s - self.pred_psi_ewma) * a;
                let raw_slope = (self.pred_psi_ewma - prev_e) / dt_s;
                self.pred_psi_slope += (raw_slope - self.pred_psi_slope) * a;
                self.pred_prev_psi = Some((now_ms, metrics.psi_mem.full_total_us));
            }
        } else {
            self.pred_prev_psi = Some((now_ms, metrics.psi_mem.full_total_us));
        }
        let forecast = (self.pred_psi_ewma + 3.0 * self.pred_psi_slope).max(0.0);
        self.last_predictive_psi = forecast;

        let phase_gain = match self.workload_phase {
            WorkloadPhase::Loading => 0.0,
            WorkloadPhase::ShaderCompile => 0.25,
            WorkloadPhase::MenuIdle => 0.75,
            WorkloadPhase::Gameplay | WorkloadPhase::Desktop => 1.0,
        } * (self.predictive_gain_x1000 as f64 / 1000.0);

        let gated_off = self.cfg.dry_run
            || phase_gain <= 0.0
            || self.refault_halt_active()
            // RULE harm-rollback: a slow chronic refault caused by our own
            // dose never trips the halt latch (which needs a >100 pages/s
            // spike for 2 s), so mirror the pageout gate here too.
            || self.refault_per_gib_x1000 > 80
            || self.thermal_horizon_tier >= 2
            || self.thermal_throttled
            || (self.on_battery && self.cfg.enable_battery_guard)
            || self.stutter.is_verifying()
            || now_ms.saturating_sub(self.pred_last_trim_ms) < 10_000
            || self
                .last_level2_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < 10_000)
            || self
                .last_level3_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < 10_000);
        if gated_off {
            return;
        }
        let err = forecast - 5.0;
        if err < 2.0 {
            return;
        }
        let raw_mb = (err * 8.0 + self.pred_psi_slope.max(0.0) * 6.0) * phase_gain;
        let step_mb = ((raw_mb / 64.0).floor() as u64 * 64).clamp(0, 128);
        if step_mb < 64 {
            return;
        }
        // Pick heaviest idle Background scope cleanly
        let mut bg_load: HashMap<&str, u64> = HashMap::with_capacity(procs.len().min(64));
        for (p, role) in procs.iter().zip(roles) {
            if !p.cgroup.is_empty() && *role == Role::Background {
                *bg_load.entry(p.cgroup.as_str()).or_default() += p.rss_kb;
            }
        }
        if let Some((cg, _)) = self
            .active_roles
            .iter()
            // RULE single-dose-arbiter: the target must pass the exact same
            // eligibility gate as every other hard memory dose. An ordinary
            // Background scope may be the visible window on the second
            // monitor, and this path used to pick it regardless.
            .filter(|(c, r)| *r == Role::Background && self.hard_clamp_eligible(c))
            .max_by_key(|(c, _)| bg_load.get(c.as_str()).copied().unwrap_or(0))
            .cloned()
        {
            self.pred_last_trim_ms = now_ms;
            self.try_reclaim(&cg, step_mb * MIB);
        }
    }

    fn read_fg_hot_cpumask(&self, procs: &[ProcEntry], roles: &[Role]) -> u128 {
        let Some(fg) = procs
            .iter()
            .zip(roles)
            .filter(|(_, role)| **role == Role::Game)
            .map(|(proc_entry, _)| proc_entry)
            .max_by_key(|p| p.rss_kb)
        else {
            return 0;
        };
        let mut path = PathBuf::from(format!("/proc/{}/task", fg.pid));
        let Ok(rd) = fs::read_dir(&path) else {
            return 0;
        };
        let mut mask = 0u128;
        let mut buf = String::with_capacity(256);
        for entry in rd.flatten().take(24) {
            path.push(entry.file_name());
            path.push("stat");
            buf.clear();
            if fs::File::open(&path)
                .and_then(|mut f| std::io::Read::read_to_string(&mut f, &mut buf))
                .is_ok()
            {
                if let Some(rp) = buf.rfind(')') {
                    if let Some(after) = buf.get(rp + 2..) {
                        if let Some(cpu_tok) = after.split_ascii_whitespace().nth(36) {
                            if let Ok(cpu) = cpu_tok.parse::<usize>() {
                                if cpu < 128 {
                                    mask |= 1u128 << cpu;
                                }
                            }
                        }
                    }
                }
            }
            path.pop();
            path.pop();
        }
        mask
    }

    fn topology_steer_eligible(role: Role, deferrable: bool) -> bool {
        matches!(role, Role::Indexer) || (role == Role::Background && deferrable)
    }

    fn topology_bg_target_count(effective: usize, aggressiveness: Aggressiveness) -> usize {
        if effective < 4 {
            return 0;
        }
        let (numerator, denominator) = match aggressiveness {
            Aggressiveness::Balanced => (1, 2),
            Aggressiveness::Aggressive => (3, 8),
            Aggressiveness::Extreme => (1, 4),
        };
        effective
            .saturating_mul(numerator)
            .div_ceil(denominator)
            .max(2)
            .min((effective / 2).max(2))
    }

    fn parent_cpuset_mask(&mut self, cgroup: &str) -> Option<u128> {
        let parent = cgroup
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .unwrap_or("");
        if parent.is_empty() {
            return Some(cached_topology().online_mask);
        }
        self.cgroup_mgr
            .effective_cpuset_str(parent)
            .map(|list| parse_cpulist_mask(&list))
    }

    fn topology_base_mask(&mut self, scopes: &[String]) -> u128 {
        // Derive the dose from the parent/online mask, never from a scope
        // syszen already steered. Reading a steered scope's effective mask
        // ratcheted 16 CPUs to 4 and then to one SMT pair.
        let mut mask = cached_topology().online_mask;
        for scope in scopes {
            if let Some(parent) = self.parent_cpuset_mask(scope) {
                if parent == 0 {
                    return 0;
                }
                mask &= parent;
                if mask == 0 {
                    return 0;
                }
            }
        }
        mask
    }

    fn update_topology_steering(&mut self, now_ms: u64, procs: &[ProcEntry], roles: &[Role]) {
        let want_steer = self.cfg.enable_topology_steering
            && !self.cfg.dry_run
            && (self.mode == Mode::Gaming || self.thermal_horizon_tier >= 1);
        let mut desired_scopes: Vec<String> = if want_steer {
            self.active_roles
                .iter()
                .filter(|(cgroup, role)| {
                    Self::topology_steer_eligible(*role, self.deferrable_scopes.contains(cgroup))
                })
                .map(|(cgroup, _)| cgroup.clone())
                .collect()
        } else {
            Vec::new()
        };
        if want_steer
            && !desired_scopes.is_empty()
            && (self.desired_bg_cpuset.is_empty()
                || now_ms.saturating_sub(self.last_topo_ms) >= 30_000)
        {
            self.last_topo_ms = now_ms;
            let topo = cached_topology();
            let irq_hot = self.irq_mon.hot_mask(now_ms, topo.online_mask);
            let fg_hot = self.read_fg_hot_cpumask(procs, roles);
            let eff_mask = self.topology_base_mask(&desired_scopes);
            let target = Self::topology_bg_target_count(
                eff_mask.count_ones() as usize,
                self.cfg.aggressiveness,
            );
            let (bg_mask, _) = pick_bg_cpumask_with_target(topo, eff_mask, fg_hot, irq_hot, target);
            if bg_mask == 0 {
                self.desired_bg_cpuset.clear();
                desired_scopes.clear();
            } else {
                self.desired_bg_cpuset = format_cpulist(bg_mask);
            }
        }
        let desired_set: HashSet<&str> = desired_scopes.iter().map(String::as_str).collect();
        let tracked: Vec<String> = self.topo_steered_scopes.keys().cloned().collect();
        for cgroup in tracked {
            if desired_set.contains(cgroup.as_str()) {
                continue;
            }
            let Some(state) = self.topo_steered_scopes.get(&cgroup).cloned() else {
                continue;
            };
            if self.stutter_cpuset_scopes.contains_key(&cgroup) {
                // A stutter clamp owns the cpuset until its expiry; drop
                // only the topology claim so clearing the clamp restores
                // the original value instead of a stale topology mask.
                self.topo_steered_scopes.remove(&cgroup);
                continue;
            }
            if state.applied_mask.is_none() {
                self.topo_steered_scopes.remove(&cgroup);
                continue;
            }
            if state.release_pending && now_ms < state.next_retry_ms {
                continue;
            }
            match self.cgroup_mgr.set_cpuset_cpus(&cgroup, None) {
                Ok(_) => {
                    self.topo_steered_scopes.remove(&cgroup);
                }
                Err(_) => {
                    let attempts = state.attempts.saturating_add(1);
                    self.topo_steered_scopes.insert(
                        cgroup,
                        TopoScopeState {
                            release_pending: true,
                            next_retry_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
                            attempts,
                            ..state
                        },
                    );
                }
            }
        }
        if !want_steer || desired_scopes.is_empty() {
            self.desired_bg_cpuset.clear();
            self.refresh_active_bg_cpuset();
            return;
        }
        if self.desired_bg_cpuset.is_empty() {
            self.refresh_active_bg_cpuset();
            return;
        }
        let mask = self.desired_bg_cpuset.clone();
        for cgroup in &desired_scopes {
            if self.stutter_cpuset_scopes.contains_key(cgroup) {
                continue;
            }
            let state = self
                .topo_steered_scopes
                .get(cgroup)
                .cloned()
                .unwrap_or_default();
            if state.applied_mask.as_deref() == Some(mask.as_str())
                || state.blocked_mask.as_deref() == Some(mask.as_str())
                || now_ms < state.next_retry_ms
            {
                continue;
            }
            match self.cgroup_mgr.set_cpuset_cpus(cgroup, Some(&mask)) {
                Ok(true) => {
                    self.topo_steered_scopes.insert(
                        cgroup.clone(),
                        TopoScopeState {
                            applied_mask: Some(mask.clone()),
                            ..TopoScopeState::default()
                        },
                    );
                }
                Ok(false) => {
                    self.topo_steered_scopes.insert(
                        cgroup.clone(),
                        TopoScopeState {
                            blocked_mask: Some(mask.clone()),
                            ..TopoScopeState::default()
                        },
                    );
                }
                Err(_) => {
                    let attempts = state.attempts.saturating_add(1);
                    self.topo_steered_scopes.insert(
                        cgroup.clone(),
                        TopoScopeState {
                            blocked_mask: None,
                            release_pending: false,
                            next_retry_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
                            attempts,
                            ..state
                        },
                    );
                }
            }
        }
        self.refresh_active_bg_cpuset();
    }

    fn net_guard_needs_restore(&self) -> bool {
        self.net_guard_applied || self.net_guard_unknown || !self.net_guard_key.is_empty()
    }

    fn net_guard_schedule_retry(&mut self, now_ms: u64) -> u64 {
        let shift = self.net_guard_retry_attempts.min(4);
        let delay = NET_GUARD_RETRY_MS.saturating_mul(1u64 << shift).min(60_000);
        self.net_guard_retry_attempts = self.net_guard_retry_attempts.saturating_add(1);
        self.net_guard_backoff_until_ms = now_ms.saturating_add(delay);
        delay
    }

    fn record_net_guard_desired(&mut self, desired: &NetGuardDesired, key: String, now_ms: u64) {
        self.net_guard_key = key;
        self.net_guard_key_id = desired.key_id();
        self.net_guard_pending_key.clear();
        self.net_guard_interface = desired.interface.clone();
        self.net_guard_priority = desired.priority;
        self.net_guard_wifi_latency = desired.wifi_latency;
        self.net_guard_rps_mask = desired.rps_mask;
        self.net_guard_bufferbloat_guard = desired.bufferbloat_guard;
        self.net_guard_scopes = desired.scopes.len();
        self.net_guard_last_heartbeat_ms = now_ms;
    }

    fn clear_net_guard_recorded_state(&mut self) {
        self.net_guard_key.clear();
        self.net_guard_key_id.clear();
        self.net_guard_interface.clear();
        self.net_guard_priority = false;
        self.net_guard_wifi_latency = false;
        self.net_guard_rps_mask = 0;
        self.net_guard_bufferbloat_guard = false;
        self.net_guard_scopes = 0;
    }

    fn net_guard_desired(
        &mut self,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) -> Option<NetGuardDesired> {
        self.net_guard_scopes_skipped = 0;
        if !self.cfg.enable_network_guard
            || self.cfg.dry_run
            || self.mode != Mode::Gaming
            || !metrics.net.present
            || !metrics.net.carrier
        {
            return None;
        }
        let topo = cached_topology();
        let fg_hot = self.read_fg_hot_cpumask(procs, roles);
        let irq_affinity_mask = parse_cpulist_mask(&metrics.net.irq_affinity);
        let irq_hot = if irq_affinity_mask.count_ones() == 1 {
            irq_affinity_mask
        } else {
            0
        };
        let (bg_mask, _) = pick_bg_cpumask(topo, topo.online_mask, fg_hot, irq_hot);
        let same_interface =
            self.net_guard_applied && self.net_guard_interface == metrics.net.interface;
        let rps_mask = if self.cfg.net_rps_steering && metrics.net.rx_queues == 1 {
            if same_interface && self.net_guard_rps_mask != 0 {
                self.net_guard_rps_mask
            } else {
                bg_mask
            }
        } else {
            0
        };
        let uid = current_uid();
        let mut scopes = Vec::new();
        let mut scopes_skipped = 0usize;
        if self.cfg.net_priority {
            for (scope, role) in &self.active_roles {
                if matches!(role, Role::Background | Role::Indexer)
                    && self.deferrable_scopes.contains(scope.as_str())
                {
                    match normalize_user_scope(scope, uid) {
                        Some(full) => scopes.push(full),
                        None => scopes_skipped = scopes_skipped.saturating_add(1),
                    }
                }
            }
            scopes.sort();
            scopes.dedup();
            if scopes.len() > NET_MAX_SCOPES {
                scopes_skipped = scopes_skipped.saturating_add(scopes.len() - NET_MAX_SCOPES);
                scopes.truncate(NET_MAX_SCOPES);
            }
        }
        self.net_guard_scopes_skipped = scopes_skipped;
        let desired = NetGuardDesired {
            interface: metrics.net.interface.clone(),
            ifindex: metrics.net.ifindex,
            // Reported priority stays honest: CAKE runs for either
            // priority or bufferbloat shaping, but the flag mirrors config.
            priority: self.cfg.net_priority,
            wifi_latency: self.cfg.net_wifi_latency && metrics.net.wireless,
            rps_mask,
            bufferbloat_guard: self.cfg.net_bufferbloat_guard,
            up_mbps: self.cfg.net_up_mbps,
            down_mbps: self.cfg.net_down_mbps,
            scopes,
        };
        if !desired.priority
            && !desired.wifi_latency
            && desired.rps_mask == 0
            && !desired.bufferbloat_guard
        {
            return None;
        }
        desired.validate().then_some(desired)
    }

    fn update_network_guard(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) {
        let Some(desired) = self.net_guard_desired(metrics, procs, roles) else {
            self.net_guard_pending_key.clear();
            if self.net_guard_needs_restore() {
                self.restore_network_guard(now_ms, false);
            }
            return;
        };
        let key = desired.canonical_key();
        if (self.net_guard_applied || self.net_guard_unknown) && self.net_guard_key == key {
            self.net_guard_pending_key.clear();
            if (self.net_guard_unknown
                || self.net_guard_degraded
                || now_ms.saturating_sub(self.net_guard_last_heartbeat_ms)
                    >= NET_GUARD_HEARTBEAT_MS)
                && now_ms >= self.net_guard_backoff_until_ms
            {
                self.apply_network_guard(now_ms, desired, key);
            }
            return;
        }
        if self.net_guard_pending_key != key {
            self.net_guard_pending_key = key;
            self.net_guard_pending_since_ms = now_ms;
            return;
        }
        if now_ms.saturating_sub(self.net_guard_pending_since_ms) < NET_GUARD_DEBOUNCE_MS
            || now_ms < self.net_guard_backoff_until_ms
        {
            return;
        }
        self.apply_network_guard(now_ms, desired, key);
    }

    fn apply_network_guard(&mut self, now_ms: u64, desired: NetGuardDesired, key: String) {
        // The helper bounds one apply/restore with NET_HELPER_REQUEST_BUDGET_MS
        // across all of its external commands; the client deadline is derived
        // from that same budget plus a margin. A shorter client timeout would
        // give up while the helper is still mutating and drop the reply after
        // the fact (RULE failure-class-ipc).
        let timeout = Duration::from_millis(NET_GUARD_CLIENT_TIMEOUT_MS);
        let desired_key_id = desired.key_id();
        match send_net_guard(&NetGuardCommand::Apply(desired.clone()), timeout) {
            Ok(response) => {
                self.net_guard_connected = true;
                let held_desired = response.key_id == desired_key_id;
                let held_previous =
                    !response.key_id.is_empty() && response.key_id == self.net_guard_key_id;
                if response.ok && response.applied && held_desired {
                    self.net_guard_applied = true;
                    self.net_guard_degraded = response.degraded;
                    self.net_guard_unknown = false;
                    self.net_guard_calls_ok = self.net_guard_calls_ok.saturating_add(1);
                    if response.degraded {
                        self.net_guard_last_error = response.message.clone();
                        let delay = self.net_guard_schedule_retry(now_ms);
                        self.record_net_guard_desired(&desired, key, now_ms);
                        self.net_guard_last_heartbeat_ms =
                            now_ms.saturating_sub(NET_GUARD_HEARTBEAT_MS.saturating_sub(delay));
                    } else {
                        self.net_guard_last_error.clear();
                        self.net_guard_retry_attempts = 0;
                        self.net_guard_backoff_until_ms = 0;
                        self.record_net_guard_desired(&desired, key, now_ms);
                    }
                    return;
                }
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = if response.applied && !held_desired && !held_previous {
                    "owner_conflict".to_string()
                } else if response.ok {
                    "unexpected_response".to_string()
                } else {
                    response.message.clone()
                };
                if held_desired {
                    self.record_net_guard_desired(&desired, key, now_ms);
                    self.net_guard_applied = response.applied;
                    self.net_guard_degraded = true;
                    self.net_guard_unknown = !response.applied;
                } else if held_previous {
                    self.net_guard_applied = response.applied;
                    self.net_guard_degraded = true;
                    self.net_guard_unknown = !response.applied;
                } else {
                    self.net_guard_applied = false;
                    self.net_guard_degraded = response.degraded || response.applied;
                    self.net_guard_unknown = false;
                    self.clear_net_guard_recorded_state();
                }
                let delay = self.net_guard_schedule_retry(now_ms);
                if self.net_guard_applied || self.net_guard_unknown {
                    self.net_guard_last_heartbeat_ms =
                        now_ms.saturating_sub(NET_GUARD_HEARTBEAT_MS.saturating_sub(delay));
                }
            }
            Err(error) => {
                self.net_guard_connected = false;
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = format!("net_helper_{:?}", error.kind()).to_lowercase();
                self.note_net_guard_transport_error(error.kind(), &desired, key, now_ms);
            }
        }
    }

    // A transport failure that arrives before any mutation must not leave an
    // intent behind: recording the desired key first would make
    // `net_guard_needs_restore()` true on its own and trick the guard into a
    // restore of objects it never created. The outstanding-state test therefore
    // runs strictly before `record_net_guard_desired`.
    fn note_net_guard_transport_error(
        &mut self,
        kind: std::io::ErrorKind,
        desired: &NetGuardDesired,
        key: String,
        now_ms: u64,
    ) {
        let never_started = net_guard_error_never_started(kind, self.net_guard_needs_restore());
        if never_started {
            self.net_guard_applied = false;
            self.net_guard_unknown = false;
        } else {
            self.record_net_guard_desired(desired, key, now_ms);
            self.net_guard_applied = true;
            self.net_guard_unknown = true;
        }
        self.net_guard_degraded = self.net_guard_needs_restore();
        let delay = self.net_guard_schedule_retry(now_ms);
        self.net_guard_last_heartbeat_ms =
            now_ms.saturating_sub(NET_GUARD_HEARTBEAT_MS.saturating_sub(delay));
    }

    fn restore_network_guard(&mut self, now_ms: u64, force: bool) -> bool {
        if !self.net_guard_needs_restore() {
            return true;
        }
        if !force && now_ms < self.net_guard_backoff_until_ms {
            return false;
        }
        // The helper bounds one apply/restore with NET_HELPER_REQUEST_BUDGET_MS
        // across all of its external commands; the client deadline is derived
        // from that same budget plus a margin. A shorter client timeout would
        // give up while the helper is still mutating and drop the reply after
        // the fact (RULE failure-class-ipc).
        let timeout = Duration::from_millis(NET_GUARD_CLIENT_TIMEOUT_MS);
        match send_net_guard(&NetGuardCommand::Restore, timeout) {
            Ok(response)
                if response.ok
                    && !response.applied
                    && !response.degraded
                    && response.key_id.is_empty() =>
            {
                self.net_guard_connected = true;
                self.net_guard_applied = false;
                self.net_guard_degraded = false;
                self.net_guard_unknown = false;
                self.net_guard_scopes_skipped = 0;
                self.clear_net_guard_recorded_state();
                self.net_guard_pending_key.clear();
                self.net_guard_calls_ok = self.net_guard_calls_ok.saturating_add(1);
                self.net_guard_last_error.clear();
                self.net_guard_retry_attempts = 0;
                self.net_guard_backoff_until_ms = 0;
                true
            }
            Ok(response) => {
                self.net_guard_connected = true;
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = response.message.clone();
                let held_ours =
                    !response.key_id.is_empty() && response.key_id == self.net_guard_key_id;
                if held_ours || (response.applied && response.key_id.is_empty()) {
                    self.net_guard_applied = response.applied;
                    self.net_guard_degraded = true;
                    self.net_guard_unknown = !response.applied;
                } else {
                    self.net_guard_applied = false;
                    self.net_guard_degraded = response.degraded || response.applied;
                    self.net_guard_unknown = false;
                    self.clear_net_guard_recorded_state();
                    self.net_guard_pending_key.clear();
                }
                self.net_guard_schedule_retry(now_ms);
                false
            }
            Err(error) => {
                self.net_guard_connected = false;
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = format!("net_helper_{:?}", error.kind()).to_lowercase();
                if !self.net_guard_key.is_empty() {
                    self.net_guard_applied = true;
                }
                self.net_guard_degraded = true;
                self.net_guard_unknown = true;
                self.net_guard_schedule_retry(now_ms);
                false
            }
        }
    }

    pub fn shutdown(&mut self) {
        if self.shutdown_done {
            return;
        }
        self.shutdown_done = true;
        let _ = self.profiles.save_atomic(&profiles_path());
        let clamped: Vec<String> = self.clamped_cgroups.drain().collect();
        self.clamp_levels.clear();
        if !self.cfg.dry_run {
            for cgroup in clamped {
                let _ = self
                    .cgroup_mgr
                    .set_memory_high(&cgroup, ClampSource::DynamicMemory, None);
            }
            self.cgroup_mgr.restore_all();
        }
        if self.net_guard_needs_restore() {
            self.restore_network_guard(now_monotonic_ms(), true);
        }
        if self.hardware_applied {
            let req = HelperRequest::new(HelperCmd::SetGamingHw);
            if self.send_helper(req, None) {
                self.hardware_applied = false;
            }
        }
    }

    fn refresh_pss_cache(
        &mut self,
        proc_entry: &mut ProcEntry,
        now_ms: u64,
        scratch: &mut ProcfsScratch,
    ) {
        // Cache failed attempts as well. A dying process or a kernel
        // without smaps_rollup must not turn the bounded refresh back into
        // an unbounded retry on every tick; the TTL is also the backoff.
        read_proc_pss_into(proc_entry, scratch);
        proc_entry.enriched = true;
        let key = (proc_entry.pid, proc_entry.starttime);
        if let Some(cached) = self.enrich_cache.get_mut(&key) {
            if cached.exe != proc_entry.exe {
                cached.exe.clone_from(&proc_entry.exe);
            }
            cached.pss_kb = proc_entry.pss_kb;
            cached.pss_anon_kb = proc_entry.pss_anon_kb;
            cached.pss_file_kb = proc_entry.pss_file_kb;
            cached.pss_shmem_kb = proc_entry.pss_shmem_kb;
            cached.swap_pss_kb = proc_entry.swap_pss_kb;
            cached.attempted_at_ms = now_ms;
        } else {
            self.enrich_cache.insert(
                key,
                CachedEnrichment {
                    exe: proc_entry.exe.clone(),
                    pss_kb: proc_entry.pss_kb,
                    pss_anon_kb: proc_entry.pss_anon_kb,
                    pss_file_kb: proc_entry.pss_file_kb,
                    pss_shmem_kb: proc_entry.pss_shmem_kb,
                    swap_pss_kb: proc_entry.swap_pss_kb,
                    attempted_at_ms: now_ms,
                },
            );
        }
    }

    fn enrich_procs(&mut self, now_ms: u64, procs: &mut [ProcEntry]) {
        let mut current_keys = std::mem::take(&mut self.current_proc_keys);
        current_keys.clear();
        current_keys.extend(procs.iter().map(|p| (p.pid, p.starttime)));
        self.enrich_cache.retain(|key, cached| {
            current_keys.contains(key) && now_ms.saturating_sub(cached.attempted_at_ms) < 120_000
        });
        current_keys.clear();
        self.current_proc_keys = current_keys;
        let eff = self.cfg.effective_thresholds(self.last_total_mb);
        let calm = self.mode == Mode::Desktop
            && self.last_avail_mb >= eff.low_mem_cold_mb
            && self.gaming_candidate_since.is_none()
            && self.gaming_absent_since.is_none();
        let (ttl_ms, refresh_budget) = pss_refresh_policy(calm);
        let mut heavy = std::mem::take(&mut self.heavy_proc_indices);
        heavy.clear();
        heavy.extend(
            procs
                .iter()
                .enumerate()
                .filter(|(_, p)| p.rss_kb >= self.cfg.effective_min_rss_kb() && !p.enriched)
                .map(|(idx, _)| idx),
        );
        heavy.sort_by(|a, b| procs[*b].rss_kb.cmp(&procs[*a].rss_kb));
        let mut stale = Vec::with_capacity(heavy.len().min(25));
        let mut scratch = std::mem::take(&mut self.procfs_scratch);
        for &idx in heavy.iter().take(25) {
            // Classification comes first and uses a fresh executable.
            // Only if readlink fails do we fall back to the cached path:
            // that keeps whitelist, Protected and Game decisions
            // conservative instead of treating a known game as Background
            // because of a transient /proc error. Only Background
            // candidates consume PSS in memory actions, so a game or
            // desktop shell no longer pays for a smaps_rollup walk.
            let key = (procs[idx].pid, procs[idx].starttime);
            if !read_proc_exe_into(&mut procs[idx], &mut scratch) && procs[idx].exe.is_empty() {
                if let Some(cached) = self.enrich_cache.get(&key) {
                    procs[idx].exe.clone_from(&cached.exe);
                }
            }
            if self.role_for(&procs[idx]) != Role::Background {
                continue;
            }
            let cached = self
                .enrich_cache
                .get(&key)
                .filter(|cached| cached_pss_matches_exe(&cached.exe, &procs[idx].exe))
                .map(|cached| {
                    (
                        cached.pss_kb,
                        cached.pss_anon_kb,
                        cached.pss_file_kb,
                        cached.pss_shmem_kb,
                        cached.swap_pss_kb,
                        cached.attempted_at_ms,
                        procs[idx].exe.is_empty().then(|| cached.exe.clone()),
                    )
                });
            if let Some((
                pss_kb,
                pss_anon_kb,
                pss_file_kb,
                pss_shmem_kb,
                swap_pss_kb,
                attempted_at_ms,
                cached_exe,
            )) = cached
            {
                if let Some(exe) = cached_exe {
                    procs[idx].exe = exe;
                }
                procs[idx].pss_kb = pss_kb;
                procs[idx].pss_anon_kb = pss_anon_kb;
                procs[idx].pss_file_kb = pss_file_kb;
                procs[idx].pss_shmem_kb = pss_shmem_kb;
                procs[idx].swap_pss_kb = swap_pss_kb;
                procs[idx].enriched = true;
                if now_ms.saturating_sub(attempted_at_ms) >= ttl_ms {
                    stale.push((idx, attempted_at_ms, procs[idx].rss_kb));
                }
            } else {
                // First sight and execve stay immediate: the bound applies
                // to recurring refreshes of known processes, not to the
                // data a new Background candidate needs for its first
                // correct dose.
                self.refresh_pss_cache(&mut procs[idx], now_ms, &mut scratch);
            }
        }
        for idx in select_pss_refreshes(stale, refresh_budget) {
            self.refresh_pss_cache(&mut procs[idx], now_ms, &mut scratch);
        }
        for proc_entry in procs {
            if proc_entry.pss_kb == 0 {
                proc_entry.pss_kb = proc_entry.rss_kb;
            }
        }
        heavy.clear();
        self.heavy_proc_indices = heavy;
        self.procfs_scratch = scratch;
    }

    fn update_proc_states(&mut self, now_ms: u64, procs: &[ProcEntry]) {
        for proc_entry in procs {
            let cpu_ticks = proc_entry
                .utime_ticks
                .saturating_add(proc_entry.stime_ticks);
            let key = (proc_entry.pid, proc_entry.starttime);
            match self.proc_states.get_mut(&key) {
                Some(state) => {
                    let delta = cpu_ticks.saturating_sub(state.last_cpu_ticks);
                    if delta > 2 {
                        state.last_active_ms = now_ms;
                    }
                    state.last_cpu_ticks = cpu_ticks;
                    state.last_seen_ms = now_ms;
                    if state.comm != proc_entry.comm {
                        state.comm.clone_from(&proc_entry.comm);
                    }
                    if state.cgroup != proc_entry.cgroup {
                        state.cgroup.clone_from(&proc_entry.cgroup);
                    }
                }
                None => {
                    self.proc_states.insert(
                        key,
                        ProcState {
                            comm: proc_entry.comm.clone(),
                            cgroup: proc_entry.cgroup.clone(),
                            last_cpu_ticks: cpu_ticks,
                            last_active_ms: now_ms,
                            last_seen_ms: now_ms,
                            oom_sent: None,
                        },
                    );
                }
            }
        }
    }

    fn prune_states(&mut self, now_ms: u64) {
        self.proc_states
            .retain(|_, state| now_ms.saturating_sub(state.last_seen_ms) < 10 * 60 * 1_000);
    }

    fn decide_mode(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) -> Mode {
        let game_present = roles.contains(&Role::Game);
        let gpu_load = is_gpu_gaming_load(metrics);
        let build_present = is_build_load(procs);

        if game_present {
            self.gaming_absent_since = None;
            if self.mode == Mode::Gaming || gpu_load {
                self.gaming_candidate_since = None;
                return Mode::Gaming;
            }
            let since = *self.gaming_candidate_since.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= GAMING_CONFIRM_MS {
                self.gaming_candidate_since = None;
                return Mode::Gaming;
            }
        } else {
            self.gaming_candidate_since = None;
            if self.mode == Mode::Gaming {
                let since = *self.gaming_absent_since.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) < GAMING_EXIT_MS {
                    return Mode::Gaming;
                }
                self.gaming_absent_since = None;
            }
        }

        if build_present {
            Mode::Build
        } else {
            Mode::Desktop
        }
    }

    fn on_mode_transition(
        &mut self,
        old_mode: Mode,
        new_mode: Mode,
        avail_mb: u64,
        procs: &[ProcEntry],
        roles: &[Role],
    ) {
        self.apply_hardware(new_mode == Mode::Gaming);
        if self.cfg.enable_notify && !self.cfg.dry_run {
            let body = match new_mode {
                Mode::Gaming => "Gaming mode enabled (DMA latency, 3D profile, background clamped)",
                Mode::Build => "Build mode enabled",
                Mode::Desktop => "Desktop mode restored",
            };
            notify_desktop("low", "syszen", body);
        }
        let eff = self.cfg.effective_thresholds(self.last_total_mb);
        if new_mode == Mode::Gaming {
            let urgent = avail_mb < eff.low_mem_pageout_mb / 2;
            if avail_mb < eff.pregame_flush_avail_mb && (!self.refault_halt_active() || urgent) {
                let batch = self.cfg.effective_madv_pregame_mb().saturating_mul(MIB);
                self.run_pageout(procs, roles, batch, 30_000);
                self.last_level3_ms = Some(self.current_now_ms);
            }
            self.run_ready_room(avail_mb, eff.low_mem_pageout_mb, eff.pregame_flush_avail_mb);
            if !self.cfg.dry_run {
                self.retain_active_oomd_units();
                self.apply_oomd_avoid_games();
            }
        }
        if old_mode == Mode::Gaming && new_mode != Mode::Gaming {
            self.oomd_avoid_applied.clear();
            if self.cfg.enable_janitor {
                // Let the game, launcher and desktop finish their own exit
                // I/O first. Periodic clean runs this once the grace period
                // ends, and re-entering Gaming defers it again.
                self.pending_clean_at_ms = Some(
                    self.current_now_ms
                        .saturating_add(JANITOR_AFTER_GAMING_GRACE_MS),
                );
            }
        }
    }

    fn run_ready_room(&mut self, avail_mb: u64, pageout_mb: u64, pregame_mb: u64) {
        if !self.cfg.enable_ready_room || !self.cfg.enable_shader_warmup || self.cfg.dry_run {
            return;
        }
        if self
            .last_ready_room_ms
            .is_some_and(|last| self.current_now_ms.saturating_sub(last) < READY_ROOM_COOLDOWN_MS)
        {
            return;
        }
        let budget = ready_room_budget_bytes(avail_mb, pageout_mb, pregame_mb);
        if budget == 0 {
            return;
        }
        self.last_ready_room_ms = Some(self.current_now_ms);
        let warmed = warm_shader_caches(budget);
        if warmed > 0 {
            eprintln!("syszen ready-room: warmed {warmed} shader-cache bytes (budget {budget})");
            self.last_action = Some(LastActionSnapshot {
                ts_mono_ms: self.current_now_ms,
                kind: "ready_room".to_string(),
                target: "shader_caches".to_string(),
                bytes: warmed,
                result: "ok".to_string(),
            });
        }
    }

    fn apply_roles(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
        force: bool,
    ) {
        if self.cfg.dry_run {
            self.deferrable_scopes.clear();
            return;
        }
        if !force {
            if let Some(last) = self.last_role_apply_ms {
                if now_ms.saturating_sub(last) < ROLE_APPLY_MS {
                    return;
                }
            }
        }
        self.last_role_apply_ms = Some(now_ms);
        self.ioprio_applied_ms
            .retain(|_, applied_ms| now_ms.saturating_sub(*applied_ms) < 600_000);
        if self.cfg.enable_cgroup_freeze {
            self.pending_freeze_clear = None;
        } else if let Some(retry) = self.pending_freeze_clear {
            if now_ms >= retry.next_ms {
                self.cgroup_mgr.clear_source(ClampSource::Freeze);
                if self.cgroup_mgr.has_source_overlay(ClampSource::Freeze) {
                    let attempts = retry.attempts.saturating_add(1);
                    self.pending_freeze_clear = Some(RetryState {
                        next_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
                        attempts,
                    });
                } else {
                    self.pending_freeze_clear = None;
                    self.refresh_io_frozen_scopes();
                }
            }
        }
        let mut by_cgroup: HashMap<&str, (Role, bool, bool)> =
            HashMap::with_capacity(procs.len().min(128));
        for (proc_entry, role) in procs.iter().zip(roles) {
            if proc_entry.cgroup.is_empty() {
                continue;
            }
            let role = *role;
            let deferrable = matches!(role, Role::Background | Role::Indexer)
                && is_deferrable_process(proc_entry, &self.cfg);
            match by_cgroup.get_mut(proc_entry.cgroup.as_str()) {
                Some((old_role, all_deferrable, has_background)) => {
                    if role.priority() > old_role.priority() {
                        *old_role = role;
                    }
                    *all_deferrable &= deferrable;
                    *has_background |= role == Role::Background;
                }
                None => {
                    by_cgroup.insert(
                        proc_entry.cgroup.as_str(),
                        (role, deferrable, role == Role::Background),
                    );
                }
            }
            if role == Role::Indexer {
                let key = (proc_entry.pid, proc_entry.starttime);
                let due = self.ioprio_applied_ms.get(&key).is_none_or(|applied_ms| {
                    now_ms.saturating_sub(*applied_ms) >= IOPRIO_REFRESH_MS
                });
                if due {
                    let mut scratch = std::mem::take(&mut self.procfs_scratch);
                    for &tid in list_tids_into(proc_entry.pid, &mut scratch) {
                        let _ = ioprio_set_tid(tid, true);
                    }
                    self.procfs_scratch = scratch;
                    self.ioprio_applied_ms.insert(key, now_ms);
                }
            }
        }
        for (cgroup, old_role) in std::mem::take(&mut self.active_roles) {
            match by_cgroup.get(cgroup.as_str()) {
                None => {
                    let _ = self.cgroup_mgr.restore_dir(&cgroup);
                    self.deferrable_scopes.remove(&cgroup);
                    self.scope_counters.remove(&cgroup);
                    self.stutter_clamp_expiry.remove(&cgroup);
                    self.stutter_cpuset_scopes.remove(&cgroup);
                    self.topo_steered_scopes.remove(&cgroup);
                    self.pending_role_clear.remove(&cgroup);
                    self.pending_deferrable_clear.remove(&cgroup);
                    self.reclaim_backoff
                        .retain(|(scope, _), _| scope != &cgroup);
                }
                Some((role, _, _))
                    if *role != old_role || self.pending_role_clear.contains_key(&cgroup) =>
                {
                    let current_role = *role;
                    if current_role != old_role {
                        self.reclaim_backoff
                            .retain(|(scope, _), _| scope != &cgroup);
                        // Cpuset is not an overlay, so a clamp made for
                        // Background needs an explicit release before the
                        // scope can serve as Game or Protected. On a write
                        // error the expiry stays and keeps retrying.
                        self.release_stutter_cpuset(&cgroup);
                    }
                    let pending = self.pending_role_clear.get(&cgroup).copied();
                    if pending.is_none_or(|retry| now_ms >= retry.next_ms) {
                        match self.cgroup_mgr.clear_overlays(&cgroup) {
                            Ok(()) => {
                                self.pending_role_clear.remove(&cgroup);
                                self.deferrable_scopes.remove(&cgroup);
                                if current_role != Role::Background {
                                    self.scope_counters.remove(&cgroup);
                                }
                                self.stutter_clamp_expiry.remove(&cgroup);
                                if self.stutter_cpuset_scopes.contains_key(&cgroup) {
                                    self.set_stutter_expiry(
                                        &cgroup,
                                        true,
                                        now_ms.saturating_add(retry_delay_ms(1)),
                                    );
                                }
                            }
                            Err(_) => {
                                let attempts =
                                    pending.map_or(1, |retry| retry.attempts.saturating_add(1));
                                self.pending_role_clear.insert(
                                    cgroup.clone(),
                                    RetryState {
                                        next_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
                                        attempts,
                                    },
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        self.scope_counters.retain(|cgroup, _| {
            by_cgroup.get(cgroup.as_str()).map(|(role, _, _)| role) == Some(&Role::Background)
                || self.pending_role_clear.contains_key(cgroup.as_str())
        });
        let total_ram_bytes = metrics.mem.total_kb.saturating_mul(1024);
        let gaming_active = self.mode == Mode::Gaming;
        let allow_freeze = self.cfg.enable_cgroup_freeze && gaming_active;
        let mut active: Vec<(String, Role)> = Vec::with_capacity(by_cgroup.len());
        let mut deferrable_scopes = HashSet::with_capacity(by_cgroup.len().min(64));
        for (cgroup, (role, all_deferrable, has_background)) in by_cgroup {
            let game_low = if role == Role::Game {
                let key = normalize_app_key(cgroup);
                self.profiles
                    .recommended_game_low_bytes(&key, total_ram_bytes)
            } else {
                None
            };
            let profile = if role == Role::Background && gaming_active {
                background_profile(self.cfg.aggressiveness, all_deferrable)
            } else {
                self.cfg.aggressiveness
            };
            let applied = self.cgroup_mgr.apply_role_tuned(
                cgroup,
                role.scope(),
                gaming_active,
                // Only a pure non-deferrable Indexer gets base freeze.
                // Deferrable scopes use the governor duty cycle, and a
                // mixed Indexer+Background scope must not freeze the
                // ordinary application sharing the cgroup.
                allow_freeze && !(role == Role::Indexer && (all_deferrable || has_background)),
                total_ram_bytes,
                game_low,
                self.thermal_throttled,
                profile,
            );
            if applied.is_ok() {
                if all_deferrable && matches!(role, Role::Background | Role::Indexer) {
                    deferrable_scopes.insert(cgroup);
                }
                if role == Role::Background {
                    let due = self.scope_counters.get(cgroup).is_none_or(|state| {
                        now_ms.saturating_sub(state.prev_ms) >= SCOPE_COUNTER_REFRESH_MS
                    });
                    if due {
                        match self.cgroup_mgr.read_scope_counters(cgroup) {
                            Some(counters) => {
                                self.update_scope_counter(cgroup, now_ms, counters);
                            }
                            None => {
                                self.scope_counters.remove(cgroup);
                            }
                        }
                    }
                }
                active.push((cgroup.to_owned(), role));
            } else {
                if role != Role::Background {
                    self.scope_counters.remove(cgroup);
                }
            }
        }
        self.active_roles = active;
        // Losing deferrable unanimity at the same role must release the
        // governor's clamps immediately; other overlay owners stay.
        let mut lost: Vec<String> = self
            .deferrable_scopes
            .iter()
            .filter(|cgroup| !deferrable_scopes.contains(cgroup.as_str()))
            .cloned()
            .collect();
        for cgroup in self.pending_deferrable_clear.keys() {
            if !deferrable_scopes.contains(cgroup.as_str()) && !lost.contains(cgroup) {
                lost.push(cgroup.clone());
            }
        }
        self.deferrable_scopes
            .retain(|cgroup| deferrable_scopes.contains(cgroup.as_str()));
        for &cgroup in &deferrable_scopes {
            if !self.deferrable_scopes.contains(cgroup) {
                self.deferrable_scopes.insert(cgroup.to_owned());
            }
        }
        self.pending_deferrable_clear
            .retain(|cgroup, _| !deferrable_scopes.contains(cgroup.as_str()));
        for cgroup in lost {
            let pending = self.pending_deferrable_clear.get(&cgroup).copied();
            if pending.is_some_and(|retry| now_ms < retry.next_ms) {
                continue;
            }
            let deferrable_result = self
                .cgroup_mgr
                .clear_source_scope(&cgroup, ClampSource::Deferrable);
            let freeze_result = self
                .cgroup_mgr
                .clear_source_scope(&cgroup, ClampSource::Freeze);
            let cleared = |result: &std::io::Result<()>| {
                result.is_ok()
                    || result
                        .as_ref()
                        .err()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            };
            if cleared(&deferrable_result) && cleared(&freeze_result) {
                self.pending_deferrable_clear.remove(&cgroup);
                self.refresh_io_frozen_scope(&cgroup);
                self.io_governor_applied.remove(&cgroup);
            } else {
                let attempts = pending.map_or(1, |retry| retry.attempts.saturating_add(1));
                self.pending_deferrable_clear.insert(
                    cgroup.clone(),
                    RetryState {
                        next_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
                        attempts,
                    },
                );
            }
            self.io_resume_queue.retain(|queued| queued != &cgroup);
        }
    }

    /// Foreground I/O Latency Shield + Deferrable Work Governor +
    /// Graduated Freeze/Thaw. One contour: global IO PSI delta decides
    /// the tier, per-scope overlays apply it, hysteresis de-escalates,
    /// and leaving the shield thaws at once but resumes deferrable
    /// scopes one at a time against a thundering herd.
    fn update_io_governor(&mut self, now_ms: u64, metrics: &SystemMetrics) {
        if self.cfg.dry_run {
            self.reset_io_governor();
            return;
        }
        self.refresh_io_frozen_scopes();
        let shield = self.mode == Mode::Gaming
            && matches!(
                self.workload_phase,
                WorkloadPhase::Gameplay | WorkloadPhase::Loading
            );
        if shield {
            self.pending_shield_clear = None;
        }
        if !shield {
            if self.io_shield_active {
                if self
                    .pending_shield_clear
                    .is_some_and(|retry| now_ms < retry.next_ms)
                {
                    return;
                }
                self.cgroup_mgr.clear_io_latency_source(ClampSource::Phase);
                self.cgroup_mgr.clear_source(ClampSource::Freeze);
                if self.cgroup_mgr.has_io_latency_overlay(ClampSource::Phase)
                    || self.cgroup_mgr.has_source_overlay(ClampSource::Freeze)
                {
                    let attempts = self
                        .pending_shield_clear
                        .map_or(1, |retry| retry.attempts.saturating_add(1));
                    self.pending_shield_clear = Some(RetryState {
                        next_ms: now_ms.saturating_add(retry_delay_ms(attempts)),
                        attempts,
                    });
                    return;
                }
                self.pending_shield_clear = None;
                self.refresh_io_frozen_scopes();
                let mut queue: Vec<String> = self.deferrable_scopes.iter().cloned().collect();
                queue.sort();
                self.io_resume_queue = queue.into();
                self.io_resume_next_ms = now_ms;
                self.io_shield_active = false;
                self.io_governor_tier = 0;
                self.io_governor_hot_since_ms = None;
                self.io_governor_cool_since_ms = None;
                self.io_prev_psi = None;
                self.fg_io_full_ms_s = None;
                self.io_governor_applied.clear();
            }
            self.io_resume_queue
                .retain(|cgroup| self.deferrable_scopes.contains(cgroup));
            if now_ms >= self.io_resume_next_ms {
                if let Some(cgroup) = self.io_resume_queue.front().cloned() {
                    let res = self
                        .cgroup_mgr
                        .clear_source_scope(&cgroup, ClampSource::Deferrable);
                    let drop_item = match &res {
                        Ok(()) => true,
                        Err(err) => matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                        ),
                    };
                    if drop_item {
                        self.io_resume_queue.pop_front();
                    }
                    self.io_resume_next_ms = now_ms.saturating_add(IO_RESUME_STEP_MS);
                }
            }
            return;
        }
        if !self.io_shield_active {
            self.io_shield_active = true;
            self.io_resume_queue.clear();
            self.io_governor_tier = 0;
            self.io_governor_hot_since_ms = None;
            self.io_governor_cool_since_ms = None;
            self.io_prev_psi = None;
            self.fg_io_full_ms_s = None;
            self.io_governor_applied.clear();
            self.io_devices_refreshed_ms = None;
        }
        let max_tier = if self.cfg.enable_cgroup_freeze { 3 } else { 2 };
        let (disk_io_bytes, disk_io_ticks_ms) = disk_io_totals(metrics);
        if self.deferrable_scopes.is_empty() {
            self.io_governor_tier = 0;
            self.io_governor_hot_since_ms = None;
            self.io_governor_cool_since_ms = None;
        } else if let Some((prev_some, prev_full, prev_ms, prev_disk_bytes, prev_disk_ticks)) =
            self.io_prev_psi
        {
            let dt_ms = now_ms.saturating_sub(prev_ms);
            if (200..=15_000).contains(&dt_ms)
                && metrics.psi_io.some_total_us >= prev_some
                && metrics.psi_io.full_total_us >= prev_full
                && disk_io_bytes >= prev_disk_bytes
                && disk_io_ticks_ms >= prev_disk_ticks
            {
                // Stall microseconds per elapsed millisecond is ms/s.
                let some_ms_s = (metrics.psi_io.some_total_us - prev_some) / dt_ms;
                let full_ms_s = (metrics.psi_io.full_total_us - prev_full) / dt_ms;
                let fresh_fg_rate = self.fg_io_full_ms_s.and_then(|(rate, observed_ms)| {
                    (now_ms.saturating_sub(observed_ms) <= 2_000).then_some(rate)
                });
                let corroborated = fresh_fg_rate.is_some_and(|rate| rate >= 5)
                    || (disk_io_bytes - prev_disk_bytes).saturating_mul(1_000) / dt_ms >= MIB
                    || (disk_io_ticks_ms - prev_disk_ticks).saturating_mul(1_000) / dt_ms >= 50
                    || metrics
                        .vmstat
                        .nr_writeback
                        .saturating_mul(page_size_bytes())
                        >= 16 * MIB
                    || metrics.vmstat.nr_dirty.saturating_mul(page_size_bytes()) >= 256 * MIB
                    || (metrics.nvmes.is_empty() && fresh_fg_rate.is_none());
                let hot = full_ms_s >= 10 || (full_ms_s >= 5 && some_ms_s >= 100);
                let signal = if hot && corroborated {
                    1
                } else if hot || (full_ms_s < 1 && some_ms_s < 25) {
                    -1
                } else {
                    0
                };
                self.io_governor_tier = io_governor_tier_step(
                    self.io_governor_tier,
                    signal,
                    now_ms,
                    &mut self.io_governor_hot_since_ms,
                    &mut self.io_governor_cool_since_ms,
                    &mut self.io_governor_last_change_ms,
                    max_tier,
                );
            } else {
                self.io_governor_hot_since_ms = None;
                self.io_governor_cool_since_ms = None;
            }
        }
        self.io_governor_tier = self.io_governor_tier.min(max_tier);
        self.io_prev_psi = Some((
            metrics.psi_io.some_total_us,
            metrics.psi_io.full_total_us,
            now_ms,
            disk_io_bytes,
            disk_io_ticks_ms,
        ));

        let scope_set_changed = self
            .active_roles
            .iter()
            .any(|(cgroup, _)| !self.io_governor_applied.contains_key(cgroup));
        if scope_set_changed
            || self.io_devices_refreshed_ms.is_none_or(|refreshed_ms| {
                now_ms.saturating_sub(refreshed_ms) >= IO_DEVICES_REFRESH_MS
            })
        {
            let mut devices = Vec::with_capacity(self.active_roles.len().min(64));
            for (cgroup, _) in &self.active_roles {
                devices.extend(self.cgroup_mgr.io_devices(cgroup));
            }
            devices.sort();
            devices.dedup();
            self.io_devices = devices;
            self.io_devices_refreshed_ms = Some(now_ms);
        }
        self.io_governor_applied
            .retain(|cgroup, _| self.active_roles.iter().any(|(active, _)| active == cgroup));
        self.io_frozen_scopes
            .retain(|cgroup| self.active_roles.iter().any(|(active, _)| active == cgroup));
        let devices_hash = io_devices_hash(&self.io_devices);

        let mut changed: Vec<(String, Role, bool, u8, bool, IoGovernorApplied)> =
            Vec::with_capacity(self.active_roles.len().min(64));
        for (cgroup, role) in &self.active_roles {
            let deferrable = self.deferrable_scopes.contains(cgroup);
            let tier = if deferrable { self.io_governor_tier } else { 0 };
            let frozen = deferrable
                && tier >= 3
                && self.cfg.enable_cgroup_freeze
                && deferrable_freeze_due(cgroup, now_ms);
            let desired = IoGovernorApplied {
                role: *role,
                deferrable,
                tier,
                phase: self.workload_phase,
                phase_since_ms: self.phase_since_ms,
                devices_hash,
                frozen,
                ok: true,
                next_retry_ms: 0,
            };
            let already = self.io_governor_applied.get(cgroup).is_some_and(|applied| {
                applied.role == desired.role
                    && applied.deferrable == desired.deferrable
                    && applied.tier == desired.tier
                    && applied.phase == desired.phase
                    && applied.phase_since_ms == desired.phase_since_ms
                    && applied.devices_hash == desired.devices_hash
                    && applied.frozen == desired.frozen
                    && (applied.ok || now_ms < applied.next_retry_ms)
            });
            if !already {
                changed.push((cgroup.clone(), *role, deferrable, tier, frozen, desired));
            }
        }
        // Background peers get their high latency target before the
        // foreground gets its low one, so arbitration never has a
        // window where only the game is constrained.
        changed.sort_by(|a, b| {
            a.1.priority()
                .cmp(&b.1.priority())
                .then_with(|| a.0.cmp(&b.0))
        });
        for (cgroup, role, deferrable, tier, frozen, desired) in changed {
            let target_us = match role {
                Role::Game => 5_000,
                Role::Protected => 10_000,
                Role::Background | Role::Indexer if deferrable => 75_000,
                Role::Background | Role::Indexer => 50_000,
            };
            let mut result: std::io::Result<()> = self
                .cgroup_mgr
                .set_io_latency(
                    &cgroup,
                    ClampSource::Phase,
                    Some(target_us),
                    &self.io_devices,
                )
                .map(|_| ());
            if result.is_ok() && role == Role::Game {
                let weight = if self.workload_phase == WorkloadPhase::Loading {
                    match self.cfg.aggressiveness {
                        Aggressiveness::Balanced => 800,
                        Aggressiveness::Aggressive => 1000,
                        Aggressiveness::Extreme => 1200,
                    }
                } else {
                    match self.cfg.aggressiveness {
                        Aggressiveness::Balanced => 500,
                        Aggressiveness::Aggressive => 800,
                        Aggressiveness::Extreme => 1000,
                    }
                };
                result = self
                    .cgroup_mgr
                    .set_io_weight(&cgroup, ClampSource::Phase, Some(weight));
            }
            if result.is_ok() && deferrable {
                result = self
                    .cgroup_mgr
                    .set_io_weight(&cgroup, ClampSource::Deferrable, Some(5));
                if result.is_ok() {
                    let caps = match tier {
                        0 => None,
                        1 => Some(IoLimits {
                            rbps: Some(16 * MIB),
                            wbps: Some(8 * MIB),
                            riops: Some(2_000),
                            wiops: Some(1_000),
                        }),
                        _ => Some(IoLimits {
                            rbps: Some(4 * MIB),
                            wbps: Some(2 * MIB),
                            riops: Some(500),
                            wiops: Some(250),
                        }),
                    };
                    result = self
                        .cgroup_mgr
                        .set_io_max(&cgroup, ClampSource::Deferrable, caps, &self.io_devices)
                        .map(|_| ());
                }
                if result.is_ok() {
                    result = self.cgroup_mgr.set_cpu_idle(
                        &cgroup,
                        ClampSource::Deferrable,
                        (tier >= 2).then_some(true),
                    );
                }
                if result.is_ok() {
                    result = self
                        .cgroup_mgr
                        .set_freeze(&cgroup, ClampSource::Freeze, Some(frozen));
                }
            }
            match result {
                Ok(()) => {
                    self.refresh_io_frozen_scope(&cgroup);
                    self.io_governor_applied.insert(cgroup, desired);
                }
                Err(_) => {
                    self.io_governor_applied.insert(
                        cgroup,
                        IoGovernorApplied {
                            ok: false,
                            next_retry_ms: now_ms.saturating_add(IO_GOVERNOR_RETRY_MS),
                            ..desired
                        },
                    );
                }
            }
        }
    }

    fn update_scope_counter(
        &mut self,
        cgroup: &str,
        now_ms: u64,
        counters: ScopeCounters,
    ) -> Option<ScopeDelta> {
        let Some(state) = self.scope_counters.get_mut(cgroup) else {
            self.scope_counters.insert(
                cgroup.to_string(),
                ScopeCounterState {
                    prev: counters,
                    prev_ms: now_ms,
                    last_delta: None,
                    last_delta_ms: 0,
                    sustained_active: false,
                },
            );
            return None;
        };
        let dt_ms = now_ms.saturating_sub(state.prev_ms);
        if dt_ms < 1_000 {
            return state
                .last_delta
                .filter(|_| now_ms.saturating_sub(state.last_delta_ms) <= 15_000);
        }
        let delta = scope_delta(&state.prev, &counters, dt_ms);
        state.prev = counters;
        state.prev_ms = now_ms;
        state.sustained_active = delta
            .as_ref()
            .is_some_and(|delta| sustained_active_background(delta, state.sustained_active));
        if delta.is_some() {
            state.last_delta_ms = now_ms;
        }
        state.last_delta = delta;
        delta
    }

    fn refresh_scope_deltas(
        &mut self,
        now_ms: u64,
        fg_scopes: &HashSet<&str>,
        fg_app_key: &str,
    ) -> HashMap<String, ScopeDelta> {
        let active_roles = std::mem::take(&mut self.active_roles);
        let mut deltas = HashMap::with_capacity(active_roles.len().min(64));
        for (cgroup, role) in &active_roles {
            if *role != Role::Background
                || fg_scopes.contains(cgroup.as_str())
                || normalize_app_key(cgroup) == fg_app_key
            {
                continue;
            }
            match self.cgroup_mgr.read_scope_counters(cgroup) {
                Some(counters) => {
                    if let Some(delta) = self.update_scope_counter(cgroup, now_ms, counters) {
                        deltas.insert(cgroup.clone(), delta);
                    }
                }
                None => {
                    self.scope_counters.remove(cgroup.as_str());
                }
            }
        }
        self.active_roles = active_roles;
        deltas
    }

    fn expire_stutter_clamps(&mut self, now_ms: u64) {
        if self.cfg.dry_run {
            self.stutter_clamp_expiry.clear();
            return;
        }
        if self.reclaim_context != (self.mode, self.workload_phase) {
            self.reclaim_backoff.clear();
            self.reclaim_context = (self.mode, self.workload_phase);
        }
        self.action_backoff.retain(|_, backoff| {
            backoff.next_ms > now_ms || now_ms.saturating_sub(backoff.last_ms) < 1_800_000
        });
        self.reclaim_backoff.retain(|_, backoff| {
            backoff.next_ms == u64::MAX
                || backoff.next_ms > now_ms
                || now_ms.saturating_sub(backoff.last_ms) < 1_800_000
        });
        let mut due: Vec<(String, bool)> =
            Vec::with_capacity(self.stutter_clamp_expiry.len().min(64));
        for (cgroup, fields) in &self.stutter_clamp_expiry {
            for (index, expiry) in fields.iter().enumerate() {
                if expiry.is_some_and(|expiry| expiry.deadline_ms <= now_ms) {
                    due.push((cgroup.clone(), index == 0));
                }
            }
        }
        for (cgroup, cpu) in due {
            self.clear_stutter_field(&cgroup, cpu, now_ms);
        }
    }

    fn candidates<'a>(
        &self,
        now_ms: u64,
        procs: &'a [ProcEntry],
        roles: &[Role],
    ) -> Vec<Candidate<'a>> {
        procs
            .iter()
            .zip(roles)
            .map(|(proc_entry, role)| {
                let idle_ms = self
                    .proc_states
                    .get(&(proc_entry.pid, proc_entry.starttime))
                    .map_or(0, |state| state.idle_ms(now_ms));
                Candidate {
                    pid: proc_entry.pid,
                    starttime: proc_entry.starttime,
                    comm: &proc_entry.comm,
                    cgroup: &proc_entry.cgroup,
                    role: *role,
                    resident_pss_kb: proc_entry.pss_kb,
                    anon_pss_kb: attributed_anon_kb(proc_entry),
                    file_pss_kb: proc_entry.pss_file_kb,
                    idle_ms,
                }
            })
            .collect()
    }

    fn memory_pressure_tick(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        avail_mb: u64,
        procs: &[ProcEntry],
        roles: &[Role],
    ) {
        let psi_threshold = self.cfg.effective_psi_memory_some10_threshold();
        let psi_some = psi_threshold > 0.0 && metrics.psi_mem.some10 >= psi_threshold;
        let psi_full = metrics.psi_mem.full10 >= 1.0;
        let swap_growth = self.swapfile_growth_bytes(metrics) > 128 * MIB;
        let eff = self.cfg.effective_thresholds(self.last_total_mb);
        let urgent = avail_mb < eff.low_mem_pageout_mb / 2;
        if self.refault_halt_active() && !urgent {
            return;
        }

        if avail_mb < eff.low_mem_pageout_mb || psi_full || swap_growth {
            if due(self.last_level3_ms, now_ms, LEVEL3_MS) {
                self.last_level3_ms = Some(now_ms);
                let batch = self.scaled_batch_bytes(self.cfg.effective_madv_batch_mb());
                self.run_pageout(procs, roles, batch, 60_000);
            }
        } else if avail_mb < eff.low_mem_cold_mb || psi_some {
            if due(self.last_level2_ms, now_ms, LEVEL2_MS) {
                self.last_level2_ms = Some(now_ms);
                self.run_level2(now_ms, procs, roles);
            }
        } else if self.mode == Mode::Desktop
            && avail_mb < (self.last_total_mb / 2).max(eff.low_mem_cold_mb)
            && due(self.last_level1_ms, now_ms, LEVEL1_MS)
        {
            self.last_level1_ms = Some(now_ms);
            self.run_level1(now_ms, procs, roles);
        }
    }

    fn run_level1(&mut self, now_ms: u64, procs: &[ProcEntry], roles: &[Role]) {
        let mut candidates: Vec<Candidate> = self
            .candidates(now_ms, procs, roles)
            .into_iter()
            .filter(|c| {
                c.role == Role::Background
                    && c.idle_ms >= 120_000
                    && c.resident_pss_kb >= 256 * 1024
            })
            .collect();
        candidates.sort_by_key(|a| std::cmp::Reverse(a.resident_pss_kb));
        let mut budget = self.cfg.effective_madv_max_mb().saturating_mul(MIB);
        let mut reclaimed: HashSet<&str> = HashSet::with_capacity(candidates.len().min(64));
        for candidate in candidates {
            if budget == 0 {
                break;
            }
            let bytes = madv_bytes(candidate.anon_pss_kb, 64 * MIB, budget, 16 * MIB);
            if self.cfg.enable_madv_cold && bytes > 0 {
                let mut req = HelperRequest::new(HelperCmd::MadvCold);
                req.pid = candidate.pid;
                req.starttime = candidate.starttime;
                req.max_bytes = bytes;
                let advised = self.send_helper_bytes(req, Some(candidate.pid), candidate.comm);
                self.cold_bytes_total = self.cold_bytes_total.saturating_add(advised);
                budget = budget.saturating_sub(bytes);
            }
            if !candidate.cgroup.is_empty() && reclaimed.insert(candidate.cgroup) {
                let reclaim = if candidate.file_pss_kb >= 128 * 1024 {
                    64 * MIB
                } else {
                    32 * MIB
                };
                self.try_reclaim(candidate.cgroup, reclaim);
            }
        }
    }

    fn run_level2(&mut self, now_ms: u64, procs: &[ProcEntry], roles: &[Role]) {
        let all = self.candidates(now_ms, procs, roles);
        self.apply_dynamic_memory_high(&all);
        let mut candidates: Vec<Candidate> = all
            .into_iter()
            .filter(|c| {
                c.role == Role::Background && c.idle_ms >= 60_000 && c.resident_pss_kb >= 128 * 1024
            })
            .collect();
        candidates.sort_by_key(|a| std::cmp::Reverse(a.score()));
        let per_proc = self.scaled_batch_bytes(self.cfg.effective_madv_batch_mb());
        let mut budget = self.cfg.effective_madv_max_mb().saturating_mul(MIB);
        let mut reclaimed: HashSet<&str> = HashSet::with_capacity(candidates.len().min(64));
        for candidate in candidates {
            if budget == 0 {
                break;
            }
            let bytes = madv_bytes(candidate.anon_pss_kb, per_proc, budget, 16 * MIB);
            if self.cfg.enable_madv_cold && bytes > 0 {
                let mut req = HelperRequest::new(HelperCmd::MadvCold);
                req.pid = candidate.pid;
                req.starttime = candidate.starttime;
                req.max_bytes = bytes;
                let advised = self.send_helper_bytes(req, Some(candidate.pid), candidate.comm);
                self.cold_bytes_total = self.cold_bytes_total.saturating_add(advised);
                budget = budget.saturating_sub(bytes);
            }
            if !candidate.cgroup.is_empty() && reclaimed.insert(candidate.cgroup) {
                let reclaim = if candidate.file_pss_kb >= 256 * 1024 {
                    128 * MIB
                } else {
                    64 * MIB
                };
                self.try_reclaim(candidate.cgroup, reclaim);
            }
        }
    }

    fn run_pageout(
        &mut self,
        procs: &[ProcEntry],
        roles: &[Role],
        per_proc_bytes: u64,
        min_idle_ms: u64,
    ) {
        if !self.cfg.enable_madv_pageout {
            return;
        }
        let eff = self.cfg.effective_thresholds(self.last_total_mb);
        let urgent = self.last_avail_mb < eff.low_mem_pageout_mb / 2;
        if self.refault_halt_active() && !urgent {
            return;
        }
        if self.refault_per_gib_x1000 > 80 && !urgent {
            return;
        }
        let now_ms = self.current_now_ms;
        let mut candidates: Vec<Candidate> = self
            .candidates(now_ms, procs, roles)
            .into_iter()
            .filter(|c| {
                c.role == Role::Background
                    && c.idle_ms >= min_idle_ms
                    && c.anon_pss_kb >= 128 * 1024
                    && !self.profiles.is_pageout_sensitive(&normalize_app_key(
                        if c.cgroup.is_empty() {
                            c.comm
                        } else {
                            c.cgroup
                        },
                    ))
            })
            .collect();
        candidates.sort_by_key(|a| std::cmp::Reverse(a.score()));
        let mut budget = self.cfg.effective_madv_max_mb().saturating_mul(MIB);
        for candidate in candidates {
            if budget == 0 {
                break;
            }
            let bytes = madv_bytes(candidate.anon_pss_kb, per_proc_bytes, budget, MIB);
            if bytes == 0 {
                continue;
            }
            let mut req = HelperRequest::new(HelperCmd::MadvPageout);
            req.pid = candidate.pid;
            req.starttime = candidate.starttime;
            req.max_bytes = bytes;
            let advised = self.send_helper_bytes(req, Some(candidate.pid), candidate.comm);
            self.pageout_bytes_total = self.pageout_bytes_total.saturating_add(advised);
            if advised > 0 {
                let app_key = normalize_app_key(if candidate.cgroup.is_empty() {
                    candidate.comm
                } else {
                    candidate.cgroup
                });
                if !app_key.is_empty() {
                    self.record_trimmed_app(now_ms, app_key);
                }
            }
            budget = budget.saturating_sub(bytes);
        }
    }

    fn apply_dynamic_memory_high(&mut self, candidates: &[Candidate]) {
        if self.cfg.dry_run {
            return;
        }
        let now_ms = self.current_now_ms;
        self.unclamp_good_since_ms = None;
        let mut background_scopes: HashSet<&str> =
            HashSet::with_capacity(self.active_roles.len().min(64));
        background_scopes.extend(
            self.active_roles
                .iter()
                .filter(|(_, role)| *role == Role::Background)
                .map(|(cgroup, _)| cgroup.as_str()),
        );
        // A scope with any recent or sustained activity may be the
        // visible browser or chat on the second monitor. Excluding it
        // from both retained and new clamps means activity also releases
        // an existing dynamic clamp through the reconciliation below.
        let mut active_scopes: HashSet<&str> = HashSet::with_capacity(candidates.len().min(64));
        active_scopes.extend(
            candidates
                .iter()
                .filter(|candidate| {
                    candidate.role == Role::Background
                        && background_scopes.contains(candidate.cgroup)
                        && is_bloated_background(candidate.comm)
                        && (candidate.idle_ms < 60_000
                            || self.scope_sustained_active(candidate.cgroup, now_ms))
                })
                .map(|candidate| candidate.cgroup),
        );
        let mut retained: HashSet<&str> = HashSet::with_capacity(candidates.len().min(64));
        retained.extend(
            candidates
                .iter()
                .filter(|candidate| {
                    candidate.role == Role::Background
                        && background_scopes.contains(candidate.cgroup)
                        && is_bloated_background(candidate.comm)
                        && candidate.idle_ms >= 60_000
                        && !active_scopes.contains(candidate.cgroup)
                })
                .map(|candidate| candidate.cgroup),
        );
        for cgroup in std::mem::take(&mut self.clamped_cgroups) {
            if retained.contains(cgroup.as_str()) {
                self.clamped_cgroups.insert(cgroup);
            } else if self
                .cgroup_mgr
                .set_memory_high(&cgroup, ClampSource::DynamicMemory, None)
                .is_ok()
            {
                self.clamp_levels.remove(&cgroup);
            } else {
                self.clamped_cgroups.insert(cgroup);
            }
        }
        let mut by_cgroup: HashMap<&str, u64> = HashMap::with_capacity(candidates.len().min(64));
        for candidate in candidates {
            if candidate.role == Role::Background
                && !candidate.cgroup.is_empty()
                && background_scopes.contains(candidate.cgroup)
                && is_bloated_background(candidate.comm)
                && candidate.idle_ms >= 60_000
                && !active_scopes.contains(candidate.cgroup)
            {
                *by_cgroup.entry(candidate.cgroup).or_default() +=
                    candidate.resident_pss_kb.saturating_mul(1024);
            }
        }
        for (cgroup, pss_bytes) in by_cgroup {
            if pss_bytes < 700 * MIB {
                continue;
            }
            let (floor, cur, last_ms) = if let Some(&(f, c, t)) = self.clamp_levels.get(cgroup) {
                if now_ms.saturating_sub(t) < 2_000 {
                    continue;
                }
                (f, c, t)
            } else {
                let f = (pss_bytes / 2).max(512 * MIB);
                let init = pss_bytes.clamp(512 * MIB, 4 * GIB);
                (f, init, 0)
            };
            let _ = last_ms;
            let target = (cur.saturating_mul(9) / 10)
                .max(floor)
                .clamp(512 * MIB, 4 * GIB);
            if self
                .cgroup_mgr
                .set_memory_high(cgroup, ClampSource::DynamicMemory, Some(target))
                .is_ok()
            {
                self.clamped_cgroups.insert(cgroup.to_owned());
                self.clamp_levels
                    .insert(cgroup.to_owned(), (floor, target, now_ms));
            }
        }
    }

    fn clear_dynamic_memory_high(&mut self) -> bool {
        if self.cfg.dry_run {
            return self.clamped_cgroups.is_empty();
        }
        let mut all_cleared = true;
        for cgroup in std::mem::take(&mut self.clamped_cgroups) {
            if self
                .cgroup_mgr
                .set_memory_high(&cgroup, ClampSource::DynamicMemory, None)
                .is_ok()
            {
                self.clamp_levels.remove(&cgroup);
            } else {
                all_cleared = false;
                self.clamped_cgroups.insert(cgroup);
            }
        }
        all_cleared
    }

    fn maybe_reset_memory_high(&mut self, now_ms: u64, metrics: &SystemMetrics, avail_mb: u64) {
        if self.clamped_cgroups.is_empty() {
            self.unclamp_good_since_ms = None;
            return;
        }
        if self.cfg.dry_run {
            self.unclamp_good_since_ms = None;
            return;
        }
        let eff = self.cfg.effective_thresholds(self.last_total_mb);
        let good =
            avail_mb >= eff.low_mem_cold_mb.saturating_add(1024) && metrics.psi_mem.some10 < 1.0;
        if !good {
            self.unclamp_good_since_ms = None;
            return;
        }
        let since = *self.unclamp_good_since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) < 10_000 {
            return;
        }
        if self.clear_dynamic_memory_high() {
            self.unclamp_good_since_ms = None;
        } else {
            self.unclamp_good_since_ms = Some(now_ms);
        }
    }

    fn try_reclaim(&mut self, cgroup: &str, bytes: u64) -> bool {
        !self.cfg.dry_run && self.cgroup_mgr.try_reclaim_bytes(cgroup, bytes)
    }

    fn apply_oom_scores(&mut self, now_ms: u64, procs: &[ProcEntry], roles: &[Role]) {
        for (proc_entry, role) in procs.iter().zip(roles) {
            let key = (proc_entry.pid, proc_entry.starttime);
            let (idle_ms, previous) = self
                .proc_states
                .get(&key)
                .map_or((0, None), |state| (state.idle_ms(now_ms), state.oom_sent));
            let desired =
                desired_oom_score_adj_values(*role, idle_ms, &proc_entry.comm, proc_entry.pss_kb);
            if desired == previous {
                continue;
            }
            let value = desired.unwrap_or(0);
            if !self.cfg.dry_run {
                let path = format!("/proc/{}/oom_score_adj", proc_entry.pid);
                if let Ok(cur) = fs::read_to_string(&path) {
                    if let Ok(cur_val) = cur.trim().parse::<i32>() {
                        if cur_val >= 0 && cur_val < value {
                            let _ = fs::write(&path, format!("{value}\n"));
                        }
                    }
                }
            }
            if let Some(state) = self.proc_states.get_mut(&key) {
                state.oom_sent = desired;
            }
        }
    }

    fn update_profiles(&mut self, now_ms: u64, procs: &[ProcEntry]) {
        // Sample once every ~10 seconds so EWMA convergence mirrors real
        // residency time. Sampling and saving have separate timestamps:
        // a save must not postpone the next sample, and vice versa.
        if !due(self.last_profile_sample_ms, now_ms, 10_000) {
            return;
        }
        self.last_profile_sample_ms = Some(now_ms);
        let now_unix = now_unix_secs();
        let mut by_key: HashMap<String, u64> = HashMap::with_capacity(procs.len().min(128));
        for p in procs {
            if p.rss_kb < 32 * 1024 {
                continue;
            }
            let key = normalize_app_key(if p.cgroup.is_empty() {
                &p.comm
            } else {
                &p.cgroup
            });
            if key.is_empty() {
                continue;
            }
            let pss = if p.enriched { p.pss_kb } else { p.rss_kb };
            *by_key.entry(key).or_default() += pss;
        }
        for (k, pss_kb) in by_key {
            self.profiles.observe(&k, pss_kb, now_unix);
        }
    }

    fn self_flush_profiles(&mut self, now_ms: u64) {
        if !self.cfg.dry_run
            && self.profiles.is_dirty()
            && due(self.last_profile_save_ms, now_ms, 60_000)
        {
            self.last_profile_save_ms = Some(now_ms);
            let _ = self.profiles.save_atomic(&profiles_path());
        } else if self.last_profile_save_ms.is_none() {
            self.last_profile_save_ms = Some(now_ms);
        }
    }

    fn update_thermal_backoff(&mut self, now_ms: u64, metrics: &SystemMetrics) {
        let gpu_edge = metrics
            .gpus
            .iter()
            .map(|g| g.temp_edge_c)
            .fold(0.0f64, f64::max);
        let gpu_junc = metrics
            .gpus
            .iter()
            .map(|g| g.temp_junc_c)
            .fold(0.0f64, f64::max);
        let cpu_temp = metrics.k10temp_c.unwrap_or(0.0);

        let peak_temp = gpu_edge.max(gpu_junc - 15.0).max(cpu_temp - 7.0);
        if let Some((prev_ms, prev_t)) = self.thermal_prev {
            let dt_s = now_ms.saturating_sub(prev_ms) as f64 / 1000.0;
            if dt_s >= 0.4 {
                let raw_slope = (peak_temp - prev_t) / dt_s;
                let alpha = (dt_s / (15.0 + dt_s)).clamp(0.05, 0.5);
                self.thermal_slope_c_s += (raw_slope - self.thermal_slope_c_s) * alpha;
                self.thermal_prev = Some((now_ms, peak_temp));
            }
        } else {
            self.thermal_prev = Some((now_ms, peak_temp));
        }
        let anchor_rose = match self.thermal_horizon_anchor {
            Some((t_ms, t_val)) => {
                if now_ms.saturating_sub(t_ms) >= 10_000 {
                    let rose = peak_temp - t_val >= 0.5;
                    self.thermal_horizon_anchor = Some((now_ms, peak_temp));
                    rose
                } else {
                    peak_temp - t_val >= 0.5
                }
            }
            None => {
                self.thermal_horizon_anchor = Some((now_ms, peak_temp));
                false
            }
        };
        let headroom_c = (83.0 - peak_temp).max(0.0);
        self.thermal_time_to_limit_s =
            if self.thermal_slope_c_s > 0.02 && headroom_c > 0.0 && headroom_c <= 15.0 {
                let t = (headroom_c / self.thermal_slope_c_s).round();
                if t <= 180.0 {
                    Some(t as u32)
                } else {
                    None
                }
            } else {
                None
            };

        let prev_tier = self.thermal_horizon_tier;
        if let Some(ttl) = self.thermal_time_to_limit_s {
            if ttl <= 15 || peak_temp >= 81.0 {
                self.thermal_horizon_tier = 3;
                self.thermal_cool_exit_since_ms = None;
            } else if ttl <= 30
                && (self.thermal_horizon_tier >= 1 || (peak_temp >= 74.0 && anchor_rose))
            {
                self.thermal_horizon_tier = 2;
                self.thermal_cool_exit_since_ms = None;
            } else if ttl <= 60 && peak_temp >= 74.0 && anchor_rose {
                self.thermal_horizon_tier = self.thermal_horizon_tier.max(1);
                self.thermal_cool_exit_since_ms = None;
            } else if ttl > 90 {
                self.thermal_horizon_tier = 0;
            }
        } else if peak_temp >= 81.0 {
            self.thermal_horizon_tier = 3;
            self.thermal_cool_exit_since_ms = None;
        } else if self.thermal_horizon_tier > 0 && peak_temp < 72.0 {
            let since = *self.thermal_cool_exit_since_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= 10_000 {
                self.thermal_horizon_tier = 0;
                self.thermal_cool_exit_since_ms = None;
            }
        }
        if prev_tier != self.thermal_horizon_tier && !self.cfg.dry_run {
            self.stutter.bump_epoch(now_ms);
            self.clear_all_stutter_clamps(now_ms);
            let cap_w = match self.thermal_horizon_tier {
                3 => 10,
                2 => 15,
                1 => 25,
                _ => 100,
            };
            if self.thermal_horizon_tier > 0 {
                let active_roles = std::mem::take(&mut self.active_roles);
                for (cg, role) in &active_roles {
                    if *role == Role::Background {
                        // active_roles is taken here, so deferrable_scopes
                        // is the reliable ordinary/deferrable distinction.
                        let cap = if self.deferrable_scopes.contains(cg) {
                            cap_w
                        } else {
                            // RULE overlay-floor-precedence: same floor as the
                            // Phase path, from one shared definition.
                            self.background_cpu_weight(cg, cap_w)
                        };
                        let _ = self
                            .cgroup_mgr
                            .set_cpu_weight(cg, ClampSource::Thermal, Some(cap));
                    }
                }
                self.active_roles = active_roles;
            } else {
                self.cgroup_mgr.clear_source(ClampSource::Thermal);
            }
        }

        let is_hot = gpu_edge >= 83.0 || gpu_junc >= 98.0 || cpu_temp >= 90.0;
        let is_cool = gpu_edge <= 78.0 && gpu_junc <= 92.0 && cpu_temp <= 85.0;

        let prev_throttled = self.thermal_throttled;
        if !self.thermal_throttled {
            self.thermal_cool_since_ms = None;
            if is_hot {
                let since = *self.thermal_hot_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= 5_000 {
                    self.thermal_throttled = true;
                    self.thermal_hot_since_ms = None;
                }
            } else {
                self.thermal_hot_since_ms = None;
            }
        } else {
            self.thermal_hot_since_ms = None;
            if is_cool {
                let since = *self.thermal_cool_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= 15_000 {
                    self.thermal_throttled = false;
                    self.thermal_cool_since_ms = None;
                }
            } else {
                self.thermal_cool_since_ms = None;
            }
        }

        if prev_throttled != self.thermal_throttled {
            self.apply_hardware(true);
            self.last_role_apply_ms = None; // force uclamp adjustment on next role pass
        } else if now_ms.saturating_sub(self.last_hw_heartbeat_ms) >= 25_000 {
            self.apply_hardware(true);
        }
    }

    fn record_trimmed_app(&mut self, now_ms: u64, app: String) {
        self.recent_trimmed_apps
            .retain(|(ts, existing)| now_ms.saturating_sub(*ts) <= 90_000 && existing != &app);
        self.recent_trimmed_apps.push_back((now_ms, app));
        while self.recent_trimmed_apps.len() > 64 {
            self.recent_trimmed_apps.pop_front();
        }
    }

    fn calibrate_refault(&mut self, now_ms: u64, metrics: &SystemMetrics) {
        while let Some(&(ts, _)) = self.recent_trimmed_apps.front() {
            if now_ms.saturating_sub(ts) > 90_000 {
                self.recent_trimmed_apps.pop_front();
            } else {
                break;
            }
        }
        let current = (
            now_ms,
            metrics.vmstat.workingset_refault_anon,
            metrics.vmstat.pgmajfault,
        );
        if let Some(previous) = self.prev_refault {
            let dt_ms = now_ms.saturating_sub(previous.0);
            if dt_ms >= 400 {
                let refault_delta = current.1.saturating_sub(previous.1);
                let majflt_delta = current.2.saturating_sub(previous.2);
                let pressure_rate = refault_delta
                    .saturating_add(majflt_delta.saturating_mul(16))
                    .saturating_mul(1_000)
                    / dt_ms;
                if pressure_rate > 10_000 {
                    self.refault_factor_permille =
                        self.refault_factor_permille.saturating_sub(250).max(500);
                    // Major faults alone do not prove that a paged-out app
                    // refaulted; attribute hits only on material anon refault.
                    if refault_delta.saturating_mul(1_000) / dt_ms > 100 {
                        let mut seen: HashSet<String> = HashSet::new();
                        for (_, app) in &self.recent_trimmed_apps {
                            if seen.insert(app.clone()) {
                                self.profiles.record_refault_hit(app);
                            }
                        }
                    }
                } else if pressure_rate < 1_000 {
                    self.refault_factor_permille =
                        self.refault_factor_permille.saturating_add(100).min(1_500);
                }
                self.prev_refault = Some(current);
            }
        } else {
            self.prev_refault = Some(current);
        }

        // Update 5-minute sliding window telemetry
        let zram_mem_kb = metrics.zram.mem_used_total / 1024;
        self.telemetry_ring.push_back((
            now_ms,
            self.cold_bytes_total,
            self.pageout_bytes_total,
            metrics.vmstat.workingset_refault_anon,
            zram_mem_kb,
        ));
        while let Some(&(ts, ..)) = self.telemetry_ring.front() {
            if now_ms.saturating_sub(ts) > 5 * 60 * 1_000 {
                self.telemetry_ring.pop_front();
            } else {
                break;
            }
        }
        if let (Some(old), Some(cur)) = (self.telemetry_ring.front(), self.telemetry_ring.back()) {
            let advised_5m = cur
                .1
                .saturating_sub(old.1)
                .saturating_add(cur.2.saturating_sub(old.2));
            let refault_pages_5m = cur.3.saturating_sub(old.3);
            let refault_bytes_5m = refault_pages_5m.saturating_mul(page_size_bytes());
            self.refault_per_gib_x1000 = if advised_5m >= MIB {
                refault_bytes_5m
                    .saturating_mul(GIB)
                    .checked_div(advised_5m)
                    .unwrap_or(0)
                    .saturating_mul(1000)
                    / GIB
            } else {
                0
            };
        }
    }

    fn scaled_batch_bytes(&self, batch_mb: u64) -> u64 {
        let cap_mb = self.cfg.effective_madv_max_mb().max(256);
        batch_mb
            .saturating_mul(MIB)
            .saturating_mul(self.refault_factor_permille)
            .checked_div(1_000)
            .unwrap_or(16 * MIB)
            .clamp(16 * MIB, cap_mb.saturating_mul(MIB))
    }

    fn swapfile_growth_bytes(&mut self, metrics: &SystemMetrics) -> u64 {
        let used: u64 = metrics
            .swaps
            .iter()
            .filter(|swap| swap.path.to_ascii_lowercase().contains("swapfile"))
            .map(|swap| swap.used_bytes)
            .sum();
        let growth = self
            .prev_swapfile_used_bytes
            .map_or(0, |previous| used.saturating_sub(previous));
        self.prev_swapfile_used_bytes = Some(used);
        growth
    }

    fn periodic_zram(&mut self, now_ms: u64, metrics: &SystemMetrics) {
        if self.mode != Mode::Desktop || !metrics.zram.present {
            return;
        }
        if due(self.last_zram_ms, now_ms, ZRAM_MS) {
            self.last_zram_ms = Some(now_ms);
            let waste_bytes = metrics
                .zram
                .mem_used_total
                .saturating_sub(metrics.zram.compr_data_size);
            let min_waste = self.cfg.zram_min_waste_mb.saturating_mul(MIB);
            if self.cfg.enable_zram_compact && waste_bytes >= min_waste {
                let mut req = HelperRequest::new(HelperCmd::ZramCompact);
                req.max_bytes = min_waste;
                let _ = self.send_helper_bytes(req, None, "zram0");
            }
        }
        // Idle recompression (e.g. lzo-rle -> zstd) only when calm, worthwhile, and no thermal horizon warning
        if self.cfg.enable_zram_recompress
            && self.thermal_horizon_tier < 2
            && !self.thermal_throttled
            && !matches!(
                self.workload_phase,
                WorkloadPhase::Gameplay | WorkloadPhase::Loading
            )
            && !metrics.zram.recomp_algorithm.is_empty()
            && metrics.zram.orig_data_size >= 32 * MIB
            && now_ms >= self.zram_recomp_skip_until_ms
            && due(self.last_zram_recomp_ms, now_ms, ZRAM_MS)
            && metrics.psi_mem.some60 < 1.0
            && metrics.psi_cpu.some60 < 5.0
        {
            self.last_zram_recomp_ms = Some(now_ms);
            let saved = self.send_helper_bytes(
                HelperRequest::new(HelperCmd::ZramRecompress),
                None,
                "zram0",
            );
            self.zram_recompressed_saved_bytes_total = self
                .zram_recompressed_saved_bytes_total
                .saturating_add(saved);
            // If saving was < 2% of original data, back off automatic recompress for 2 hours
            if saved.saturating_mul(50) < metrics.zram.orig_data_size {
                self.zram_recomp_skip_until_ms = now_ms.saturating_add(2 * 60 * 60 * 1_000);
            }
        }
    }

    fn periodic_clean(&mut self, now_ms: u64) {
        // Janitor work is deferrable: never compete with a game for I/O or
        // add work while the daemon's own overhead budget is in backoff.
        // Leaving the timestamp untouched defers a due run until Desktop.
        if !self.cfg.enable_janitor || self.mode == Mode::Gaming || self.maintenance_deferred {
            return;
        }
        if self.last_clean_ms.is_none() && self.pending_clean_at_ms.is_none() {
            self.last_clean_ms = Some(now_ms);
            return;
        }
        if janitor_run_due(self.pending_clean_at_ms, self.last_clean_ms, now_ms) {
            self.pending_clean_at_ms = None;
            self.last_clean_ms = Some(now_ms);
            let stats = self.clean_all();
            self.pending_clean_at_ms = janitor_continuation_at(stats, now_ms);
        }
    }

    fn clean_all(&mut self) -> CleanStats {
        let mut stats = CleanStats::default();
        if !self.cfg.enable_janitor {
            return stats;
        }
        let dry_run = self.cfg.dry_run;
        let max_age_sec = self
            .cfg
            .effective_clean_max_age_days()
            .saturating_mul(86_400);
        let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
        let mut slice = budget.slice(50_000, 10_000);
        stats.absorb(clean_user_tmp_top_budgeted(
            current_uid(),
            max_age_sec.max(3 * 86_400),
            dry_run,
            &mut slice,
        ));
        budget.merge_slice(slice);
        let Some(home) = home_dir() else {
            return stats;
        };
        let thumbnails = home.join(".cache").join("thumbnails");
        let mut slice = budget.slice(50_000, 10_000);
        if let Ok(s) =
            clean_dir_max_bytes_budgeted(&thumbnails, 128 * MIB, 3 * 86_400, dry_run, &mut slice)
        {
            stats.absorb(s);
        }
        budget.merge_slice(slice);
        for relative in [
            ".cache/yay",
            ".cache/paru",
            ".local/share/Trash/files",
            ".config/discord/logs",
            ".config/Discord/logs",
            ".var/app/com.discordapp.Discord/config/discord/logs",
        ] {
            let mut slice = budget.slice(50_000, 10_000);
            if let Ok(s) =
                clean_dir_safe_budgeted(&home.join(relative), max_age_sec, dry_run, &mut slice)
            {
                stats.absorb(s);
            }
            budget.merge_slice(slice);
        }
        let mut slice = budget.slice(50_000, 10_000);
        stats.absorb(clean_crashpad_dirs(
            &home,
            max_age_sec.min(3 * 86_400),
            dry_run,
            &mut slice,
        ));
        budget.merge_slice(slice);

        let home_str = home.to_string_lossy();
        let home_free = disk_free_bytes(&home_str)
            .map(|(_, a)| a)
            .unwrap_or(u64::MAX);
        if home_free < 4 * GIB {
            let mut named_budget = budget.slice(100_000, 20_000);
            stats.absorb(clean_named_caches(
                &home.join(".config"),
                0,
                max_age_sec,
                dry_run,
                &mut named_budget,
            ));
            stats.absorb(clean_named_caches(
                &home.join(".cache"),
                0,
                max_age_sec,
                dry_run,
                &mut named_budget,
            ));
            stats.absorb(clean_named_caches(
                &home.join(".var/app"),
                0,
                max_age_sec,
                dry_run,
                &mut named_budget,
            ));
            budget.merge_slice(named_budget);
        }
        let root = Path::new("/");
        let root_free = disk_free_bytes("/").map(|(_, a)| a).unwrap_or(u64::MAX);
        if root_free < 4 * GIB || (same_filesystem(root, &home) && home_free < 4 * GIB) {
            // Clean stale Chromium-family profile caches under /tmp, which
            // are usually root-filesystem space hogs during long sessions.
            let mut slice = budget.slice(50_000, 10_000);
            if let Ok(s) = clean_chromium_tmp_caches(max_age_sec, dry_run, &mut slice) {
                stats.absorb(s);
            }
            budget.merge_slice(slice);
        }
        if stats.files_removed > 0 || stats.dirs_removed > 0 || stats.errors > 0 || stats.truncated
        {
            eprintln!(
                "syszen janitor: {} files, {} dirs, {} bytes, {} errors, truncated={} (dry_run={dry_run})",
                stats.files_removed,
                stats.dirs_removed,
                stats.bytes_freed,
                stats.errors,
                stats.truncated
            );
            if !dry_run {
                self.last_action = Some(LastActionSnapshot {
                    ts_mono_ms: self.current_now_ms,
                    kind: "janitor".to_string(),
                    target: "caches".to_string(),
                    bytes: stats.bytes_freed,
                    result: if stats.errors == 0 && !stats.truncated {
                        "ok".to_string()
                    } else {
                        "partial".to_string()
                    },
                });
            }
        }
        stats
    }

    fn hardware_flags(&self) -> u32 {
        let mut flags = 0u32;
        let battery_guard = self.cfg.enable_battery_guard && self.on_battery;
        if self.cfg.enable_epp && !battery_guard {
            flags |= HW_FLAG_EPP_PERF;
        }
        if self.cfg.enable_gpu_boost
            && self.cfg.gpu_profile > 0
            && !self.thermal_throttled
            && !battery_guard
        {
            flags |= HW_FLAG_GPU_BOOST;
        }
        if self.cfg.enable_dma_latency {
            flags |= HW_FLAG_DMA_LATENCY;
        }
        if self.cfg.enable_thp_tuning {
            flags |= HW_FLAG_THP_DEFRAG;
        }
        flags | HW_FLAG_WATERMARK
    }

    // Drops bookkeeping for game scopes that are no longer active, so a
    // scope that exits and a later scope that reuses the same unit name is
    // not silently skipped because we still remember the old one.
    fn retain_active_oomd_units(&mut self) {
        if self.oomd_avoid_applied.is_empty() {
            return;
        }
        let active: HashSet<&str> = self
            .active_roles
            .iter()
            .filter(|(_, role)| *role == Role::Game)
            .filter_map(|(rel, _)| rel.rsplit('/').next())
            .filter(|unit| unit.ends_with(".scope"))
            .collect();
        self.oomd_avoid_applied
            .retain(|unit| active.contains(unit.as_str()));
    }

    fn apply_oomd_avoid_games(&mut self) {
        for (rel, role) in &self.active_roles {
            if *role != Role::Game {
                continue;
            }
            let Some(unit) = rel.rsplit('/').next().filter(|u| u.ends_with(".scope")) else {
                continue;
            };
            if self.oomd_avoid_applied.contains(unit) {
                continue;
            }
            // systemctl is not part of the tick budget: a hung user manager
            // must not stall the daemon, so the child is waited for with a
            // hard deadline and killed when it overruns. Only a confirmed
            // success is remembered, otherwise the next tick retries.
            if let Ok(mut child) = std::process::Command::new("systemctl")
                .args([
                    "--user",
                    "set-property",
                    "--runtime",
                    unit,
                    "ManagedOOMPreference=avoid",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                let deadline = std::time::Instant::now() + OOMD_SET_PROPERTY_TIMEOUT;
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            if status.success() {
                                self.oomd_avoid_applied.insert(unit.to_string());
                            }
                            break;
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        }
    }

    fn apply_hardware(&mut self, gaming: bool) {
        let mut req = HelperRequest::new(HelperCmd::SetGamingHw);
        if gaming {
            let flags = self.hardware_flags();
            req.flags = flags | HW_FLAG_ACTIVE;
            req.arg0 = self.cfg.gpu_profile;
            req.dma_latency_us = self.cfg.dma_latency_us;
            req.watermark_scale = self.cfg.gaming_watermark_scale;
            if self.send_helper(req, None) {
                self.hardware_applied = true;
                self.last_hw_heartbeat_ms = self.current_now_ms;
            }
        } else {
            req.flags = 0;
            // Keep the flag on failure: the boost may still be active,
            // shutdown retries the restore, and the helper heartbeat
            // timeout remains the final rollback fallback.
            if self.send_helper(req, None) {
                self.hardware_applied = false;
            }
        }
    }

    pub fn probe_helper(&mut self) {
        if self.cfg.dry_run {
            self.helper_connected = false;
            return;
        }
        // Ping has no helper-side effects and is exempt from rate limits.
        // Probe separately from send_helper_resp so startup status is honest
        // without creating backoff or polluting operation counters/last_action.
        let timeout = Duration::from_millis(self.cfg.helper_timeout_ms.max(1));
        let request = HelperRequest::new(HelperCmd::Ping);
        let result = seqpacket_connect(HELPER_SOCKET_PATH, timeout).and_then(|fd| {
            seqpacket_send_fd(fd.as_raw_fd(), request.as_bytes(), None)?;
            let mut buf = [0u8; 128];
            let (len, _) = seqpacket_recv_fd(fd.as_raw_fd(), &mut buf)?;
            Ok(HelperResponse::from_bytes(&buf[..len])
                .is_some_and(|resp| resp.validate_for(HelperCmd::Ping) && resp.status == 0))
        });
        match result {
            Ok(true) => {
                self.helper_connected = true;
                self.helper_last_error.clear();
            }
            Ok(false) => {
                self.helper_connected = false;
                self.helper_last_error = "ping: invalid response".to_string();
            }
            Err(error) => {
                self.helper_connected = false;
                self.helper_last_error = format!("ping: {error}");
            }
        }
    }

    fn send_helper(&mut self, request: HelperRequest, pid: Option<i32>) -> bool {
        self.send_helper_resp(request, pid, "system")
            .is_some_and(|r| r.status == 0)
    }

    fn send_helper_bytes(&mut self, request: HelperRequest, pid: Option<i32>, target: &str) -> u64 {
        self.send_helper_resp(request, pid, target)
            .filter(|r| r.status == 0)
            .map_or(0, |r| r.bytes)
    }

    fn send_helper_resp(
        &mut self,
        mut request: HelperRequest,
        pid: Option<i32>,
        target: &str,
    ) -> Option<HelperResponse> {
        // Restore bypasses the client backoff: rollback must not wait
        // out a cooldown from an earlier failed or rate-limited call.
        if self.cfg.dry_run
            || helper_backoff_blocks(&request, self.current_now_ms, self.helper_backoff_until_ms)
        {
            return None;
        }
        let cmd = HelperCmd::from_u16(request.cmd)?;
        // An extreme batch may exceed the helper cap; the helper used to
        // clamp it, and strict validation would now reject it outright.
        // Clamp here so the delivered dose stays exactly as before.
        if matches!(cmd, HelperCmd::MadvCold | HelperCmd::MadvPageout) {
            request.max_bytes = request.max_bytes.min(HELPER_MAX_MADV_BYTES);
        }
        let kind = match cmd {
            HelperCmd::Ping => "ping",
            HelperCmd::MadvCold => "madv_cold",
            HelperCmd::MadvPageout => "madv_pageout",
            HelperCmd::ZramCompact => "zram_compact",
            HelperCmd::ZramRecompress => "zram_recompress",
            HelperCmd::SetGamingHw => "set_gaming_hw",
        };
        let timeout = Duration::from_millis(self.cfg.helper_timeout_ms.max(1));
        let fd = match seqpacket_connect(HELPER_SOCKET_PATH, timeout) {
            Ok(fd) => fd,
            Err(e) => {
                self.helper_connected = false;
                self.helper_calls_err = self.helper_calls_err.saturating_add(1);
                self.helper_last_error = format!("connect: {e}");
                self.helper_backoff_until_ms = self
                    .current_now_ms
                    .saturating_add(30_000.max(self.cfg.helper_timeout_ms));
                return None;
            }
        };
        self.helper_connected = true;
        let pidfd = match pid {
            Some(value) => match pidfd_open(value) {
                Ok(fd) => Some(fd),
                Err(e) => {
                    self.helper_calls_err = self.helper_calls_err.saturating_add(1);
                    self.helper_last_error = format!("pidfd: {e}");
                    return None;
                }
            },
            None => None,
        };
        if let Err(e) = seqpacket_send_fd(
            fd.as_raw_fd(),
            request.as_bytes(),
            pidfd.as_ref().map(|f| f.as_raw_fd()),
        ) {
            self.helper_connected = false;
            self.helper_calls_err = self.helper_calls_err.saturating_add(1);
            self.helper_last_error = format!("send: {e}");
            self.helper_backoff_until_ms = self
                .current_now_ms
                .saturating_add(30_000.max(self.cfg.helper_timeout_ms));
            return None;
        }
        let mut buf = [0u8; 256];
        let recv_error = match seqpacket_recv_fd(fd.as_raw_fd(), &mut buf) {
            Ok((len, _returned_fd)) => {
                match HelperResponse::from_bytes(&buf[..len]).filter(|resp| resp.validate_for(cmd))
                {
                    Some(resp) => {
                        if resp.status == 0 {
                            self.helper_calls_ok = self.helper_calls_ok.saturating_add(1);
                            self.helper_last_error.clear();
                            self.last_action = Some(LastActionSnapshot {
                                ts_mono_ms: self.current_now_ms,
                                kind: kind.to_string(),
                                target: target.to_string(),
                                bytes: resp.bytes,
                                result: "ok".to_string(),
                            });
                        } else {
                            self.helper_calls_err = self.helper_calls_err.saturating_add(1);
                            self.helper_last_error = format!("{kind}: errno={}", resp.err_no);
                            // EAGAIN/EBUSY mean the single expensive-operation
                            // worker or a zram cooldown is active. Stop this
                            // batch instead of hammering the helper with the
                            // remaining candidates.
                            if matches!(resp.err_no, 11 | 16) {
                                self.helper_backoff_until_ms =
                                    self.current_now_ms.saturating_add(5_000);
                            }
                        }
                        return Some(resp);
                    }
                    None => "invalid response".to_string(),
                }
            }
            Err(e) => format!("recv: {e}"),
        };
        self.helper_connected = false;
        self.helper_calls_err = self.helper_calls_err.saturating_add(1);
        self.helper_last_error = recv_error;
        self.helper_backoff_until_ms = self
            .current_now_ms
            .saturating_add(30_000.max(self.cfg.helper_timeout_ms));
        None
    }

    pub fn snapshot(&self, metrics: &SystemMetrics, now_ms: u64, seq: u64) -> StateSnapshot {
        let mode_str = match self.mode {
            Mode::Gaming if self.thermal_throttled => "gaming_thermal_backoff",
            Mode::Gaming => "gaming",
            Mode::Build => "build",
            Mode::Desktop => "desktop",
        };
        let swap_disk_used_kb: u64 = metrics
            .swaps
            .iter()
            .filter(|s| s.kind != "zram" && !s.path.contains("zram"))
            .map(|s| s.used_bytes / 1024)
            .sum();
        let orig_kb = metrics.zram.orig_data_size / 1024;
        let compr_kb = metrics.zram.compr_data_size / 1024;
        let mem_used_kb = metrics.zram.mem_used_total / 1024;
        let ratio_x1000 = metrics
            .zram
            .orig_data_size
            .saturating_mul(1000)
            .checked_div(metrics.zram.compr_data_size)
            .unwrap_or(1000);
        let (cold_5m, pageout_5m, est_net_5m) = if let (Some(old), Some(cur)) =
            (self.telemetry_ring.front(), self.telemetry_ring.back())
        {
            let c5 = cur.1.saturating_sub(old.1);
            let p5 = cur.2.saturating_sub(old.2);
            let refault_kb = cur
                .3
                .saturating_sub(old.3)
                .saturating_mul(page_size_bytes() / 1024) as i64;
            let dzram_kb = cur.4 as i64 - old.4 as i64;
            let net = (p5 / 1024) as i64 - refault_kb - dzram_kb.max(0);
            (c5, p5, net)
        } else {
            (0, 0, 0)
        };
        let refault_health = if self.refault_per_gib_x1000 > 80 {
            "stop_pageout"
        } else if self.refault_per_gib_x1000 >= 20 {
            "marginal"
        } else {
            "good"
        };
        let mut scopes: Vec<ScopeSnapshot> = self
            .active_roles
            .iter()
            .filter_map(|(rel, role)| {
                let kind = match role {
                    Role::Game => "game",
                    Role::Protected => "protected",
                    Role::Indexer => "indexer",
                    Role::Background => "background",
                };
                let boosted = matches!(role, Role::Game | Role::Protected);
                let clamped = self.clamped_cgroups.contains(rel)
                    || (self.mode == Mode::Gaming && *role == Role::Background);
                self.cgroup_mgr
                    .read_scope_snapshot(rel, kind, boosted, clamped)
            })
            .collect();
        scopes.sort_by_key(|a| std::cmp::Reverse(a.memory_current_kb));
        scopes.truncate(12);

        let pp_profile = metrics
            .gpus
            .iter()
            .filter(|g| !g.power_profile.is_empty())
            .max_by_key(|g| g.vram_total_b)
            .map(|g| g.power_profile.clone())
            .unwrap_or_default();
        let watermark = fs::read_to_string("/proc/sys/vm/watermark_scale_factor")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let gpu_edge = metrics
            .gpus
            .iter()
            .map(|g| g.temp_edge_c)
            .fold(0.0f64, f64::max);
        let gpu_junc = metrics
            .gpus
            .iter()
            .map(|g| g.temp_junc_c)
            .fold(0.0f64, f64::max);
        let cpu_temp = metrics.k10temp_c.unwrap_or(0.0);

        StateSnapshot {
            v: 1,
            seq,
            pid: current_pid(),
            ts_mono_ms: now_ms,
            ts_wall_s: now_unix_secs(),
            mode: mode_str.to_string(),
            mode_since_mono_ms: self.mode_since_ms,
            tick_ms: self.poll_interval_ms(),
            psi_mem_some_avg10_x1000: (metrics.psi_mem.some10 * 1000.0).round() as u64,
            psi_mem_full_avg10_x1000: (metrics.psi_mem.full10 * 1000.0).round() as u64,
            psi_mem_full_stall_ms_s: self.psi_mem_full_stall_ms_s,
            psi_cpu_some_avg10_x1000: (metrics.psi_cpu.some10 * 1000.0).round() as u64,
            psi_io_some_avg10_x1000: (metrics.psi_io.some10 * 1000.0).round() as u64,
            mem_total_kb: metrics.mem.total_kb,
            mem_available_kb: metrics.mem.avail_kb,
            swap_disk_used_kb,
            zram: ZramSnapshot {
                present: metrics.zram.present,
                orig_kb,
                compr_kb,
                mem_used_kb,
                ratio_x1000,
                huge_pages: metrics.zram.huge_pages,
                huge_pages_since: metrics.zram.huge_pages_since,
                comp_alg: metrics.zram.comp_algorithm.clone(),
                recomp_alg: metrics.zram.recomp_algorithm.clone(),
                recompressed_saved_kb_total: self.zram_recompressed_saved_bytes_total / 1024,
            },
            refault: RefaultSnapshot {
                total_anon: metrics.vmstat.workingset_refault_anon,
                per_gib_advised_x1000: self.refault_per_gib_x1000,
                calibrated_factor_x1000: self.refault_factor_permille,
                health: refault_health.to_string(),
            },
            advised: AdvisedSnapshot {
                cold_bytes_total: self.cold_bytes_total,
                pageout_bytes_total: self.pageout_bytes_total,
                cold_bytes_5m: cold_5m,
                pageout_bytes_5m: pageout_5m,
                est_net_saved_kb_5m: est_net_5m,
            },
            helper: HelperSnapshot {
                connected: self.helper_connected,
                hw_boost: self.hardware_applied,
                pp_profile,
                watermark_scale_factor: watermark,
                dma_latency_us: if self.hardware_applied {
                    self.cfg.dma_latency_us
                } else {
                    -1
                },
                calls_ok: self.helper_calls_ok,
                calls_err: self.helper_calls_err,
                last_error: self.helper_last_error.clone(),
            },
            thermal: ThermalSnapshot {
                gpu_edge_c_x10: (gpu_edge * 10.0).round() as i32,
                gpu_junc_c_x10: (gpu_junc * 10.0).round() as i32,
                cpu_temp_c_x10: (cpu_temp * 10.0).round() as i32,
                throttled: self.thermal_throttled,
            },
            net: NetSnapshot {
                enabled: self.cfg.enable_network_guard,
                connected: self.net_guard_connected,
                applied: self.net_guard_applied,
                degraded: self.net_guard_degraded || self.net_guard_scopes_skipped > 0,
                interface: self.net_guard_interface.clone(),
                priority: self.net_guard_priority,
                wifi_latency: self.net_guard_wifi_latency,
                rps_mask: format!("{:x}", self.net_guard_rps_mask),
                bufferbloat_guard: self.net_guard_bufferbloat_guard,
                scopes: self.net_guard_scopes,
                calls_ok: self.net_guard_calls_ok,
                calls_err: self.net_guard_calls_err,
                last_error: self.net_guard_last_error.clone(),
            },
            learned_profiles: self.profiles.len(),
            scopes,
            last_action: self.last_action.clone(),
        }
    }
}

impl Drop for PolicyEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn due(last: Option<u64>, now_ms: u64, interval_ms: u64) -> bool {
    last.is_none_or(|value| now_ms.saturating_sub(value) >= interval_ms)
}

fn home_dir() -> Option<PathBuf> {
    crate::clean::validated_home_dir(std::env::var_os("HOME"))
}

fn ready_room_budget_bytes(avail_mb: u64, pageout_mb: u64, pregame_mb: u64) -> u64 {
    if avail_mb < pageout_mb {
        // Memory is already scarce: page cache warmup would fight reclaim.
        0
    } else if avail_mb < pregame_mb {
        16 * MIB
    } else {
        64 * MIB
    }
}

fn collect_shader_candidates(
    home: &Path,
    scan_limit: usize,
    candidate_limit: usize,
) -> Vec<(Option<std::time::SystemTime>, PathBuf)> {
    let mut scanned = 0usize;
    let mut candidates = Vec::new();
    for rel in [
        ".cache/mesa_shader_cache",
        ".cache/mesa_shader_cache_sf",
        ".cache/radv_builtin_shaders",
        ".cache/nvidia/GLCache",
    ] {
        if scanned >= scan_limit || candidates.len() >= candidate_limit {
            break;
        }
        let dir = home.join(rel);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        // One global scan/candidate budget across all roots; descend one
        // shard level for Mesa's 00..ff buckets, newest first afterwards.
        let mut root_candidates = 0usize;
        'entries: for entry in rd {
            if scanned >= scan_limit
                || candidates.len() >= candidate_limit
                || root_candidates >= 256
            {
                break;
            }
            scanned += 1;
            let Ok(entry) = entry else { continue };
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_file() {
                let modified = entry.metadata().and_then(|m| m.modified()).ok();
                candidates.push((modified, entry.path()));
                root_candidates += 1;
            } else if ft.is_dir() {
                let Ok(sub) = fs::read_dir(entry.path()) else {
                    continue;
                };
                for sub_entry in sub {
                    if scanned >= scan_limit
                        || candidates.len() >= candidate_limit
                        || root_candidates >= 256
                    {
                        break 'entries;
                    }
                    scanned += 1;
                    let Ok(sub_entry) = sub_entry else { continue };
                    if sub_entry.file_type().is_ok_and(|k| k.is_file()) {
                        let modified = sub_entry.metadata().and_then(|m| m.modified()).ok();
                        candidates.push((modified, sub_entry.path()));
                        root_candidates += 1;
                    }
                }
            }
        }
    }
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.0));
    candidates
}

fn warm_shader_caches(mut budget_bytes: u64) -> u64 {
    let Some(home) = home_dir() else {
        return 0;
    };
    let mut warmed = 0u64;
    for (_, p) in collect_shader_candidates(&home, 4_096, 512)
        .into_iter()
        .take(64)
    {
        if budget_bytes == 0 {
            break;
        }
        let got = fadvise_willneed_path(&p, budget_bytes.min(8 * MIB));
        warmed = warmed.saturating_add(got);
        budget_bytes = budget_bytes.saturating_sub(got);
    }
    warmed
}

fn clean_crashpad_dirs(
    home: &Path,
    max_age_sec: u64,
    dry_run: bool,
    budget: &mut CleanBudget,
) -> CleanStats {
    let mut stats = CleanStats::default();
    let config = home.join(".config");
    let Ok(entries) = fs::read_dir(config) else {
        return stats;
    };
    for entry in entries {
        if !budget.take_scan_entry() {
            stats.truncated = true;
            break;
        }
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        for leaf in ["reports", "completed"] {
            let crashpad = path.join("Crashpad").join(leaf);
            let Ok(meta) = fs::symlink_metadata(&crashpad) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let mut slice = budget.slice(25_000, 5_000);
            if let Ok(s) = clean_dir_safe_budgeted(&crashpad, max_age_sec, dry_run, &mut slice) {
                stats.absorb(s);
            }
            budget.merge_slice(slice);
        }
    }
    stats
}

fn clean_named_caches(
    dir: &Path,
    depth: usize,
    max_age_sec: u64,
    dry_run: bool,
    budget: &mut CleanBudget,
) -> CleanStats {
    let mut stats = CleanStats::default();
    const CACHE_NAMES: [&str; 6] = [
        "Cache",
        "Code Cache",
        "GPUCache",
        "DawnWebGPUCache",
        "DawnGraphiteCache",
        "GPUPersistentCache",
    ];
    if depth > 4 {
        stats.truncated = true;
        budget.mark_truncated();
        return stats;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return stats;
    };
    for entry in entries {
        if !budget.take_scan_entry() {
            stats.truncated = true;
            break;
        }
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if CACHE_NAMES.iter().any(|cache| name == *cache) {
            let mut slice = budget.slice(25_000, 5_000);
            if let Ok(s) = clean_dir_safe_budgeted(&path, max_age_sec, dry_run, &mut slice) {
                stats.absorb(s);
            }
            budget.merge_slice(slice);
        } else {
            stats.absorb(clean_named_caches(
                &path,
                depth + 1,
                max_age_sec,
                dry_run,
                budget,
            ));
        }
    }
    stats
}

fn eq_ascii(value: &str, expected: &str) -> bool {
    value.eq_ignore_ascii_case(expected)
}

fn contains_ascii(value: &str, needle: &str) -> bool {
    needle.is_empty()
        || value
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

fn starts_ascii(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn ends_ascii(value: &str, suffix: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= suffix.len()
        && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn eq_any_ascii(value: &str, expected: &[&str]) -> bool {
    expected.iter().any(|item| eq_ascii(value, item))
}

fn contains_any_ascii(value: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| contains_ascii(value, needle))
}

fn is_game_process(proc_entry: &ProcEntry) -> bool {
    let comm = &proc_entry.comm;
    let exe = &proc_entry.exe;
    let cmdline = &proc_entry.cmdline;
    let cgroup = &proc_entry.cgroup;
    if contains_ascii(comm, "steamwebhelper")
        || contains_ascii(exe, "steamwebhelper")
        || eq_ascii(comm, "gamemoded")
    {
        return false;
    }
    let steam_wrapper = eq_ascii(comm, "steam")
        || ends_ascii(exe, "/steam")
        || starts_ascii(comm, "srt-")
        || eq_ascii(comm, "pv-adverb")
        || (eq_ascii(comm, "bash") && contains_ascii(cmdline, "steam.sh"));
    let game_payload = contains_ascii(cmdline, "wine")
        || contains_ascii(cmdline, "proton")
        || contains_ascii(cmdline, ".exe")
        || contains_ascii(exe, "wine")
        || contains_ascii(exe, "proton")
        || ends_ascii(exe, ".exe");
    if steam_wrapper && !game_payload {
        return false;
    }
    const GAME_COMMS: [&str; 6] = [
        "gamescope",
        "reaper",
        "mangohud",
        "lutris",
        "heroic",
        "retroarch",
    ];
    if GAME_COMMS.iter().any(|name| contains_ascii(comm, name)) {
        return true;
    }
    if eq_ascii(comm, "sober") || contains_ascii(exe, "sober") {
        return true;
    }
    if game_payload {
        return true;
    }
    const GAME_CGROUPS: [&str; 4] = [
        "steam_app_",
        "org.vinegarhq.sober",
        "net.lutris",
        "com.heroicgameslauncher",
    ];
    GAME_CGROUPS.iter().any(|name| contains_ascii(cgroup, name))
}

fn is_gpu_gaming_load(metrics: &SystemMetrics) -> bool {
    metrics.gpus.iter().any(|gpu| {
        gpu.gpu_busy_pct >= 55
            && (gpu.power_w >= 55.0 || gpu.vram_used_b >= 2 * GIB || gpu.power_cap_w <= 0.0)
    })
}

fn is_protected_process(proc_entry: &ProcEntry) -> bool {
    let comm = &proc_entry.comm;
    const PROTECTED: [&str; 32] = [
        "cinnamon",
        "muffin",
        "marco",
        "xfwm4",
        "niri",
        "wayfire",
        "river",
        "labwc",
        "hyprland",
        "sway",
        "kwin_wayland",
        "mutter",
        "gnome-shell",
        "plasmashell",
        "xorg",
        "pipewire",
        "wireplumber",
        "systemd",
        "dbus-daemon",
        "networkmanager",
        "wpa_supplicant",
        "polkitd",
        "upowerd",
        "accounts-daemon",
        "gdm",
        "sddm",
        "lightdm",
        "pulseaudio",
        "xdg-desktop-portal",
        "gnome-session",
        "cinnamon-session",
        "kwin_x11",
    ];
    eq_any_ascii(comm, &PROTECTED) || starts_ascii(comm, "systemd-") || starts_ascii(comm, "xdg-")
}

fn is_indexer_process(proc_entry: &ProcEntry) -> bool {
    let comm = &proc_entry.comm;
    starts_ascii(comm, "tracker-miner")
        || starts_ascii(comm, "tracker-extract")
        || starts_ascii(comm, "localsearch")
        || starts_ascii(comm, "gvfsd-")
        || eq_ascii(comm, "gvfsd")
        || eq_any_ascii(
            comm,
            &[
                "baloo_file",
                "baloo_file_extr",
                "recollindex",
                "packagekitd",
                "fwupd",
                "snapd",
                "gnome-software",
            ],
        )
}

fn is_deferrable_process(proc_entry: &ProcEntry, cfg: &Config) -> bool {
    if whitelist_matches(proc_entry, &cfg.protect_whitelist)
        || whitelist_matches(proc_entry, &cfg.game_whitelist)
        || is_protected_process(proc_entry)
        || is_game_process(proc_entry)
    {
        return false;
    }
    // Process identity only: a cgroup-name match would make every
    // process in a mixed scope look deferrable and break unanimity.
    if whitelist_matches_process(proc_entry, &cfg.deferrable_whitelist) {
        return true;
    }
    let comm = &proc_entry.comm;
    starts_ascii(comm, "tracker-miner")
        || starts_ascii(comm, "tracker-extract")
        || starts_ascii(comm, "localsearch")
        || eq_any_ascii(
            comm,
            &[
                "aria2c",
                "baloo_file",
                "borg",
                "borgmatic",
                "duplicacy",
                "duplicati",
                "drivefs",
                "filen",
                "insync",
                "kopia",
                "mega-sync",
                "megasync",
                "nextcloud",
                "onedrive",
                "onedrive-d",
                "owncloud",
                "proton-drive",
                "qbittorrent",
                "rclone",
                "restic",
                "rsync",
                "seafile-daemon",
                "syncthing",
                "transmission-da",
                "transmission-daemon",
                "tresorit",
                "youtube-dl",
                "yt-dlp",
            ],
        )
        || starts_ascii(comm, "dropbox")
        || starts_ascii(comm, "google-drive")
        || starts_ascii(comm, "pcloud")
}

#[cfg(test)]
fn classify_role(proc_entry: &ProcEntry) -> Role {
    if is_protected_process(proc_entry) {
        Role::Protected
    } else if is_game_process(proc_entry) {
        Role::Game
    } else if is_indexer_process(proc_entry) {
        Role::Indexer
    } else {
        Role::Background
    }
}

fn whitelist_matches(proc_entry: &ProcEntry, list: &[String]) -> bool {
    whitelist_matches_inner(proc_entry, list, true)
}

fn whitelist_matches_process(proc_entry: &ProcEntry, list: &[String]) -> bool {
    whitelist_matches_inner(proc_entry, list, false)
}

fn whitelist_matches_inner(proc_entry: &ProcEntry, list: &[String], include_cgroup: bool) -> bool {
    if list.is_empty() {
        return false;
    }
    let haystacks = [
        proc_entry.comm.as_str(),
        proc_entry.exe.as_str(),
        proc_entry.cmdline.as_str(),
        if include_cgroup {
            proc_entry.cgroup.as_str()
        } else {
            ""
        },
    ];
    list.iter().any(|entry| {
        let needle = entry.trim();
        needle.len() >= 2
            && haystacks
                .iter()
                .any(|haystack| contains_ascii(haystack, needle))
    })
}

/// One tier step per sustained signal. `signal` is 1 for hot IO PSI,
/// -1 for clean, 0 for the hysteresis band between them.
fn io_governor_tier_step(
    tier: u8,
    signal: i8,
    now_ms: u64,
    hot_since_ms: &mut Option<u64>,
    cool_since_ms: &mut Option<u64>,
    last_change_ms: &mut u64,
    max_tier: u8,
) -> u8 {
    match signal {
        1 => {
            *cool_since_ms = None;
            if tier < max_tier {
                let since = *hot_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= IO_GOVERNOR_ESCALATE_MS
                    && now_ms.saturating_sub(*last_change_ms) >= IO_GOVERNOR_ESCALATE_MS
                {
                    *hot_since_ms = None;
                    *last_change_ms = now_ms;
                    return tier + 1;
                }
            }
        }
        -1 => {
            *hot_since_ms = None;
            if tier > 0 {
                let since = *cool_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= IO_GOVERNOR_DEESCALATE_MS {
                    *cool_since_ms = None;
                    *last_change_ms = now_ms;
                    return tier - 1;
                }
            }
        }
        _ => {
            *hot_since_ms = None;
            *cool_since_ms = None;
        }
    }
    tier
}

/// Graduated freeze duty cycle: at most 30 s frozen, at least 5 s
/// thawed, with a stable per-scope phase so scopes do not all thaw
/// in the same tick.
fn deferrable_freeze_due(cgroup: &str, now_ms: u64) -> bool {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in cgroup.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let offset = hash % IO_FREEZE_MAX_MS;
    (now_ms.saturating_add(offset) % (IO_FREEZE_MAX_MS + IO_THAW_MIN_MS)) < IO_FREEZE_MAX_MS
}

fn io_devices_hash(devices: &[String]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for device in devices {
        for byte in device.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn classify_role_cfg(proc_entry: &ProcEntry, cfg: &Config) -> Role {
    if whitelist_matches(proc_entry, &cfg.protect_whitelist) || is_protected_process(proc_entry) {
        Role::Protected
    } else if whitelist_matches(proc_entry, &cfg.game_whitelist) || is_game_process(proc_entry) {
        Role::Game
    } else if is_indexer_process(proc_entry) {
        Role::Indexer
    } else {
        Role::Background
    }
}

fn scope_delta(prev: &ScopeCounters, cur: &ScopeCounters, dt_ms: u64) -> Option<ScopeDelta> {
    let monotonic = [
        (prev.cpu_psi_some_us, cur.cpu_psi_some_us),
        (prev.cpu_psi_full_us, cur.cpu_psi_full_us),
        (prev.memory_psi_some_us, cur.memory_psi_some_us),
        (prev.memory_psi_full_us, cur.memory_psi_full_us),
        (prev.io_psi_some_us, cur.io_psi_some_us),
        (prev.io_psi_full_us, cur.io_psi_full_us),
        (prev.cpu_usage_us, cur.cpu_usage_us),
        (prev.cpu_throttled_us, cur.cpu_throttled_us),
        (prev.cpu_nr_throttled, cur.cpu_nr_throttled),
        (prev.memory_high_events, cur.memory_high_events),
        (prev.memory_max_events, cur.memory_max_events),
        (prev.memory_oom_events, cur.memory_oom_events),
        (prev.io_read_bytes, cur.io_read_bytes),
        (prev.io_write_bytes, cur.io_write_bytes),
        (prev.io_read_ops, cur.io_read_ops),
        (prev.io_write_ops, cur.io_write_ops),
    ];
    if dt_ms == 0 || monotonic.iter().any(|(old, new)| new < old) {
        return None;
    }
    Some(ScopeDelta {
        dt_ms,
        cpu_usage_us: cur.cpu_usage_us - prev.cpu_usage_us,
        cpu_throttled_us: cur.cpu_throttled_us - prev.cpu_throttled_us,
        memory_current_bytes: cur.memory_current_bytes,
        memory_growth_bytes: cur
            .memory_current_bytes
            .saturating_sub(prev.memory_current_bytes),
        memory_high_events: cur.memory_high_events - prev.memory_high_events,
        io_read_bytes: cur.io_read_bytes - prev.io_read_bytes,
        io_write_bytes: cur.io_write_bytes - prev.io_write_bytes,
        io_ops: (cur.io_read_ops - prev.io_read_ops)
            .saturating_add(cur.io_write_ops - prev.io_write_ops),
    })
}

fn culprit_score(delta: &ScopeDelta, cause_idx: usize) -> Option<u128> {
    if delta.dt_ms == 0 {
        return None;
    }
    let rate = |value: u64| value as u128 * 1_000 / delta.dt_ms as u128;
    match cause_idx {
        0 => {
            let usage = rate(delta.cpu_usage_us);
            if usage < 150_000 {
                return None;
            }
            let score = if rate(delta.cpu_throttled_us) * 2 > usage {
                usage / 4
            } else {
                usage
            };
            Some(score.max(1))
        }
        1 => {
            let current = delta.memory_current_bytes as u128;
            if current < 256 * MIB as u128 {
                return None;
            }
            if rate(delta.memory_growth_bytes) < 8 * MIB as u128
                && delta.memory_high_events == 0
                && current < GIB as u128
            {
                return None;
            }
            let mut score = current
                + delta.memory_growth_bytes as u128 * 4
                + delta.memory_high_events as u128 * 128 * MIB as u128;
            if rate(delta.cpu_usage_us) > 500_000 {
                score /= 4;
            }
            Some(score.max(1))
        }
        4 => {
            let score = rate(delta.io_read_bytes)
                + rate(delta.io_write_bytes) * 2
                + rate(delta.io_ops) * 16 * 1024;
            (score >= 4 * MIB as u128).then_some(score)
        }
        _ => None,
    }
}

fn sustained_active_background(delta: &ScopeDelta, was_active: bool) -> bool {
    if delta.dt_ms < 5_000 {
        return false;
    }
    let cpu_rate = delta.cpu_usage_us.saturating_mul(1_000) / delta.dt_ms;
    if cpu_rate > 2_000_000 {
        return false;
    }
    let io_rate = delta
        .io_read_bytes
        .saturating_add(delta.io_write_bytes)
        .saturating_mul(1_000)
        / delta.dt_ms;
    // Entry thresholds are unchanged. Once a scope is recognized as
    // sustained-active, lower exit thresholds keep its profile from
    // flapping when activity hovers around the entry boundary.
    let (cpu_threshold, mixed_cpu_threshold, io_threshold) = if was_active {
        (100_000, 35_000, MIB / 2)
    } else {
        (150_000, 50_000, MIB)
    };
    cpu_rate >= cpu_threshold
        || (cpu_rate >= mixed_cpu_threshold
            && (io_rate >= io_threshold || delta.memory_high_events > 0))
}

fn background_profile(profile: Aggressiveness, all_deferrable: bool) -> Aggressiveness {
    // Sustained activity is not a safe proxy for visibility: an idle
    // window on the second monitor still has to answer alt-tab at once,
    // and its counters only look active after the user already waited.
    // Ordinary Background therefore always keeps the balanced dose,
    // while unanimously deferrable work gets the configured profile.
    if all_deferrable {
        profile
    } else {
        Aggressiveness::Balanced
    }
}

fn stutter_weight_dose(current: u32, cap: u32, floor: u32) -> Option<u32> {
    let dose = cap.min(current / 2);
    (dose > 0 && dose < current && dose >= floor).then_some(dose)
}

fn select_culprit_scope(
    active_roles: &[(String, Role)],
    deltas: &HashMap<String, ScopeDelta>,
    fg_scopes: &HashSet<&str>,
    fg_app_key: &str,
    cause_idx: usize,
) -> Option<String> {
    active_roles
        .iter()
        .filter(|(cgroup, role)| {
            *role == Role::Background
                && !fg_scopes.contains(cgroup.as_str())
                && normalize_app_key(cgroup) != fg_app_key
        })
        .filter_map(|(cgroup, _)| {
            deltas
                .get(cgroup)
                .and_then(|delta| culprit_score(delta, cause_idx))
                .map(|score| (cgroup, score))
        })
        .max_by_key(|(_, score)| *score)
        .map(|(cgroup, _)| cgroup.clone())
}

fn is_build_load(procs: &[ProcEntry]) -> bool {
    const BUILD_COMMS: [&str; 16] = [
        "cargo", "rustc", "cc1", "cc1plus", "clang", "clang++", "gcc", "g++", "ld", "ld.lld",
        "mold", "ninja", "make", "cmake", "go", "javac",
    ];
    let count = procs
        .iter()
        .filter(|proc_entry| eq_any_ascii(&proc_entry.comm, &BUILD_COMMS))
        .count();
    count >= 2
}

fn is_browser(comm: &str) -> bool {
    contains_any_ascii(
        comm,
        &[
            "helium", "waterfox", "firefox", "chromium", "chrome", "brave", "vivaldi", "opera",
            "zen",
        ],
    )
}

fn is_electron_or_chat(comm: &str) -> bool {
    contains_any_ascii(
        comm,
        &[
            "discord",
            "steamwebhelper",
            "antigravity",
            "slack",
            "telegram",
            "signal",
            "electron",
        ],
    )
}

fn is_bloated_background(comm: &str) -> bool {
    contains_any_ascii(
        comm,
        &[
            "helium",
            "waterfox",
            "discord",
            "steamwebhelper",
            "antigravity",
        ],
    )
}

#[cfg(test)]
fn desired_oom_score_adj(candidate: &Candidate<'_>) -> Option<i32> {
    desired_oom_score_adj_values(
        candidate.role,
        candidate.idle_ms,
        candidate.comm,
        candidate.resident_pss_kb,
    )
}

fn desired_oom_score_adj_values(
    role: Role,
    idle_ms: u64,
    comm: &str,
    resident_pss_kb: u64,
) -> Option<i32> {
    if role == Role::Indexer {
        return Some(800);
    }
    if role != Role::Background || idle_ms < 120_000 {
        return None;
    }
    if is_browser(comm) && resident_pss_kb > 700 * 1024 {
        Some(600)
    } else if is_electron_or_chat(comm) && resident_pss_kb > 400 * 1024 {
        Some(400)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> Config {
        Config {
            active_poll_ms: 500,
            idle_poll_ms: 2_000,
            helper_timeout_ms: 1_000,
            madv_batch_mb: 128,
            madv_pregame_mb: 256,
            madv_max_mb: 1_024,
            zram_min_waste_mb: 512,
            min_rss_kb: 10_000_000,
            clean_max_age_days: 7,
            psi_memory_some10_threshold: 10.0,
            low_mem_cold_mb: 4_096,
            low_mem_pageout_mb: 2_048,
            pregame_flush_avail_mb: 8_192,
            enable_madv_cold: true,
            enable_madv_pageout: true,
            enable_notify: false,
            dry_run: true,
            ..Config::default()
        }
    }

    // Network Guard desired-state machine. These cover the fail-closed
    // rules the audit demanded: no guard outside Gaming, no guard in
    // dry-run, no guard without carrier, only deferrable background
    // scopes are marked, and the reported priority flag mirrors config
    // instead of silently implying bufferbloat shaping.
    fn net_cfg() -> Config {
        Config {
            enable_network_guard: true,
            dry_run: false,
            net_priority: true,
            net_wifi_latency: true,
            net_rps_steering: true,
            net_bufferbloat_guard: false,
            net_up_mbps: 0,
            net_down_mbps: 0,
            ..test_cfg()
        }
    }

    fn net_metrics() -> SystemMetrics {
        let mut metrics = SystemMetrics::default();
        metrics.net.present = true;
        metrics.net.carrier = true;
        metrics.net.interface = "enp9s0".to_string();
        metrics.net.ifindex = 2;
        metrics.net.rx_queues = 1;
        metrics.net.wireless = false;
        metrics
    }

    fn gaming_engine() -> PolicyEngine {
        let mut engine = PolicyEngine::new(net_cfg());
        engine.mode = Mode::Gaming;
        engine
    }

    fn sample_net_guard_desired() -> NetGuardDesired {
        let desired = NetGuardDesired {
            interface: "enp9s0".to_string(),
            ifindex: 2,
            priority: true,
            wifi_latency: false,
            rps_mask: 0x00ff,
            bufferbloat_guard: false,
            up_mbps: 0,
            down_mbps: 0,
            scopes: vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-bulk.scope".to_string(),
            ],
        };
        assert!(desired.validate(), "sample desired must be valid");
        desired
    }

    #[test]
    fn net_guard_desired_is_fail_closed_outside_gaming_and_without_link() {
        let uid = current_uid();
        let scope =
            format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-bulk.scope");

        let mut engine = gaming_engine();
        engine.active_roles.push((scope.clone(), Role::Background));
        engine.deferrable_scopes.insert(scope.clone());
        let metrics = net_metrics();
        assert!(engine.net_guard_desired(&metrics, &[], &[]).is_some());

        // Desktop mode: nothing to guard.
        let mut desktop = gaming_engine();
        desktop.mode = Mode::Desktop;
        desktop.active_roles.push((scope.clone(), Role::Background));
        desktop.deferrable_scopes.insert(scope.clone());
        assert!(desktop.net_guard_desired(&metrics, &[], &[]).is_none());

        // Dry run must never build a desired state.
        let mut dry = gaming_engine();
        dry.cfg.dry_run = true;
        dry.active_roles.push((scope.clone(), Role::Background));
        dry.deferrable_scopes.insert(scope.clone());
        assert!(dry.net_guard_desired(&metrics, &[], &[]).is_none());

        // No interface or no carrier: no guard.
        let mut no_link = gaming_engine();
        no_link.active_roles.push((scope.clone(), Role::Background));
        no_link.deferrable_scopes.insert(scope.clone());
        let mut absent = net_metrics();
        absent.net.present = false;
        assert!(no_link.net_guard_desired(&absent, &[], &[]).is_none());
        let mut down = net_metrics();
        down.net.carrier = false;
        assert!(no_link.net_guard_desired(&down, &[], &[]).is_none());

        // Feature disabled in config: no guard at all.
        let mut disabled = gaming_engine();
        disabled.cfg.enable_network_guard = false;
        disabled
            .active_roles
            .push((scope.clone(), Role::Background));
        disabled.deferrable_scopes.insert(scope.clone());
        assert!(disabled.net_guard_desired(&metrics, &[], &[]).is_none());
    }

    #[test]
    fn net_guard_marks_only_unanimously_deferrable_background_scopes() {
        let uid = current_uid();
        let prefix = format!("user.slice/user-{uid}.slice/user@{uid}.service/");
        let deferrable = format!("{prefix}app.slice/app-bulk.scope");
        let interactive = format!("{prefix}app.slice/app-browser.scope");
        let game = format!("{prefix}app.slice/app-game.scope");

        let mut engine = gaming_engine();
        engine
            .active_roles
            .push((deferrable.clone(), Role::Background));
        engine
            .active_roles
            .push((interactive.clone(), Role::Background));
        engine.active_roles.push((game.clone(), Role::Game));
        // Only the bulk scope is unanimously deferrable.
        engine.deferrable_scopes.insert(deferrable.clone());

        let metrics = net_metrics();
        let desired = engine
            .net_guard_desired(&metrics, &[], &[])
            .expect("desired");
        assert_eq!(desired.scopes, vec![deferrable.clone()]);
        assert_eq!(desired.interface, "enp9s0");
        assert_eq!(desired.ifindex, 2);
        assert_eq!(engine.net_guard_scopes_skipped, 0);

        // A Game scope is never marked even if it somehow appears in the
        // deferrable set: suppression must never touch the foreground.
        engine.deferrable_scopes.insert(game.clone());
        let desired = engine
            .net_guard_desired(&metrics, &[], &[])
            .expect("desired");
        assert!(!desired.scopes.contains(&game));
    }

    #[test]
    fn net_guard_reports_priority_honestly_and_needs_a_mechanism() {
        let uid = current_uid();
        let scope =
            format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-bulk.scope");

        // priority=false with bufferbloat shaping on: CAKE still applies, but
        // the reported flag must stay false rather than claim priority.
        let mut engine = gaming_engine();
        engine.cfg.net_priority = false;
        engine.cfg.net_bufferbloat_guard = true;
        engine.cfg.net_up_mbps = 100;
        engine.cfg.net_down_mbps = 200;
        engine.cfg.net_rps_steering = false;
        engine.cfg.net_wifi_latency = false;
        engine.active_roles.push((scope.clone(), Role::Background));
        engine.deferrable_scopes.insert(scope.clone());
        let desired = engine
            .net_guard_desired(&net_metrics(), &[], &[])
            .expect("desired");
        assert!(!desired.priority);
        assert!(desired.bufferbloat_guard);
        assert!(desired.scopes.is_empty());

        // Every mechanism off: no desired state to send at all.
        let mut idle = gaming_engine();
        idle.cfg.net_priority = false;
        idle.cfg.net_bufferbloat_guard = false;
        idle.cfg.net_rps_steering = false;
        idle.cfg.net_wifi_latency = false;
        idle.active_roles.push((scope, Role::Background));
        assert!(idle.net_guard_desired(&net_metrics(), &[], &[]).is_none());
    }

    #[test]
    fn net_guard_skips_and_reports_scopes_it_cannot_normalise() {
        let mut engine = gaming_engine();
        // A bare relative scope under app.slice is normalisable; a fabricated
        // one outside the user slice is not and must be counted, not silently
        // applied.
        engine
            .active_roles
            .push(("system.slice/foreign.scope".to_string(), Role::Background));
        engine
            .deferrable_scopes
            .insert("system.slice/foreign.scope".to_string());
        let desired = engine
            .net_guard_desired(&net_metrics(), &[], &[])
            .expect("desired");
        assert!(desired.scopes.is_empty());
        assert_eq!(engine.net_guard_scopes_skipped, 1);
    }

    #[test]
    fn retry_table_backs_off_and_is_shared_by_all_retry_loops() {
        assert_eq!(retry_delay_ms(0), 5_000);
        assert_eq!(retry_delay_ms(1), 5_000);
        assert_eq!(retry_delay_ms(2), 10_000);
        assert_eq!(retry_delay_ms(3), 20_000);
        assert_eq!(retry_delay_ms(4), 40_000);
        // Everything beyond the table saturates at one minute instead of
        // growing forever or panicking on large inputs.
        assert_eq!(retry_delay_ms(5), 60_000);
        assert_eq!(retry_delay_ms(255), 60_000);
    }

    #[test]
    fn net_guard_retry_backoff_doubles_with_a_hard_ceiling() {
        let mut engine = gaming_engine();
        engine.net_guard_retry_attempts = 0;
        assert_eq!(engine.net_guard_schedule_retry(1_000), 5_000);
        assert_eq!(engine.net_guard_backoff_until_ms, 6_000);
        assert_eq!(engine.net_guard_retry_attempts, 1);

        assert_eq!(engine.net_guard_schedule_retry(6_000), 10_000);
        assert_eq!(engine.net_guard_retry_attempts, 2);
        assert_eq!(engine.net_guard_schedule_retry(16_000), 20_000);
        assert_eq!(engine.net_guard_schedule_retry(36_000), 40_000);
        // The ceiling: repeated failures never block the guard for longer
        // than a minute past the last attempt.
        assert_eq!(engine.net_guard_retry_attempts, 4);
        assert_eq!(engine.net_guard_schedule_retry(76_000), 60_000);
        assert_eq!(engine.net_guard_backoff_until_ms, 136_000);
        assert_eq!(engine.net_guard_schedule_retry(136_000), 60_000);
    }

    #[test]
    fn role_priority_orders_protection_over_game_over_background() {
        assert!(Role::Protected.priority() > Role::Game.priority());
        assert!(Role::Game.priority() > Role::Indexer.priority());
        assert!(Role::Indexer.priority() > Role::Background.priority());
        // The cgroup scope role must mirror the internal role exactly;
        // scope labels are what the rest of the daemon sees.
        assert_eq!(Role::Protected.scope(), ScopeRole::Protected);
        assert_eq!(Role::Game.scope(), ScopeRole::Game);
        assert_eq!(Role::Background.scope(), ScopeRole::Background);
        assert_eq!(Role::Indexer.scope(), ScopeRole::Indexer);
    }

    #[test]
    fn workload_phase_labels_cover_every_phase() {
        assert_eq!(WorkloadPhase::Desktop.as_str(), "desktop");
        assert_eq!(WorkloadPhase::Gameplay.as_str(), "gameplay");
        assert_eq!(WorkloadPhase::Loading.as_str(), "loading");
        assert_eq!(WorkloadPhase::ShaderCompile.as_str(), "shader_compile");
        assert_eq!(WorkloadPhase::MenuIdle.as_str(), "menu_idle");
    }

    #[test]
    fn net_guard_never_started_error_leaves_no_intent_to_restore() {
        use std::io::ErrorKind;
        // Reproduces the exact call-site regression: the first apply of a
        // clean guard hits an absent socket. Recording the desired key before
        // deciding would make needs_restore() true on its own and force a
        // restore of objects that were never created.
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::PermissionDenied,
            ErrorKind::ConnectionRefused,
        ] {
            let mut engine = gaming_engine();
            assert!(!engine.net_guard_needs_restore(), "guard starts clean");
            let desired = sample_net_guard_desired();
            let key = desired.canonical_key();
            engine.note_net_guard_transport_error(kind, &desired, key, 1_000);
            assert!(
                !engine.net_guard_applied,
                "{kind:?}: a transport failure before any send must not report applied"
            );
            assert!(
                !engine.net_guard_unknown,
                "{kind:?}: a transport failure before any send must not report unknown"
            );
            assert!(
                !engine.net_guard_needs_restore(),
                "{kind:?}: nothing was created, so nothing must be scheduled for restore"
            );
            assert!(
                engine.net_guard_key.is_empty(),
                "{kind:?}: no intent recorded"
            );
            assert!(
                !engine.net_guard_degraded,
                "{kind:?}: clean failure is not degraded"
            );
        }
    }

    #[test]
    fn net_guard_timeout_after_mutation_still_holds_the_intent() {
        use std::io::ErrorKind;
        // A timeout may have happened after the helper already mutated: the
        // intent must be recorded and the guard must stay restorable.
        let mut engine = gaming_engine();
        let desired = sample_net_guard_desired();
        let key = desired.canonical_key();
        engine.note_net_guard_transport_error(ErrorKind::TimedOut, &desired, key.clone(), 1_000);
        assert!(engine.net_guard_applied);
        assert!(engine.net_guard_unknown);
        assert!(engine.net_guard_needs_restore());
        assert_eq!(engine.net_guard_key, key);
        assert!(engine.net_guard_degraded);
    }

    #[test]
    fn net_guard_error_classes_split_before_and_after_mutation() {
        use std::io::ErrorKind;
        // Nothing was sent yet: the guard must not claim applied/unknown.
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::PermissionDenied,
            ErrorKind::ConnectionRefused,
        ] {
            assert!(net_guard_error_never_started(kind, false), "{kind:?}");
            // Same error while a previous mutation is still held must stay
            // unknown, because the helper may still own the objects.
            assert!(!net_guard_error_never_started(kind, true), "{kind:?}");
        }
        // Timeouts, resets and broken pipes after sending always count as
        // possibly applied.
        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
            ErrorKind::WouldBlock,
            ErrorKind::Other,
        ] {
            assert!(!net_guard_error_never_started(kind, false), "{kind:?}");
        }
    }

    #[test]
    fn helper_backoff_never_blocks_hw_restore() {
        let madv = HelperRequest::new(HelperCmd::MadvCold);
        assert!(helper_backoff_blocks(&madv, 100, 200));
        assert!(!helper_backoff_blocks(&madv, 200, 200));

        let restore = HelperRequest::new(HelperCmd::SetGamingHw);
        assert!(!helper_backoff_blocks(&restore, 100, 200));

        let mut active = HelperRequest::new(HelperCmd::SetGamingHw);
        active.flags = HW_FLAG_ACTIVE;
        active.watermark_scale = 50;
        assert!(helper_backoff_blocks(&active, 100, 200));
    }

    #[test]
    fn probe_helper_respects_dry_run_without_side_effects() {
        let mut engine = PolicyEngine::new(test_cfg());
        engine.helper_connected = true;
        engine.probe_helper();
        assert!(!engine.helper_connected);
        assert_eq!(engine.helper_calls_ok, 0);
        assert_eq!(engine.helper_calls_err, 0);
        assert_eq!(engine.helper_backoff_until_ms, 0);
        assert!(engine.last_action.is_none());
    }

    fn metrics(avail_mb: u64) -> SystemMetrics {
        let mut metrics = SystemMetrics::default();
        metrics.mem.total_kb = 32 * 1024 * 1024;
        metrics.mem.avail_kb = avail_mb * 1024;
        metrics.io_weight_effective = true;
        metrics
    }

    fn proc_entry(pid: i32, comm: &str, cgroup: &str, rss_kb: u64) -> ProcEntry {
        ProcEntry {
            pid,
            ppid: 1,
            uid: 1000,
            starttime: pid as u64 + 10_000,
            comm: comm.to_owned(),
            exe: format!("/usr/bin/{comm}"),
            cmdline: comm.to_owned(),
            cgroup: cgroup.to_owned(),
            state: 'S',
            rss_kb,
            pss_kb: rss_kb,
            pss_anon_kb: rss_kb,
            pss_file_kb: 0,
            pss_shmem_kb: 0,
            swap_pss_kb: 0,
            read_bytes: 0,
            write_bytes: 0,
            utime_ticks: 100,
            stime_ticks: 0,
            ctxt_switches: 0,
            majflt: 0,
            num_threads: 1,
            oom_score_adj: 0,
            enriched: true,
        }
    }

    #[test]
    fn deferrable_classification_vetoes_and_process_only_whitelist() {
        let cfg = test_cfg();
        let rsync = proc_entry(201, "rsync", "app-rsync.scope", 100_000);
        assert!(is_deferrable_process(&rsync, &cfg));
        let gvfsd = proc_entry(202, "gvfsd", "app-gvfsd.scope", 100_000);
        assert!(!is_deferrable_process(&gvfsd, &cfg));
        // A cgroup-name whitelist hit must not make an unrelated process
        // in the same scope deferrable.
        let mut cfg = test_cfg();
        cfg.deferrable_whitelist = vec!["rsync".to_string()];
        let worker = proc_entry(203, "worker", "app-rsync.scope", 100_000);
        assert!(!is_deferrable_process(&worker, &cfg));
        cfg.deferrable_whitelist = vec!["worker".to_string()];
        assert!(is_deferrable_process(&worker, &cfg));
        cfg.protect_whitelist = vec!["worker".to_string()];
        assert!(!is_deferrable_process(&worker, &cfg));
    }

    #[test]
    fn io_governor_tier_hysteresis() {
        let mut hot = None;
        let mut cool = None;
        let mut changed = 0;
        // A single hot tick is a spike, not a tier.
        assert_eq!(
            io_governor_tier_step(0, 1, 10_000, &mut hot, &mut cool, &mut changed, 3),
            0
        );
        assert_eq!(
            io_governor_tier_step(0, 1, 12_000, &mut hot, &mut cool, &mut changed, 3),
            1
        );
        // Hysteresis band holds the tier and resets both anchors.
        assert_eq!(
            io_governor_tier_step(1, 0, 13_000, &mut hot, &mut cool, &mut changed, 3),
            1
        );
        assert_eq!(
            io_governor_tier_step(1, -1, 14_000, &mut hot, &mut cool, &mut changed, 3),
            1
        );
        assert_eq!(
            io_governor_tier_step(1, -1, 23_999, &mut hot, &mut cool, &mut changed, 3),
            1
        );
        assert_eq!(
            io_governor_tier_step(1, -1, 24_000, &mut hot, &mut cool, &mut changed, 3),
            0
        );
    }

    #[test]
    fn deferrable_freeze_duty_cycle_bounds() {
        let scope = "app.slice/app-rsync.scope";
        let mut frozen_seconds = 0;
        let mut longest_run = 0;
        let mut run = 0;
        for second in 0..70 {
            if deferrable_freeze_due(scope, second * 1_000) {
                frozen_seconds += 1;
                run += 1;
                longest_run = longest_run.max(run);
            } else {
                run = 0;
            }
        }
        assert!((55..=62).contains(&frozen_seconds));
        assert!(longest_run <= 30);
    }

    fn write_io_scope(root: &Path, rel: &str) {
        let scope = root.join(rel);
        fs::create_dir_all(&scope).unwrap();
        for (name, value) in [
            ("cpu.uclamp.min", "0.00"),
            ("cpu.uclamp.max", "max"),
            ("cpu.weight", "100"),
            ("io.weight", "default 100"),
            ("cpu.idle", "0"),
            ("memory.low", "0"),
            ("memory.high", "max"),
            ("cgroup.freeze", "0"),
            ("cgroup.events", "populated 1\nfrozen 0\n"),
        ] {
            fs::write(scope.join(name), value).unwrap();
        }
        fs::write(
            scope.join("io.stat"),
            "259:0 rbytes=100 wbytes=200 rios=3 wios=4\n",
        )
        .unwrap();
        fs::write(scope.join("io.latency"), "").unwrap();
        fs::write(scope.join("io.max"), "").unwrap();
    }

    #[test]
    fn mixed_indexer_scope_is_not_base_frozen() {
        let root = std::env::temp_dir().join(format!("syszen-policy-mixed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for rel in [
            "app.slice/mixed.scope",
            "app.slice/pure.scope",
            "app.slice/deferrable.scope",
        ] {
            write_io_scope(&root, rel);
        }
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        cfg.enable_cgroup_freeze = true;
        cfg.aggressiveness = Aggressiveness::Aggressive;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        engine.mode = Mode::Gaming;
        let procs = vec![
            proc_entry(301, "gvfsd", "app.slice/mixed.scope", 100_000),
            proc_entry(302, "customapp", "app.slice/mixed.scope", 100_000),
            proc_entry(303, "gvfsd", "app.slice/pure.scope", 100_000),
            proc_entry(304, "baloo_file", "app.slice/deferrable.scope", 100_000),
            proc_entry(305, "rsync", "app.slice/deferrable.scope", 100_000),
        ];
        let roles: Vec<Role> = procs.iter().map(|p| engine.role_for(p)).collect();
        engine.apply_roles(10_000, &metrics(16_384), &procs, &roles, true);
        let freeze = |rel: &str| fs::read_to_string(root.join(rel).join("cgroup.freeze")).unwrap();
        // Mixed Indexer+Background: no base freeze, aggressive weights stay.
        assert_eq!(freeze("app.slice/mixed.scope"), "0");
        assert_eq!(
            fs::read_to_string(root.join("app.slice/mixed.scope/cpu.weight")).unwrap(),
            "5"
        );
        assert_eq!(
            fs::read_to_string(root.join("app.slice/mixed.scope/io.weight")).unwrap(),
            "5"
        );
        assert!(!engine.deferrable_scopes.contains("app.slice/mixed.scope"));
        // Pure non-deferrable Indexer keeps base freeze.
        assert_eq!(freeze("app.slice/pure.scope"), "1");
        // All-deferrable mixed scope uses the governor duty cycle instead.
        assert_eq!(freeze("app.slice/deferrable.scope"), "0");
        assert!(engine
            .deferrable_scopes
            .contains("app.slice/deferrable.scope"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn stutter_expiry_and_blanket_clear_reconcile_per_field() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("syszen-policy-reconcile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        write_io_scope(&root, "app.slice/bg.scope");
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        let scope = "app.slice/bg.scope";
        engine
            .cgroup_mgr
            .set_cpu_weight(scope, ClampSource::Stutter, Some(2))
            .unwrap();
        engine
            .cgroup_mgr
            .set_io_weight(scope, ClampSource::Stutter, Some(3))
            .unwrap();
        engine.set_stutter_expiry(scope, true, 10_000);
        engine.set_stutter_expiry(scope, false, 20_000);
        // CPU deadline removes only the CPU clamp; IO clamp and expiry stay.
        engine.expire_stutter_clamps(10_000);
        assert_eq!(
            fs::read_to_string(root.join(scope).join("cpu.weight")).unwrap(),
            "100"
        );
        assert_eq!(
            fs::read_to_string(root.join(scope).join("io.weight")).unwrap(),
            "3"
        );
        let fields = engine.stutter_clamp_expiry[scope];
        assert!(fields[0].is_none() && fields[1].is_some());
        // Blanket clear with a failing CPU field keeps only its retry.
        engine
            .cgroup_mgr
            .set_cpu_weight(scope, ClampSource::Stutter, Some(2))
            .unwrap();
        engine.set_stutter_expiry(scope, true, 30_000);
        fs::set_permissions(
            root.join(scope).join("cpu.weight"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        engine.clear_all_stutter_clamps(25_000);
        assert_eq!(
            fs::read_to_string(root.join(scope).join("cpu.weight")).unwrap(),
            "2"
        );
        assert_eq!(
            fs::read_to_string(root.join(scope).join("io.weight")).unwrap(),
            "default 100"
        );
        let fields = engine.stutter_clamp_expiry[scope];
        assert_eq!(fields[0].map(|expiry| expiry.deadline_ms), Some(30_000));
        assert_eq!(fields[0].map(|expiry| expiry.attempts), Some(1));
        assert!(fields[1].is_none());
        // Clearing an already-cleared field must not recreate a retry.
        assert!(engine.clear_stutter_field(scope, false, 26_000));
        assert!(engine.stutter_clamp_expiry[scope][1].is_none());
        fs::set_permissions(
            root.join(scope).join("cpu.weight"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        engine.expire_stutter_clamps(30_000);
        assert_eq!(
            fs::read_to_string(root.join(scope).join("cpu.weight")).unwrap(),
            "100"
        );
        assert!(engine.stutter_clamp_expiry.is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn topology_steering_targets_only_deferrable_or_indexer() {
        assert!(!PolicyEngine::topology_steer_eligible(
            Role::Background,
            false
        ));
        assert!(PolicyEngine::topology_steer_eligible(
            Role::Background,
            true
        ));
        assert!(PolicyEngine::topology_steer_eligible(Role::Indexer, false));
        assert!(!PolicyEngine::topology_steer_eligible(Role::Game, true));
        assert!(!PolicyEngine::topology_steer_eligible(
            Role::Protected,
            true
        ));
        assert_eq!(
            PolicyEngine::topology_bg_target_count(16, Aggressiveness::Balanced),
            8
        );
        assert_eq!(
            PolicyEngine::topology_bg_target_count(16, Aggressiveness::Aggressive),
            6
        );
        assert_eq!(
            PolicyEngine::topology_bg_target_count(16, Aggressiveness::Extreme),
            4
        );
        assert_eq!(
            PolicyEngine::topology_bg_target_count(3, Aggressiveness::Aggressive),
            0
        );
    }

    #[test]
    fn stutter_fallbacks_use_executable_mechanisms() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("syszen-policy-fallback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        write_io_scope(&root, "app.slice/bg.scope");
        write_io_scope(&root, "app.slice/foreign.scope");
        fs::write(root.join("app.slice/bg.scope/cpuset.cpus"), "").unwrap();
        fs::write(
            root.join("app.slice/bg.scope/cpuset.cpus.effective"),
            "0-15",
        )
        .unwrap();
        fs::write(root.join("app.slice/foreign.scope/cpuset.cpus"), "0-1").unwrap();
        fs::write(
            root.join("app.slice/foreign.scope/cpuset.cpus.effective"),
            "0-15",
        )
        .unwrap();
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        engine.cgroup_mgr.set_cpu_controls_effective(false);
        engine.cgroup_mgr.set_io_weight_effective(false);
        let scope = "app.slice/bg.scope";
        engine.desired_bg_cpuset = "8-15".to_string();
        engine.active_roles = vec![(scope.to_string(), Role::Background)];
        engine.topo_steered_scopes.insert(
            scope.to_string(),
            TopoScopeState {
                applied_mask: Some("8-15".to_string()),
                ..TopoScopeState::default()
            },
        );
        // An ordinary Background scope may be visible on the second
        // monitor: even the top escalation must not cpuset-clamp it.
        assert!(!engine.apply_stutter_cpuset(scope, 2, 9_000));
        assert_eq!(
            fs::read_to_string(root.join(scope).join("cpuset.cpus")).unwrap(),
            ""
        );
        // The same ordinary scope gets only the soft IO floor, even at
        // the top escalation, and expiry restores io.max/io.latency.
        assert!(engine.apply_stutter_io_fallback(scope, 2, 9_500));
        let io_max = fs::read_to_string(root.join(scope).join("io.max")).unwrap();
        assert!(io_max.contains("rbps=16777216"), "{io_max}");
        assert!(io_max.contains("wbps=8388608"), "{io_max}");
        assert!(io_max.contains("riops=1000"), "{io_max}");
        assert!(io_max.contains("wiops=500"), "{io_max}");
        assert_eq!(
            fs::read_to_string(root.join(scope).join("io.latency")).unwrap(),
            "259:0 target=100000\n"
        );
        engine.set_stutter_expiry(scope, false, 54_500);
        engine.expire_stutter_clamps(54_500);
        let io_max = fs::read_to_string(root.join(scope).join("io.max")).unwrap();
        assert!(io_max.contains("rbps=max"), "{io_max}");
        assert!(engine.stutter_clamp_expiry.is_empty());
        engine.deferrable_scopes.insert(scope.to_string());
        // CPU fallback narrows below the topology mask, then expiry hands
        // the cpuset back to topology instead of the original value.
        assert!(engine.apply_stutter_cpuset(scope, 0, 10_000));
        let narrowed = fs::read_to_string(root.join(scope).join("cpuset.cpus")).unwrap();
        assert_ne!(narrowed, "8-15");
        assert_eq!(parse_cpulist_mask(&narrowed).count_ones(), 4);
        engine.set_stutter_expiry(scope, true, 55_000);
        engine.expire_stutter_clamps(55_000);
        assert_eq!(
            fs::read_to_string(root.join(scope).join("cpuset.cpus")).unwrap(),
            "8-15"
        );
        assert!(engine.stutter_cpuset_scopes.is_empty());
        assert!(engine.stutter_clamp_expiry.is_empty());
        // A foreign cpuset is respected, never fought over.
        assert!(!engine.apply_stutter_cpuset("app.slice/foreign.scope", 0, 60_000));
        assert_eq!(
            fs::read_to_string(root.join("app.slice/foreign.scope/cpuset.cpus")).unwrap(),
            "0-1"
        );
        // IO fallback caps through io.max and deprioritizes through
        // io.latency; io.weight stays untouched without iocost.
        assert!(engine.apply_stutter_io_fallback(scope, 1, 20_000));
        let io_max = fs::read_to_string(root.join(scope).join("io.max")).unwrap();
        assert!(io_max.contains("rbps=4194304"), "{io_max}");
        assert!(io_max.contains("wbps=2097152"), "{io_max}");
        assert!(io_max.contains("riops=500"), "{io_max}");
        assert!(io_max.contains("wiops=250"), "{io_max}");
        assert_eq!(
            fs::read_to_string(root.join(scope).join("io.latency")).unwrap(),
            "259:0 target=250000\n"
        );
        assert_eq!(
            fs::read_to_string(root.join(scope).join("io.weight")).unwrap(),
            "default 100"
        );
        engine.set_stutter_expiry(scope, false, 65_000);
        engine.expire_stutter_clamps(65_000);
        let io_max = fs::read_to_string(root.join(scope).join("io.max")).unwrap();
        assert!(io_max.contains("rbps=max"), "{io_max}");
        assert_eq!(
            fs::read_to_string(root.join(scope).join("io.latency")).unwrap(),
            "259:0 target=0\n"
        );
        assert!(engine.stutter_clamp_expiry.is_empty());
        // A blanket clear that cannot write io.max keeps only the IO
        // retry; the next expiry finishes the cleanup.
        assert!(engine.apply_stutter_io_fallback(scope, 1, 80_000));
        engine.set_stutter_expiry(scope, false, 125_000);
        fs::set_permissions(
            root.join(scope).join("io.max"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        engine.clear_all_stutter_clamps(90_000);
        let fields = engine.stutter_clamp_expiry[scope];
        assert!(fields[0].is_none());
        assert_eq!(fields[1].map(|expiry| expiry.attempts), Some(1));
        assert_eq!(fields[1].map(|expiry| expiry.deadline_ms), Some(95_000));
        fs::set_permissions(
            root.join(scope).join("io.max"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        engine.expire_stutter_clamps(95_000);
        let io_max = fs::read_to_string(root.join(scope).join("io.max")).unwrap();
        assert!(io_max.contains("rbps=max"), "{io_max}");
        assert!(engine.stutter_clamp_expiry.is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn suppressed_and_reclaim_backoff_are_bounded() {
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        let mut engine = PolicyEngine::new(cfg);
        let key = (
            "game".to_string(),
            "cpu_runqueue_contention".to_string(),
            "cpu_clamp".to_string(),
        );
        engine.record_suppressed_backoff(key.clone(), 1_000, "learning");
        assert!(!engine.action_backoff_active(&key, 1_000));
        engine.record_suppressed_backoff(key.clone(), 1_000, "suppressed");
        assert!(engine.action_backoff_active(&key, 60_999));
        assert!(!engine.action_backoff_active(&key, 61_000));
        engine.record_suppressed_backoff(key.clone(), 61_000, "suppressed");
        assert_eq!(engine.action_backoff[&key].attempts, 2);
        assert_eq!(engine.action_backoff[&key].next_ms, 181_000);

        let reclaim_key = (
            "app.slice/bg.scope".to_string(),
            "direct_reclaim_trim".to_string(),
        );
        for attempt in 0..5 {
            engine.record_reclaim_failure(reclaim_key.clone(), attempt * 10_000);
        }
        assert!(engine.reclaim_backoff[&reclaim_key].next_ms < u64::MAX);
        engine.record_reclaim_failure(reclaim_key.clone(), 50_000);
        assert_eq!(engine.reclaim_backoff[&reclaim_key].next_ms, u64::MAX);
        // Terminal until the mode/phase context changes.
        engine.expire_stutter_clamps(60_000);
        assert!(engine.reclaim_backoff.contains_key(&reclaim_key));
        engine.mode = Mode::Gaming;
        engine.expire_stutter_clamps(61_000);
        assert!(!engine.reclaim_backoff.contains_key(&reclaim_key));
    }

    #[test]
    fn freeze_confirmation_waits_for_cgroup_events() {
        let root =
            std::env::temp_dir().join(format!("syszen-policy-frozen-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        write_io_scope(&root, "app.slice/bg.scope");
        let mut engine = PolicyEngine::new(test_cfg());
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        // Freeze write accepted but kernel has not frozen yet: not frozen.
        fs::write(root.join("app.slice/bg.scope/cgroup.freeze"), "1").unwrap();
        engine.refresh_io_frozen_scope("app.slice/bg.scope");
        assert!(engine.io_frozen_scopes.is_empty());
        fs::write(
            root.join("app.slice/bg.scope/cgroup.events"),
            "populated 1\nfrozen 1\n",
        )
        .unwrap();
        engine.refresh_io_frozen_scope("app.slice/bg.scope");
        assert!(engine.io_frozen_scopes.contains("app.slice/bg.scope"));
        // Delayed thaw: overlay cleared but events still frozen.
        fs::write(root.join("app.slice/bg.scope/cgroup.freeze"), "0").unwrap();
        engine.refresh_io_frozen_scope("app.slice/bg.scope");
        assert!(engine.io_frozen_scopes.contains("app.slice/bg.scope"));
        // Frozen ancestor keeps the scope frozen even if leaf says 0.
        fs::write(
            root.join("app.slice/bg.scope/cgroup.events"),
            "populated 1\nfrozen 0\n",
        )
        .unwrap();
        fs::write(
            root.join("app.slice/cgroup.events"),
            "populated 1\nfrozen 1\n",
        )
        .unwrap();
        engine.refresh_io_frozen_scope("app.slice/bg.scope");
        assert!(engine.io_frozen_scopes.contains("app.slice/bg.scope"));
        fs::write(
            root.join("app.slice/cgroup.events"),
            "populated 1\nfrozen 0\n",
        )
        .unwrap();
        engine.refresh_io_frozen_scope("app.slice/bg.scope");
        assert!(engine.io_frozen_scopes.is_empty());
        // Vanished scope is dropped instead of pinning the poll interval.
        engine
            .io_frozen_scopes
            .insert("app.slice/bg.scope".to_string());
        fs::remove_dir_all(root.join("app.slice/bg.scope")).unwrap();
        engine.refresh_io_frozen_scope("app.slice/bg.scope");
        assert!(engine.io_frozen_scopes.is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn io_governor_skips_ineffective_io_weight() {
        let root =
            std::env::temp_dir().join(format!("syszen-policy-io-gate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for rel in ["app.slice/game.scope", "app.slice/bg.scope"] {
            write_io_scope(&root, rel);
        }
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        cfg.enable_cgroup_freeze = true;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        engine.cgroup_mgr.set_io_weight_effective(false);
        engine.mode = Mode::Gaming;
        engine.workload_phase = WorkloadPhase::Gameplay;
        engine.phase_since_ms = 9_000;
        engine.active_roles = vec![
            ("app.slice/game.scope".to_string(), Role::Game),
            ("app.slice/bg.scope".to_string(), Role::Background),
        ];
        engine.deferrable_scopes = ["app.slice/bg.scope"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let mut metrics = metrics(16_384);
        metrics.io_weight_effective = false;
        metrics.psi_io.present = true;
        engine.update_io_governor(10_000, &metrics);
        let read = |rel: &str, name: &str| fs::read_to_string(root.join(rel).join(name)).unwrap();
        // Effective mechanisms still apply; io.weight is untouched.
        assert_eq!(
            read("app.slice/bg.scope", "io.latency"),
            "259:0 target=75000\n"
        );
        assert_eq!(read("app.slice/bg.scope", "io.weight"), "default 100");
        assert_eq!(read("app.slice/game.scope", "io.weight"), "default 100");
        assert!(engine
            .cgroup_mgr
            .set_io_weight("app.slice/bg.scope", ClampSource::Deferrable, Some(5))
            .is_ok());
        assert_eq!(read("app.slice/bg.scope", "io.weight"), "default 100");
        // A dose installed while iocost was active is removed when a later
        // dose request arrives after the mechanism disappears.
        engine.cgroup_mgr.set_io_weight_effective(true);
        assert!(engine
            .cgroup_mgr
            .set_io_weight("app.slice/bg.scope", ClampSource::Deferrable, Some(5))
            .is_ok());
        assert_eq!(read("app.slice/bg.scope", "io.weight"), "5");
        engine.cgroup_mgr.set_io_weight_effective(false);
        assert!(engine
            .cgroup_mgr
            .set_io_weight("app.slice/bg.scope", ClampSource::Deferrable, Some(5))
            .is_ok());
        assert_eq!(read("app.slice/bg.scope", "io.weight"), "default 100");
        // Clear/restore is never gated.
        assert!(engine
            .cgroup_mgr
            .set_io_weight("app.slice/bg.scope", ClampSource::Deferrable, None)
            .is_ok());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn io_governor_shield_escalation_and_staggered_resume() {
        let root = std::env::temp_dir().join(format!("syszen-policy-io-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for rel in [
            "app.slice/game.scope",
            "app.slice/protected.scope",
            "app.slice/bg1.scope",
            "app.slice/bg2.scope",
        ] {
            write_io_scope(&root, rel);
        }
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        cfg.enable_cgroup_freeze = true;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        engine.mode = Mode::Gaming;
        engine.workload_phase = WorkloadPhase::Gameplay;
        engine.phase_since_ms = 9_000;
        engine.active_roles = vec![
            ("app.slice/game.scope".to_string(), Role::Game),
            ("app.slice/protected.scope".to_string(), Role::Protected),
            ("app.slice/bg1.scope".to_string(), Role::Background),
            ("app.slice/bg2.scope".to_string(), Role::Background),
        ];
        engine.deferrable_scopes = ["app.slice/bg1.scope", "app.slice/bg2.scope"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let mut metrics = metrics(16_384);
        metrics.psi_io.present = true;
        engine.update_io_governor(10_000, &metrics);
        let read = |rel: &str, name: &str| fs::read_to_string(root.join(rel).join(name)).unwrap();
        assert_eq!(
            read("app.slice/game.scope", "io.latency"),
            "259:0 target=5000\n"
        );
        assert_eq!(
            read("app.slice/protected.scope", "io.latency"),
            "259:0 target=10000\n"
        );
        assert_eq!(
            read("app.slice/bg1.scope", "io.latency"),
            "259:0 target=75000\n"
        );
        assert_eq!(read("app.slice/bg1.scope", "io.weight"), "5");
        // Sustained IO-full PSI: one tier per 2 s of hot signal.
        for (now_ms, full_us) in [
            (11_000, 20_000),
            (13_000, 60_000),
            (14_000, 80_000),
            (16_000, 120_000),
            (17_000, 140_000),
            (19_000, 180_000),
        ] {
            metrics.psi_io.full_total_us = full_us;
            metrics.psi_io.some_total_us = full_us * 3;
            engine.update_io_governor(now_ms, &metrics);
        }
        assert_eq!(engine.io_governor_tier, 3);
        assert_eq!(
            read("app.slice/bg1.scope", "io.max"),
            "259:0 rbps=4194304 wbps=2097152 riops=500 wiops=250\n"
        );
        assert_eq!(read("app.slice/bg1.scope", "cpu.idle"), "1");
        // Within one thaw window at least one deferrable scope freezes.
        let mut froze = false;
        for step in 0..6 {
            let now_ms = 20_000 + step * 1_000;
            metrics.psi_io.full_total_us = 200_000 + step * 20_000;
            metrics.psi_io.some_total_us = metrics.psi_io.full_total_us * 3;
            engine.update_io_governor(now_ms, &metrics);
            froze |= read("app.slice/bg1.scope", "cgroup.freeze") == "1"
                || read("app.slice/bg2.scope", "cgroup.freeze") == "1";
        }
        assert!(froze);
        // Leaving the shield thaws and unshields at once, but deferrable
        // caps resume one scope per step.
        engine.workload_phase = WorkloadPhase::MenuIdle;
        engine.update_io_governor(30_000, &metrics);
        assert_eq!(
            read("app.slice/game.scope", "io.latency"),
            "259:0 target=0\n"
        );
        assert_eq!(read("app.slice/bg1.scope", "cgroup.freeze"), "0");
        assert_eq!(read("app.slice/bg2.scope", "cgroup.freeze"), "0");
        assert_eq!(engine.io_resume_queue.len(), 1);
        assert_eq!(
            read("app.slice/bg1.scope", "io.max"),
            "259:0 rbps=max wbps=max riops=max wiops=max\n"
        );
        assert_ne!(
            read("app.slice/bg2.scope", "io.max"),
            "259:0 rbps=max wbps=max riops=max wiops=max\n"
        );
        engine.update_io_governor(32_000, &metrics);
        assert!(engine.io_resume_queue.is_empty());
        assert_eq!(
            read("app.slice/bg2.scope", "io.max"),
            "259:0 rbps=max wbps=max riops=max wiops=max\n"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn io_governor_requires_corroboration_when_disk_is_idle() {
        let root = std::env::temp_dir().join(format!(
            "syszen-policy-io-corroboration-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        for rel in ["app.slice/game.scope", "app.slice/bg.scope"] {
            write_io_scope(&root, rel);
        }
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        cfg.enable_cgroup_freeze = true;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        engine.mode = Mode::Gaming;
        engine.workload_phase = WorkloadPhase::Gameplay;
        engine.phase_since_ms = 9_000;
        engine.active_roles = vec![
            ("app.slice/game.scope".to_string(), Role::Game),
            ("app.slice/bg.scope".to_string(), Role::Background),
        ];
        engine.deferrable_scopes = ["app.slice/bg.scope"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let mut metrics = metrics(16_384);
        metrics.psi_io.present = true;
        metrics.nvmes = vec![crate::metrics::NvmeInfo {
            name: "nvme0n1".to_string(),
            ..Default::default()
        }];
        let read = |rel: &str, name: &str| fs::read_to_string(root.join(rel).join(name)).unwrap();
        engine.update_io_governor(10_000, &metrics);
        assert_eq!(
            read("app.slice/game.scope", "io.latency"),
            "259:0 target=5000\n"
        );
        assert_eq!(
            read("app.slice/bg.scope", "io.latency"),
            "259:0 target=75000\n"
        );
        for (now_ms, full_us) in [(11_000, 20_000), (13_000, 60_000), (14_000, 80_000)] {
            metrics.psi_io.full_total_us = full_us;
            metrics.psi_io.some_total_us = full_us * 3;
            engine.update_io_governor(now_ms, &metrics);
        }
        assert_eq!(engine.io_governor_tier, 0);
        assert_eq!(read("app.slice/bg.scope", "io.max"), "");

        metrics.psi_io.full_total_us = 100_000;
        metrics.psi_io.some_total_us = 300_000;
        metrics.nvmes[0].read_bytes = 2 * MIB;
        engine.update_io_governor(15_000, &metrics);
        metrics.psi_io.full_total_us = 140_000;
        metrics.psi_io.some_total_us = 420_000;
        metrics.nvmes[0].read_bytes = 6 * MIB;
        engine.update_io_governor(17_000, &metrics);
        assert_eq!(engine.io_governor_tier, 1);
        assert_eq!(
            read("app.slice/bg.scope", "io.max"),
            "259:0 rbps=16777216 wbps=8388608 riops=2000 wiops=1000\n"
        );

        for step in 1..=11 {
            metrics.psi_io.full_total_us = 140_000 + step * 20_000;
            metrics.psi_io.some_total_us = metrics.psi_io.full_total_us * 3;
            engine.update_io_governor(17_000 + step * 1_000, &metrics);
        }
        assert_eq!(engine.io_governor_tier, 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn gaming_hysteresis_cinnamon_steam_and_sober() {
        let mut engine = PolicyEngine::new(test_cfg());
        let game = proc_entry(101, "game.exe", "app-cinnamon-steam-123.scope", 1_000_000);
        assert_eq!(
            engine.tick_at(0, &metrics(16_384), std::slice::from_ref(&game)),
            Mode::Desktop
        );
        assert_eq!(
            engine.tick_at(1_000, &metrics(16_384), &[game]),
            Mode::Gaming
        );
        assert_eq!(engine.tick_at(2_000, &metrics(16_384), &[]), Mode::Gaming);
        assert_eq!(engine.tick_at(10_000, &metrics(16_384), &[]), Mode::Desktop);

        let mut sober_engine = PolicyEngine::new(test_cfg());
        let sober = proc_entry(102, "sober", "app-org.vinegarhq.sober.scope", 1_000_000);
        assert_eq!(
            sober_engine.tick_at(0, &metrics(16_384), std::slice::from_ref(&sober)),
            Mode::Desktop
        );
        assert_eq!(
            sober_engine.tick_at(1_000, &metrics(16_384), &[sober]),
            Mode::Gaming
        );
    }

    #[test]
    fn steam_launcher_and_idle_gamemoded_are_not_gaming() {
        let mut engine = PolicyEngine::new(test_cfg());
        let helper = proc_entry(
            103,
            "steamwebhelper",
            "app-cinnamon-steam-24675.scope",
            900_000,
        );
        let steam_sh = proc_entry(104, "bash", "app-cinnamon-steam-24675.scope", 20_000);
        let srt = proc_entry(105, "srt-bwrap", "app-cinnamon-steam-24675.scope", 20_000);
        let gm = proc_entry(106, "gamemoded", "gamemoded.service", 10_000);
        assert!(!is_game_process(&helper));
        assert!(!is_game_process(&steam_sh));
        assert!(!is_game_process(&srt));
        assert!(!is_game_process(&gm));
        assert_eq!(classify_role(&helper), Role::Background);
        let list = [helper, steam_sh, srt, gm];
        assert_eq!(engine.tick_at(0, &metrics(16_384), &list), Mode::Desktop);
        assert_eq!(
            engine.tick_at(10_000, &metrics(16_384), &list),
            Mode::Desktop
        );
    }

    #[test]
    fn cinnamon_is_protected() {
        let cinnamon = proc_entry(104, "cinnamon", "session.scope", 300_000);
        assert_eq!(classify_role(&cinnamon), Role::Protected);
    }

    #[test]
    fn build_mode_detected() {
        let mut engine = PolicyEngine::new(test_cfg());
        let procs = vec![
            proc_entry(105, "cargo", "build.scope", 200_000),
            proc_entry(106, "rustc", "build.scope", 800_000),
        ];
        assert_eq!(engine.tick_at(0, &metrics(16_384), &procs), Mode::Build);
    }

    #[test]
    fn refault_calibration_reduces_batch() {
        let mut engine = PolicyEngine::new(test_cfg());
        engine.prev_refault = Some((0, 0, 0));
        let mut metrics = metrics(16_384);
        metrics.vmstat.workingset_refault_anon = 20_000;
        engine.calibrate_refault(1_000, &metrics);
        assert!(engine.refault_factor_permille < 1_000);
        assert!(engine.scaled_batch_bytes(128) < 128 * MIB);

        let mut slow = PolicyEngine::new(test_cfg());
        slow.prev_refault = Some((0, 0, 0));
        slow.calibrate_refault(15_000, &metrics);
        assert_eq!(slow.refault_factor_permille, 1_000);
    }

    #[test]
    fn refault_halt_blocks_memory_actions_except_urgent_pageout() {
        let mut engine = PolicyEngine::new(test_cfg());
        engine.last_total_mb = 16_384;
        engine.current_now_ms = 1_000;
        engine.last_avail_mb = 3_072;
        engine.refault_halt_until_ms = 100_000;
        engine.memory_pressure_tick(1_000, &metrics(3_072), 3_072, &[], &[]);
        assert_eq!(engine.last_level2_ms, None);
        assert_eq!(engine.last_level3_ms, None);

        engine.current_now_ms = 2_000;
        engine.last_avail_mb = 512;
        engine.memory_pressure_tick(2_000, &metrics(512), 512, &[], &[]);
        assert_eq!(engine.last_level3_ms, Some(2_000));
    }

    #[test]
    fn dynamic_memory_high_reconciles_role_change_and_clear_failure() {
        let root =
            std::env::temp_dir().join(format!("syszen-policy-dynamic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        write_io_scope(&root, "app.slice/bg.scope");
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        assert!(engine
            .cgroup_mgr
            .set_memory_high(
                "app.slice/bg.scope",
                ClampSource::DynamicMemory,
                Some(512 * MIB)
            )
            .is_ok());
        engine
            .clamped_cgroups
            .insert("app.slice/bg.scope".to_string());
        engine
            .clamp_levels
            .insert("app.slice/bg.scope".to_string(), (256 * MIB, 512 * MIB, 0));
        engine.active_roles = vec![("app.slice/bg.scope".to_string(), Role::Protected)];
        let mut candidates = vec![Candidate {
            pid: 1,
            starttime: 1,
            comm: "helium",
            cgroup: "app.slice/bg.scope",
            role: Role::Protected,
            resident_pss_kb: 800 * 1024,
            anon_pss_kb: 800 * 1024,
            file_pss_kb: 0,
            idle_ms: 0,
        }];
        engine.apply_dynamic_memory_high(&candidates);
        assert!(engine.clamped_cgroups.is_empty());
        assert_eq!(
            fs::read_to_string(root.join("app.slice/bg.scope/memory.high"))
                .unwrap()
                .trim(),
            "max"
        );

        // Dynamic memory.high must not clamp a recently active,
        // potentially visible browser scope. It applies only after the
        // scope is idle, and activity clears the clamp again.
        engine.active_roles = vec![("app.slice/bg.scope".to_string(), Role::Background)];
        candidates[0].role = Role::Background;
        candidates[0].idle_ms = 0;
        engine.apply_dynamic_memory_high(&candidates);
        assert!(engine.clamped_cgroups.is_empty());
        assert_eq!(
            fs::read_to_string(root.join("app.slice/bg.scope/memory.high"))
                .unwrap()
                .trim(),
            "max"
        );
        candidates[0].idle_ms = 60_000;
        engine.apply_dynamic_memory_high(&candidates);
        assert!(engine.clamped_cgroups.contains("app.slice/bg.scope"));
        assert_eq!(
            fs::read_to_string(root.join("app.slice/bg.scope/memory.high"))
                .unwrap()
                .trim(),
            "754974720"
        );
        candidates[0].idle_ms = 0;
        engine.apply_dynamic_memory_high(&candidates);
        assert!(engine.clamped_cgroups.is_empty());
        assert_eq!(
            fs::read_to_string(root.join("app.slice/bg.scope/memory.high"))
                .unwrap()
                .trim(),
            "max"
        );

        engine
            .clamped_cgroups
            .insert("app.slice/missing.scope".to_string());
        engine.clamp_levels.insert(
            "app.slice/missing.scope".to_string(),
            (256 * MIB, 512 * MIB, 0),
        );
        engine.last_total_mb = 16_384;
        engine.unclamp_good_since_ms = Some(0);
        engine.maybe_reset_memory_high(10_000, &metrics(16_384), 16_384);
        assert!(engine.clamped_cgroups.contains("app.slice/missing.scope"));
        assert_eq!(engine.unclamp_good_since_ms, Some(10_000));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recent_trimmed_apps_are_bounded_and_deduped() {
        let mut engine = PolicyEngine::new(test_cfg());
        engine.record_trimmed_app(0, "app".to_string());
        engine.record_trimmed_app(1_000, "app".to_string());
        assert_eq!(engine.recent_trimmed_apps.len(), 1);
        assert_eq!(engine.recent_trimmed_apps.front().unwrap().0, 1_000);
        for i in 0..100 {
            engine.record_trimmed_app(2_000 + i, format!("app{i}"));
        }
        assert_eq!(engine.recent_trimmed_apps.len(), 64);
        engine.record_trimmed_app(200_000, "fresh".to_string());
        assert_eq!(engine.recent_trimmed_apps.len(), 1);
    }

    #[test]
    fn thermal_backoff_hysteresis_and_recovery() {
        let mut engine = PolicyEngine::new(test_cfg());
        let mut m = metrics(16_384);
        let gpu = crate::metrics::GpuInfo {
            card: "card1".to_string(),
            model: "RX 6700".to_string(),
            gpu_busy_pct: 90,
            vram_used_b: 4 * GIB,
            power_w: 140.0,
            temp_edge_c: 85.0,
            temp_junc_c: 95.0,
            ..Default::default()
        };
        m.gpus = vec![gpu];
        let game = vec![proc_entry(
            400,
            "reaper",
            "user.slice/user-1000.slice/app.slice/steam_app_730.scope",
            1024 * 1024,
        )];
        assert_eq!(engine.tick_at(0, &m, &game), Mode::Gaming);
        assert!(!engine.thermal_throttled());
        // After 4s hot (<5s): still not throttled
        engine.tick_at(4_000, &m, &game);
        assert!(!engine.thermal_throttled());
        // At 6s hot (>=5s): enters thermal backoff
        engine.tick_at(6_000, &m, &game);
        assert!(engine.thermal_throttled());
        // Cool down to 76C edge / 88C junc: stays throttled for 15s hysteresis window
        m.gpus[0].temp_edge_c = 76.0;
        m.gpus[0].temp_junc_c = 88.0;
        engine.tick_at(10_000, &m, &game);
        assert!(engine.thermal_throttled());
        engine.tick_at(26_000, &m, &game);
        assert!(!engine.thermal_throttled());
    }

    #[test]
    fn idle_ms_scoring() {
        let mut cfg = test_cfg();
        cfg.min_rss_kb = 1_024;
        let mut engine = PolicyEngine::new(cfg);
        let mut browser = proc_entry(999_999, "helium", "browser.scope", 800 * 1024);
        browser.enriched = false;
        assert_eq!(
            engine.tick_at(0, &metrics(16_384), &[browser.clone()]),
            Mode::Desktop
        );
        browser.utime_ticks += 1;
        assert_eq!(
            engine.tick_at(180_000, &metrics(16_384), &[browser.clone()]),
            Mode::Desktop
        );
        let browser_procs = [browser];
        let candidates = engine.candidates(180_000, &browser_procs, &[Role::Background]);
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].idle_ms >= 180_000);
        assert!(candidates[0].score() > 0);
        assert_eq!(desired_oom_score_adj(&candidates[0]), Some(600));
    }

    #[test]
    fn battery_guard_suppresses_epp_and_gpu_boost() {
        let mut cfg = test_cfg();
        cfg.gpu_profile = 1;
        let mut engine = PolicyEngine::new(cfg);
        let mut m = metrics(16_384);
        m.power.has_battery = true;
        m.power.on_battery = true;
        engine.tick_at(0, &m, &[]);
        let flags = engine.hardware_flags();
        assert_eq!(flags & HW_FLAG_EPP_PERF, 0);
        assert_eq!(flags & HW_FLAG_GPU_BOOST, 0);
        assert_ne!(flags & HW_FLAG_DMA_LATENCY, 0);
    }

    #[test]
    fn workload_phase_transitions_loading_gameplay_shader() {
        let mut engine = PolicyEngine::new(test_cfg());
        let game = vec![proc_entry(
            400,
            "cyberpunk2077",
            "user.slice/user-1000.slice/app.slice/steam_app_1091500.scope",
            2_000_000,
        )];
        let mut m0 = metrics(16_384);
        m0.gpus = vec![crate::metrics::GpuInfo {
            gpu_busy_pct: 70,
            vram_total_b: 8 * GIB,
            ..Default::default()
        }];
        assert_eq!(engine.tick_at(0, &m0, &game), Mode::Gaming);

        // Simulate heavy NVMe streaming + memory growth + low GPU => Loading after persist
        let mut m_load = metrics(16_384);
        m_load.gpus = vec![crate::metrics::GpuInfo {
            gpu_busy_pct: 35,
            vram_total_b: 8 * GIB,
            ..Default::default()
        }];
        m_load.nvmes = vec![crate::metrics::NvmeInfo {
            name: "nvme0n1".into(),
            read_bytes: 0,
            ..Default::default()
        }];
        let mut g_load = game.clone();
        engine.tick_at(1_000, &m_load, &g_load);
        for step in 2..=8 {
            m_load.nvmes[0].read_bytes += 200 * MIB; // 200 MiB/s
            g_load[0].rss_kb += 40 * 1024;
            engine.tick_at(step * 1_000, &m_load, &g_load);
        }
        assert_eq!(engine.workload_phase_str(), "loading");

        // Now GPU climbs to 90%, IO drops to 2 MiB/s => transitions to Gameplay cleanly
        let mut m_play = m_load.clone();
        m_play.gpus[0].gpu_busy_pct = 90;
        for step in 9..=18 {
            m_play.nvmes[0].read_bytes += 2 * MIB;
            engine.tick_at(step * 1_000, &m_play, &g_load);
        }
        assert_eq!(engine.workload_phase_str(), "gameplay");
    }

    #[test]
    fn predictive_psi_halts_on_high_refault_and_loading_phase() {
        let mut engine = PolicyEngine::new(test_cfg());
        let mut m = metrics(16_384);
        engine.tick_at(0, &m, &[]);
        // Refault burst > 100 pages/s over 3s triggers Refault Halt latch for 45s
        for step in 1..=4 {
            m.vmstat.workingset_refault_anon += 500;
            engine.tick_at(step * 1_000, &m, &[]);
        }
        assert!(engine.refault_halt_active());
    }

    #[test]
    fn thermal_horizon_graduated_tiers_before_83c_latch() {
        let mut engine = PolicyEngine::new(test_cfg());
        let mut m = metrics(16_384);
        m.gpus = vec![crate::metrics::GpuInfo {
            gpu_busy_pct: 80,
            vram_total_b: 8 * GIB,
            temp_edge_c: 74.0,
            temp_junc_c: 85.0,
            ..Default::default()
        }];
        let game = vec![proc_entry(
            400,
            "reaper",
            "user.slice/user-1000.slice/app.slice/steam_app_730.scope",
            1024 * 1024,
        )];
        engine.tick_at(0, &m, &game);
        // Steadily climbing +0.5C/s -> crosses horizon tier BEFORE hard 83C latch
        for step in 1..=12 {
            m.gpus[0].temp_edge_c = 74.0 + (step as f64) * 0.5; // up to 80.0 C
            engine.tick_at(step * 1_000, &m, &game);
        }
        assert!(
            !engine.thermal_throttled(),
            "must not latch hard 83C at 80C"
        );
        assert!(
            engine.thermal_horizon_tier() >= 1,
            "expected proactive horizon tier >= 1, got {}",
            engine.thermal_horizon_tier()
        );
    }

    #[test]
    fn whitelist_roles_override_heuristics_and_protect_wins() {
        let mut cfg = test_cfg();
        cfg.game_whitelist = vec!["mygame".to_string(), "helium".to_string()];
        cfg.protect_whitelist = vec!["helium".to_string()];
        let engine = PolicyEngine::new(cfg);
        let game = proc_entry(501, "mygame", "app-mygame.scope", 500_000);
        let browser = proc_entry(502, "helium", "app-helium.scope", 500_000);
        assert_eq!(engine.role_for(&game), Role::Game);
        assert_eq!(engine.role_for(&browser), Role::Protected);
    }

    #[test]
    fn culprit_selection_uses_cause_specific_deltas() {
        let active_roles = vec![
            ("app-helium.scope".to_string(), Role::Background),
            ("app-cpu.scope".to_string(), Role::Background),
            ("app-io.scope".to_string(), Role::Background),
            ("app-mem.scope".to_string(), Role::Background),
        ];
        let mut deltas = HashMap::new();
        deltas.insert(
            "app-helium.scope".to_string(),
            ScopeDelta {
                dt_ms: 1_000,
                cpu_usage_us: 2_000_000,
                io_write_bytes: 128 * MIB,
                memory_current_bytes: 4 * GIB,
                memory_growth_bytes: 128 * MIB,
                ..ScopeDelta::default()
            },
        );
        deltas.insert(
            "app-cpu.scope".to_string(),
            ScopeDelta {
                dt_ms: 1_000,
                cpu_usage_us: 900_000,
                memory_current_bytes: 64 * MIB,
                ..ScopeDelta::default()
            },
        );
        deltas.insert(
            "app-io.scope".to_string(),
            ScopeDelta {
                dt_ms: 1_000,
                cpu_usage_us: 10_000,
                io_write_bytes: 64 * MIB,
                memory_current_bytes: 64 * MIB,
                ..ScopeDelta::default()
            },
        );
        deltas.insert(
            "app-mem.scope".to_string(),
            ScopeDelta {
                dt_ms: 1_000,
                cpu_usage_us: 10_000,
                memory_current_bytes: 2 * GIB,
                memory_growth_bytes: 64 * MIB,
                memory_high_events: 2,
                ..ScopeDelta::default()
            },
        );
        let fg_scopes = HashSet::from(["app-helium.scope"]);
        assert_eq!(
            select_culprit_scope(&active_roles, &deltas, &fg_scopes, "helium", 0),
            Some("app-cpu.scope".to_string())
        );
        assert_eq!(
            select_culprit_scope(&active_roles, &deltas, &fg_scopes, "helium", 4),
            Some("app-io.scope".to_string())
        );
        assert_eq!(
            select_culprit_scope(&active_roles, &deltas, &fg_scopes, "helium", 1),
            Some("app-mem.scope".to_string())
        );
        deltas.get_mut("app-cpu.scope").unwrap().cpu_usage_us = 10_000;
        assert_eq!(
            select_culprit_scope(&active_roles, &deltas, &fg_scopes, "helium", 0),
            None
        );
    }

    #[test]
    fn ready_room_and_janitor_guardrails() {
        assert_eq!(ready_room_budget_bytes(1_000, 2_000, 4_000), 0);
        assert_eq!(ready_room_budget_bytes(3_000, 2_000, 4_000), 16 * MIB);
        assert_eq!(ready_room_budget_bytes(8_000, 2_000, 4_000), 64 * MIB);

        let mut engine = PolicyEngine::new(test_cfg());
        engine.cfg.dry_run = false;
        engine.cfg.enable_ready_room = true;
        engine.cfg.enable_shader_warmup = true;
        engine.current_now_ms = 1_000;
        engine.last_ready_room_ms = Some(0);
        engine.run_ready_room(8_000, 2_000, 4_000);
        assert_eq!(engine.last_ready_room_ms, Some(0));

        engine.mode = Mode::Gaming;
        engine.cfg.enable_janitor = true;
        engine.last_clean_ms = Some(0);
        engine.periodic_clean(CLEAN_MS);
        assert_eq!(engine.last_clean_ms, Some(0));

        engine.cfg.enable_janitor = false;
        assert_eq!(engine.clean_all(), CleanStats::default());

        let due = JANITOR_AFTER_GAMING_GRACE_MS;
        assert!(!janitor_run_due(Some(due), Some(0), due - 1));
        assert!(janitor_run_due(Some(due), Some(0), due));
        assert!(!janitor_run_due(None, Some(0), CLEAN_MS - 1));
        assert!(janitor_run_due(None, Some(0), CLEAN_MS));
        assert!(!janitor_run_due(None, None, CLEAN_MS));
        assert_eq!(
            janitor_continuation_at(
                CleanStats {
                    files_removed: 1,
                    truncated: true,
                    ..CleanStats::default()
                },
                1_000
            ),
            Some(61_000)
        );
        assert_eq!(
            janitor_continuation_at(
                CleanStats {
                    truncated: true,
                    ..CleanStats::default()
                },
                1_000
            ),
            None
        );
        assert_eq!(
            janitor_continuation_at(
                CleanStats {
                    files_removed: 1,
                    ..CleanStats::default()
                },
                1_000
            ),
            None
        );
    }

    #[test]
    fn ready_room_scan_is_globally_bounded_and_skips_symlink_roots() {
        let home =
            std::env::temp_dir().join(format!("syszen-ready-room-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let mesa = home.join(".cache/mesa_shader_cache");
        assert!(fs::create_dir_all(mesa.join("00")).is_ok());
        assert!(fs::create_dir_all(home.join(".cache/nvidia")).is_ok());
        assert!(fs::write(mesa.join("top.bin"), b"top").is_ok());
        assert!(fs::write(mesa.join("00/shader.bin"), b"shader").is_ok());
        assert!(std::os::unix::fs::symlink(&mesa, home.join(".cache/nvidia/GLCache")).is_ok());
        let candidates = collect_shader_candidates(&home, 4_096, 512);
        assert_eq!(candidates.len(), 2);
        assert!(collect_shader_candidates(&home, 1, 512).len() <= 1);
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn enrichment_cache_reuses_recent_proc_data() {
        let mut cfg = test_cfg();
        cfg.min_rss_kb = 1;
        let mut engine = PolicyEngine::new(cfg);
        let mut proc = proc_entry(999_999, "helium", "browser.scope", 800_000);
        engine.enrich_cache.insert(
            (proc.pid, proc.starttime),
            CachedEnrichment {
                exe: "/usr/bin/helium".to_string(),
                pss_kb: 700_000,
                pss_anon_kb: 500_000,
                pss_file_kb: 180_000,
                pss_shmem_kb: 20_000,
                swap_pss_kb: 1_000,
                attempted_at_ms: 0,
            },
        );
        proc.enriched = false;
        proc.pss_kb = proc.rss_kb;
        let mut owned = vec![proc];
        engine.enrich_procs(1_000, &mut owned);
        assert_eq!(owned[0].pss_kb, 700_000);
        assert_eq!(owned[0].pss_anon_kb, 500_000);
        assert_eq!(owned[0].pss_file_kb, 180_000);
        assert_eq!(owned[0].exe, "/usr/bin/helium");
    }

    #[test]
    fn pss_refreshes_are_bounded_and_oldest_first() {
        assert_eq!(pss_refresh_policy(true), (15_000, 8));
        assert_eq!(pss_refresh_policy(false), (4_000, 4));
        let mut cfg = test_cfg();
        cfg.min_rss_kb = 1;
        let mut engine = PolicyEngine::new(cfg);
        engine.mode = Mode::Desktop;
        engine.last_total_mb = 32_768;
        engine.last_avail_mb = 32_768;
        let mut procs = Vec::new();
        for i in 0..10u64 {
            let mut proc = proc_entry(
                2_000_000_000 + i as i32,
                "helium",
                "browser.scope",
                800_000 - i * 1_000,
            );
            proc.enriched = false;
            engine.enrich_cache.insert(
                (proc.pid, proc.starttime),
                CachedEnrichment {
                    exe: "/usr/bin/helium".to_string(),
                    pss_kb: 700_000,
                    pss_anon_kb: 500_000,
                    pss_file_kb: 180_000,
                    pss_shmem_kb: 20_000,
                    swap_pss_kb: 1_000,
                    attempted_at_ms: i,
                },
            );
            procs.push(proc);
        }
        engine.enrich_procs(100_000, &mut procs);
        assert!(procs.iter().all(|p| p.pss_kb == 700_000));
        let attempted: Vec<u64> = procs
            .iter()
            .map(|p| engine.enrich_cache[&(p.pid, p.starttime)].attempted_at_ms)
            .collect();
        assert_eq!(
            attempted,
            vec![100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 8, 9]
        );
    }

    #[test]
    fn protected_heavy_skips_pss_and_execve_invalidates_cache() {
        let mut cfg = test_cfg();
        cfg.min_rss_kb = 1;
        let mut engine = PolicyEngine::new(cfg);
        let mut proc = proc_entry(2_000_000_100, "cinnamon", "session.scope", 800_000);
        proc.enriched = false;
        let mut owned = vec![proc];
        engine.enrich_procs(1_000, &mut owned);
        assert!(engine.enrich_cache.is_empty());
        assert_eq!(owned[0].pss_kb, 800_000);
        assert!(!cached_pss_matches_exe("/usr/bin/old", "/usr/bin/new"));
        assert!(cached_pss_matches_exe("/usr/bin/old", "/usr/bin/old"));
        assert!(cached_pss_matches_exe("/usr/bin/old", ""));

        // If readlink fails for a known process, the cached executable
        // still protects a game from being reclassified as Background.
        let mut game = proc_entry(2_000_000_101, "worker", "app-worker.scope", 800_000);
        game.enriched = false;
        game.exe.clear();
        engine.enrich_cache.insert(
            (game.pid, game.starttime),
            CachedEnrichment {
                exe: "/games/game.exe".to_string(),
                pss_kb: 700_000,
                pss_anon_kb: 500_000,
                pss_file_kb: 180_000,
                pss_shmem_kb: 20_000,
                swap_pss_kb: 1_000,
                attempted_at_ms: 0,
            },
        );
        let mut owned = vec![game.clone()];
        engine.enrich_procs(1_000, &mut owned);
        assert_eq!(owned[0].exe, "/games/game.exe");
        assert_eq!(owned[0].pss_kb, 800_000);
        assert_eq!(
            engine.enrich_cache[&(game.pid, game.starttime)].attempted_at_ms,
            0
        );
    }

    #[test]
    fn memory_candidates_use_anon_attribution() {
        let mut proc_entry = proc_entry(301, "browser", "app-browser.scope", 900_000);
        proc_entry.pss_kb = 900_000;
        proc_entry.pss_anon_kb = 300_000;
        proc_entry.pss_file_kb = 550_000;
        proc_entry.pss_shmem_kb = 50_000;
        proc_entry.swap_pss_kb = 20_000;
        assert_eq!(attributed_anon_kb(&proc_entry), 300_000);
        let engine = PolicyEngine::new(test_cfg());
        let candidate_procs = [proc_entry.clone()];
        let candidates = engine.candidates(0, &candidate_procs, &[Role::Background]);
        assert_eq!(candidates[0].resident_pss_kb, 900_000);
        let mut unattributed = proc_entry.clone();
        unattributed.pss_anon_kb = 0;
        unattributed.pss_file_kb = 0;
        unattributed.pss_shmem_kb = 0;
        assert_eq!(attributed_anon_kb(&unattributed), 900_000);
        assert_eq!(
            madv_bytes(300_000, 128 * MIB, 512 * MIB, 16 * MIB),
            128 * MIB
        );
        assert_eq!(madv_bytes(8 * 1024, 128 * MIB, 512 * MIB, 16 * MIB), 0);

        let mut extreme_cfg = test_cfg();
        extreme_cfg.aggressiveness = Aggressiveness::Extreme;
        extreme_cfg.madv_batch_mb = 128;
        extreme_cfg.madv_max_mb = 512;
        let extreme_engine = PolicyEngine::new(extreme_cfg);
        assert_eq!(extreme_engine.scaled_batch_bytes(512), 512 * MIB);
    }

    #[test]
    fn aggressive_weights_survive_workload_phase_and_io_governor() {
        let root = std::env::temp_dir().join(format!("syszen-policy-agg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for rel in ["app.slice/game.scope", "app.slice/bg.scope"] {
            write_io_scope(&root, rel);
        }
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        cfg.aggressiveness = Aggressiveness::Aggressive;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
        engine.mode = Mode::Gaming;
        engine.workload_phase = WorkloadPhase::Gameplay;
        engine.phase_since_ms = 9_000;
        engine.active_roles = vec![
            ("app.slice/game.scope".to_string(), Role::Game),
            ("app.slice/bg.scope".to_string(), Role::Background),
        ];
        engine
            .cgroup_mgr
            .apply_role_tuned(
                "app.slice/game.scope",
                crate::cgroup::ScopeRole::Game,
                true,
                false,
                16 * GIB,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .unwrap();
        engine
            .cgroup_mgr
            .apply_role_tuned(
                "app.slice/bg.scope",
                crate::cgroup::ScopeRole::Background,
                true,
                false,
                16 * GIB,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .unwrap();

        let mut metrics = metrics(16_384);
        metrics.psi_io.present = true;
        engine.update_io_governor(10_000, &metrics);
        assert_eq!(
            fs::read_to_string(root.join("app.slice/game.scope/io.weight")).unwrap(),
            "800"
        );
        assert_eq!(
            fs::read_to_string(root.join("app.slice/bg.scope/cpu.weight")).unwrap(),
            "5"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn accessors_report_the_recorded_engine_state() {
        let mut engine = PolicyEngine::new(test_cfg());
        assert_eq!(engine.mode(), Mode::Desktop);
        engine.mode = Mode::Gaming;
        engine.mode_since_ms = 4_242;
        engine.refault_factor_permille = 617;
        engine.hardware_applied = true;
        engine.thermal_throttled = true;
        assert_eq!(engine.mode(), Mode::Gaming);
        assert_eq!(engine.mode_since_ms(), 4_242);
        assert_eq!(engine.refault_factor_permille(), 617);
        assert!(engine.hardware_applied());
        assert!(engine.thermal_throttled());
    }

    #[test]
    fn stutter_expiry_tracks_cpu_and_io_fields_independently() {
        let mut engine = PolicyEngine::new(test_cfg());
        let scope = "app.slice/bg.scope";

        engine.set_stutter_expiry(scope, true, 5_000);
        assert_eq!(engine.stutter_clamp_expiry.len(), 1);
        let fields = engine.stutter_clamp_expiry.get(scope).unwrap();
        assert_eq!(fields[0].map(|e| e.deadline_ms), Some(5_000));
        assert_eq!(fields[0].map(|e| e.attempts), Some(0));
        assert!(fields[1].is_none());

        engine.set_stutter_expiry(scope, false, 7_000);
        let fields = engine.stutter_clamp_expiry.get(scope).unwrap();
        assert_eq!(fields[0].map(|e| e.deadline_ms), Some(5_000));
        assert_eq!(fields[1].map(|e| e.deadline_ms), Some(7_000));

        // Removing one field keeps the other and keeps the scope entry.
        engine.remove_stutter_expiry_field(scope, true);
        let fields = engine.stutter_clamp_expiry.get(scope).unwrap();
        assert!(fields[0].is_none());
        assert!(fields[1].is_some());

        // Removing the last field drops the scope entirely, so a stale
        // retry cannot outlive the clamp it belongs to.
        engine.remove_stutter_expiry_field(scope, false);
        assert!(engine.stutter_clamp_expiry.is_empty());

        // Removing an unknown scope is a no-op, not a panic.
        engine.remove_stutter_expiry_field("app.slice/unseen.scope", true);
        assert!(engine.stutter_clamp_expiry.is_empty());
    }

    #[test]
    fn release_stutter_cpuset_is_a_noop_without_an_installed_clamp() {
        let mut engine = PolicyEngine::new(test_cfg());
        // Nothing was ever clamped for this scope: the release must be a
        // success without touching the cgroup manager or the topology map.
        assert!(engine.release_stutter_cpuset("app.slice/bg.scope"));
        assert!(engine.stutter_cpuset_scopes.is_empty());
        assert!(engine.topo_steered_scopes.is_empty());
    }

    #[test]
    fn clamp_eligibility_separates_indexer_deferrable_and_plain_background() {
        let mut engine = PolicyEngine::new(test_cfg());
        engine
            .active_roles
            .push(("app.slice/indexer.scope".into(), Role::Indexer));
        engine
            .active_roles
            .push(("app.slice/defer.scope".into(), Role::Background));
        engine
            .deferrable_scopes
            .insert("app.slice/defer.scope".into());
        engine
            .active_roles
            .push(("app.slice/visible.scope".into(), Role::Background));
        engine
            .active_roles
            .push(("app.slice/game.scope".into(), Role::Game));
        engine
            .active_roles
            .push(("app.slice/prot.scope".into(), Role::Protected));

        // Hard clamps: Indexer and unanimously deferrable Background only.
        assert!(engine.hard_clamp_eligible("app.slice/indexer.scope"));
        assert!(engine.hard_clamp_eligible("app.slice/defer.scope"));
        assert!(!engine.hard_clamp_eligible("app.slice/visible.scope"));
        assert!(!engine.hard_clamp_eligible("app.slice/game.scope"));
        assert!(!engine.hard_clamp_eligible("app.slice/prot.scope"));
        assert!(!engine.hard_clamp_eligible("app.slice/absent.scope"));

        // ordinary_background is exactly the visible-window case: a plain
        // Background scope that is not unanimously deferrable.
        assert!(engine.ordinary_background("app.slice/visible.scope"));
        assert!(!engine.ordinary_background("app.slice/defer.scope"));
        assert!(!engine.ordinary_background("app.slice/indexer.scope"));
        assert!(!engine.ordinary_background("app.slice/absent.scope"));
    }

    // RULE single-dose-arbiter / audit-2026-12-20 P1-1: the predictive-PSI
    // trim must pick its target through the same eligibility gate as every
    // other hard memory dose, and it must not fire while a chronic refault
    // caused by an earlier dose is already measured (the halt latch alone
    // never catches a slow burn).
    #[test]
    fn predictive_psi_only_trims_hard_clamp_eligible_scopes() {
        let mut engine = gaming_engine();
        engine
            .active_roles
            .push(("app.slice/defer.scope".into(), Role::Background));
        engine
            .deferrable_scopes
            .insert("app.slice/defer.scope".into());
        engine
            .active_roles
            .push(("app.slice/visible.scope".into(), Role::Background));
        engine
            .active_roles
            .push(("app.slice/game.scope".into(), Role::Game));

        // The eligibility itself: only the deferrable scope passes.
        assert!(engine.hard_clamp_eligible("app.slice/defer.scope"));
        assert!(!engine.hard_clamp_eligible("app.slice/visible.scope"));
        assert!(!engine.hard_clamp_eligible("app.slice/game.scope"));
    }

    #[test]
    fn predictive_psi_gates_off_during_chronic_refault() {
        let root = std::env::temp_dir().join(format!("syszen-predpsi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for rel in ["app.slice/visible.scope", "app.slice/defer.scope"] {
            write_io_scope(&root, rel);
            fs::write(root.join(rel).join("memory.reclaim"), "0").unwrap();
        }
        let reclaim_of = |rel: &str| {
            fs::read_to_string(root.join(rel).join("memory.reclaim")).unwrap_or_default()
        };
        let procs = vec![
            proc_entry(401, "browser", "app.slice/visible.scope", 900_000),
            proc_entry(402, "indexer", "app.slice/defer.scope", 400_000),
        ];
        let roles = vec![Role::Background, Role::Background];
        let mut m = metrics(4_096);
        m.psi_mem.full_total_us = 500_000;

        let make = |refault: u64| {
            let mut cfg = test_cfg();
            cfg.dry_run = false;
            let mut engine = PolicyEngine::new(cfg);
            engine.predictive_gain_x1000 = 4_000;
            engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * GIB);
            engine.mode = Mode::Gaming;
            engine.workload_phase = WorkloadPhase::Gameplay;
            engine.active_roles = vec![
                ("app.slice/visible.scope".into(), Role::Background),
                ("app.slice/defer.scope".into(), Role::Background),
            ];
            engine
                .deferrable_scopes
                .insert("app.slice/defer.scope".into());
            engine.refault_per_gib_x1000 = refault;
            // A hot forecast: high EWMA so err >= 2 and a dose is wanted.
            engine.pred_prev_psi = Some((0, m.psi_mem.full_total_us));
            engine.pred_psi_ewma = 60.0;
            engine.pred_psi_slope = 0.0;
            engine
        };

        // 1) Chronic refault > 80 pauses the dose for everybody.
        let mut paused = make(120);
        paused.update_predictive_psi(11_000, &m, &procs, &roles);
        assert_eq!(
            reclaim_of("app.slice/defer.scope"),
            "0",
            "a chronic refault pause blocks even an eligible scope"
        );

        // 2) With the pause clear the eligible scope is trimmed, the ordinary
        //    Background scope (possible second-monitor window) never is.
        fs::write(
            root.join("app.slice/defer.scope").join("memory.reclaim"),
            "0",
        )
        .unwrap();
        let mut clear = make(0);
        clear.update_predictive_psi(11_000, &m, &procs, &roles);
        assert_ne!(
            reclaim_of("app.slice/defer.scope"),
            "0",
            "a hard-clamp-eligible scope receives the dose once the gate is clear"
        );
        assert_eq!(
            reclaim_of("app.slice/visible.scope"),
            "0",
            "the ordinary Background scope stays untouched regardless"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn scope_sustained_active_needs_a_recent_not_stale_delta() {
        let mut engine = PolicyEngine::new(test_cfg());
        let scope = "app.slice/bg.scope";
        let counters = crate::cgroup::ScopeCounters::default();

        engine.scope_counters.insert(
            scope.to_string(),
            ScopeCounterState {
                prev: counters,
                prev_ms: 0,
                last_delta: Some(ScopeDelta::default()),
                last_delta_ms: 9_000,
                sustained_active: true,
            },
        );
        // Recent delta and sustained flag: active.
        assert!(engine.scope_sustained_active(scope, 20_000));
        // A gap wider than 15 s makes the old delta irrelevant so a scope
        // that went quiet stops counting as sustained.
        assert!(!engine.scope_sustained_active(scope, 24_001));
        // Clocks that go backwards saturate to zero instead of panicking.
        assert!(engine.scope_sustained_active(scope, 1_000));
        // Unknown scope: never active.
        assert!(!engine.scope_sustained_active("app.slice/absent.scope", 20_000));
    }

    #[test]
    fn action_and_reclaim_backoff_tables_expire_and_cap() {
        let mut engine = PolicyEngine::new(test_cfg());
        let action_key = (
            "sober".to_string(),
            "cpu_runqueue_contention".to_string(),
            "cpu_weight_clamp".to_string(),
        );

        // A non-suppressed outcome never arms a backoff.
        engine.record_suppressed_backoff(action_key.clone(), 1_000, "applied");
        assert!(!engine.action_backoff_active(&action_key, 1_000));
        assert!(engine.action_backoff.is_empty());

        engine.record_suppressed_backoff(action_key.clone(), 1_000, "suppressed");
        let first = engine.action_backoff.get(&action_key).unwrap();
        assert_eq!(first.attempts, 1);
        assert_eq!(first.next_ms, 61_000);
        assert!(engine.action_backoff_active(&action_key, 60_999));
        assert!(!engine.action_backoff_active(&action_key, 61_000));

        // Repeated suppression doubles the delay up to a 15 minute cap.
        let mut now = 1_000;
        for expected in [120_000u64, 240_000, 480_000, 900_000, 900_000] {
            now += 1;
            engine.record_suppressed_backoff(action_key.clone(), now, "suppressed");
            let state = engine.action_backoff.get(&action_key).unwrap();
            assert_eq!(state.next_ms, now + expected);
        }

        let reclaim_key = ("app.slice/bg.scope".to_string(), "anon".to_string());
        engine.record_reclaim_failure(reclaim_key.clone(), 5_000);
        let state = engine.reclaim_backoff.get(&reclaim_key).unwrap();
        assert_eq!(state.attempts, 1);
        assert_eq!(state.next_ms, 15_000);
        assert!(engine.reclaim_backoff_active(&reclaim_key, 14_999));
        assert!(!engine.reclaim_backoff_active(&reclaim_key, 15_000));

        // Six failures make the target permanently unsuitable.
        let mut now = 5_000;
        for _ in 0..5 {
            now += 1;
            engine.record_reclaim_failure(reclaim_key.clone(), now);
        }
        let state = engine.reclaim_backoff.get(&reclaim_key).unwrap();
        assert_eq!(state.attempts, 6);
        assert_eq!(state.next_ms, u64::MAX);
        assert!(engine.reclaim_backoff_active(&reclaim_key, u64::MAX - 1));
        // Unknown keys are never backed off.
        assert!(!engine
            .reclaim_backoff_active(&("app.slice/absent".to_string(), "file".to_string()), 1,));
    }

    // Workload-phase detection, refault latch and predictive PSI are the
    // three state machines that turn raw metrics into doses. They are pure
    // bookkeeping over `SystemMetrics`, so they can be driven directly.
    fn phase_metrics(read_bytes: u64, majflt: u64, gpu_busy: i32) -> SystemMetrics {
        let mut metrics = SystemMetrics::default();
        metrics.mem.total_kb = 16 * 1024 * 1024;
        metrics.mem.avail_kb = 8 * 1024 * 1024;
        metrics.nvmes = vec![crate::metrics::NvmeInfo {
            name: "nvme0n1".to_string(),
            read_bytes,
            ..Default::default()
        }];
        metrics.vmstat.pgmajfault = majflt;
        metrics.gpus = vec![crate::metrics::GpuInfo {
            gpu_busy_pct: gpu_busy,
            vram_total_b: 8 * 1024 * 1024 * 1024,
            vram_used_b: 2 * 1024 * 1024 * 1024,
            ..Default::default()
        }];
        metrics
    }

    #[test]
    fn workload_phase_needs_a_sustained_signal_and_resets_in_desktop() {
        let mut engine = PolicyEngine::new(test_cfg());
        // Desktop short-circuits before it looks at any process.
        engine.mode = Mode::Desktop;
        engine.update_workload_phase(1_000, &phase_metrics(0, 0, 0), &[], &[]);
        assert_eq!(engine.workload_phase, WorkloadPhase::Desktop);
        assert!(engine.phase_cand.is_none());

        // Gaming seeds the first sample as Gameplay instead of guessing.
        engine.mode = Mode::Gaming;
        let idle = phase_metrics(0, 0, 0);
        engine.update_workload_phase(1_000, &idle, &[], &[]);
        assert_eq!(engine.workload_phase, WorkloadPhase::Gameplay);
        assert!(engine.phase_prev.is_some());

        // A one-shot read burst only becomes the candidate; the phase needs
        // its dwell window before it flips.
        let heavy = phase_metrics(4 * 1024 * 1024 * 1024, 5_000, 10);
        engine.update_workload_phase(3_000, &heavy, &[], &[]);
        assert_eq!(
            engine.workload_phase,
            WorkloadPhase::Gameplay,
            "the phase must not flip on the first busy sample"
        );
        assert_eq!(
            engine.phase_cand.map(|(p, _)| p),
            Some(WorkloadPhase::Loading)
        );

        // Sustained loading past the persist window flips the phase; the
        // dwell of the previous phase is already satisfied by then.
        engine.update_workload_phase(4_000, &heavy, &[], &[]);
        engine.update_workload_phase(6_000, &heavy, &[], &[]);
        assert_eq!(
            engine.workload_phase,
            WorkloadPhase::Loading,
            "a sustained read burst becomes Loading"
        );
        assert!(engine.phase_cand.is_none());
    }

    #[test]
    fn refault_halt_latches_for_a_while_and_needs_a_cool_down() {
        let mut engine = PolicyEngine::new(test_cfg());
        engine.current_now_ms = 10_000;
        let mut metrics = SystemMetrics::default();
        metrics.vmstat.workingset_refault_anon = 0;
        assert!(!engine.refault_halt_active());
        engine.update_refault_halt(10_000, &metrics);
        assert!(engine.refault_prev_rate.is_some());

        // Only a sustained refault storm (>100 pages/s) latches the halt.
        metrics.vmstat.workingset_refault_anon = 1_000;
        engine.update_refault_halt(11_000, &metrics);
        assert_eq!(
            engine.predictive_gain_x1000, 1_000,
            "a single burst must not halve the gain yet"
        );
        metrics.vmstat.workingset_refault_anon = 3_000;
        engine.current_now_ms = 13_500;
        engine.update_refault_halt(13_500, &metrics);
        assert_eq!(
            engine.predictive_gain_x1000, 500,
            "two seconds of storm halve the predictive gain"
        );
        assert!(
            engine.refault_halt_active(),
            "the halt stays latched after a storm"
        );

        // It clears only after the halt window and a cool-down.
        engine.current_now_ms = 70_000;
        metrics.vmstat.workingset_refault_anon = 3_100;
        engine.update_refault_halt(70_000, &metrics);
        assert!(!engine.refault_halt_active());
    }

    #[test]
    fn predictive_psi_is_gated_off_in_dry_run_and_under_pressure_holds() {
        let mut engine = PolicyEngine::new(test_cfg());
        // dry_run gates the whole controller off, so nothing is reclaimed.
        engine.mode = Mode::Gaming;
        engine.workload_phase = WorkloadPhase::Gameplay;
        let mut metrics = SystemMetrics::default();
        metrics.psi_mem.full_total_us = 0;
        engine.update_predictive_psi(1_000, &metrics, &[], &[]);
        assert!(engine.pred_prev_psi.is_some());
        metrics.psi_mem.full_total_us = 5_000_000;
        engine.update_predictive_psi(3_000, &metrics, &[], &[]);
        assert_eq!(engine.pred_last_trim_ms, 0, "dry-run must not reclaim");

        // With the controller armed the forecast still needs a real error.
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        let mut engine = PolicyEngine::new(cfg);
        engine.mode = Mode::Gaming;
        engine.workload_phase = WorkloadPhase::Gameplay;
        engine.update_predictive_psi(1_000, &metrics, &[], &[]);
        metrics.psi_mem.full_total_us = 0;
        engine.update_predictive_psi(3_000, &metrics, &[], &[]);
        assert_eq!(
            engine.pred_last_trim_ms, 0,
            "no reclamation without a rising PSI forecast"
        );

        // A latched refault halt overrides everything else.
        engine.refault_halt_until_ms = 100_000;
        engine.current_now_ms = 5_000;
        assert!(engine.refault_halt_active());
    }

    #[test]
    fn memory_high_reset_waits_for_headroom_and_skips_in_dry_run() {
        let mut engine = PolicyEngine::new(test_cfg());
        // Nothing clamped: no timer accumulates.
        engine.maybe_reset_memory_high(1_000, &metrics(8_000), 8_000);
        assert!(engine.unclamp_good_since_ms.is_none());
        // Dry-run never resets a clamp it never installed.
        engine
            .clamped_cgroups
            .insert("app.slice/demo.scope".to_string());
        engine.maybe_reset_memory_high(2_000, &metrics(8_000), 8_000);
        assert!(engine.unclamp_good_since_ms.is_none());
        assert_eq!(engine.clamped_cgroups.len(), 1);
        // try_reclaim is a no-op while dry-run is on.
        assert!(!engine.try_reclaim("app.slice/demo.scope", 8 * 1024 * 1024));
    }

    #[test]
    fn ordinary_background_profile_is_capped_at_balanced() {
        let active = ScopeDelta {
            dt_ms: 10_000,
            cpu_usage_us: 2_000_000,
            ..ScopeDelta::default()
        };
        assert_eq!(
            background_profile(Aggressiveness::Aggressive, false),
            Aggressiveness::Balanced
        );
        assert_eq!(
            background_profile(Aggressiveness::Extreme, false),
            Aggressiveness::Balanced
        );
        assert_eq!(
            background_profile(Aggressiveness::Aggressive, true),
            Aggressiveness::Aggressive
        );
        assert_eq!(
            background_profile(Aggressiveness::Extreme, true),
            Aggressiveness::Extreme
        );
        let idle = ScopeDelta {
            dt_ms: 10_000,
            cpu_usage_us: 100_000,
            ..ScopeDelta::default()
        };
        let heavy = ScopeDelta {
            dt_ms: 10_000,
            cpu_usage_us: 40_000_000,
            io_write_bytes: 20 * MIB,
            ..ScopeDelta::default()
        };
        assert!(sustained_active_background(&active, false));
        let borderline = ScopeDelta {
            dt_ms: 10_000,
            cpu_usage_us: 1_200_000,
            ..ScopeDelta::default()
        };
        assert!(!sustained_active_background(&borderline, false));
        assert!(sustained_active_background(&borderline, true));
        assert!(!sustained_active_background(&idle, true));
        assert!(!sustained_active_background(&heavy, true));
        assert_eq!(stutter_weight_dose(100, 20, 1), Some(20));
        assert_eq!(stutter_weight_dose(20, 20, 1), Some(10));
        assert_eq!(stutter_weight_dose(5, 20, 1), Some(2));
        assert_eq!(stutter_weight_dose(1, 20, 1), None);
        // Ordinary Background floors: a dose may land on the floor but
        // never below it, so an already-floored weight is left alone.
        assert_eq!(stutter_weight_dose(100, 20, 20), Some(20));
        assert_eq!(stutter_weight_dose(20, 20, 20), None);
        assert_eq!(stutter_weight_dose(100, 40, 40), Some(40));
        assert_eq!(stutter_weight_dose(40, 40, 40), None);

        let root =
            std::env::temp_dir().join(format!("syszen-policy-active-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for rel in ["app.slice/active.scope", "app.slice/idle.scope"] {
            write_io_scope(&root, rel);
        }
        let mut cfg = test_cfg();
        cfg.dry_run = false;
        cfg.aggressiveness = Aggressiveness::Aggressive;
        let mut engine = PolicyEngine::new(cfg);
        engine.cgroup_mgr = CgroupManager::with_root_and_ram(root.clone(), 32 * GIB);
        engine.mode = Mode::Gaming;
        engine.scope_counters.insert(
            "app.slice/active.scope".to_string(),
            ScopeCounterState {
                prev: ScopeCounters::default(),
                prev_ms: 0,
                last_delta: Some(active),
                last_delta_ms: 10_000,
                sustained_active: true,
            },
        );
        let procs = vec![
            proc_entry(101, "customapp", "app.slice/active.scope", 500_000),
            proc_entry(102, "customapp2", "app.slice/idle.scope", 500_000),
        ];
        let roles: Vec<Role> = procs.iter().map(|p| engine.role_for(p)).collect();
        engine.apply_roles(10_000, &metrics(16_384), &procs, &roles, true);
        assert_eq!(
            fs::read_to_string(root.join("app.slice/active.scope/cpu.weight")).unwrap(),
            "20"
        );
        assert_eq!(
            fs::read_to_string(root.join("app.slice/active.scope/io.weight")).unwrap(),
            "20"
        );
        assert_eq!(
            fs::read_to_string(root.join("app.slice/active.scope/cpu.uclamp.max")).unwrap(),
            "50.00"
        );
        assert_eq!(
            fs::read_to_string(root.join("app.slice/idle.scope/cpu.weight")).unwrap(),
            "20"
        );
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn janitor_due_and_continuation_respect_schedule_and_progress() {
        // A live pending deadline wins over the six-hour cadence.
        assert!(janitor_run_due(Some(5_000), Some(0), 5_000));
        assert!(!janitor_run_due(Some(5_000), Some(0), 4_999));
        // Without a pending deadline the cadence applies.
        assert!(!janitor_run_due(None, None, 1_000_000));
        assert!(!janitor_run_due(None, Some(1_000), 1_000 + CLEAN_MS - 1));
        assert!(janitor_run_due(None, Some(1_000), 1_000 + CLEAN_MS));
        // Only a pass that both truncated and did real work continues soon.
        let progressed = CleanStats {
            truncated: true,
            files_removed: 3,
            dirs_removed: 0,
            ..Default::default()
        };
        assert_eq!(janitor_continuation_at(progressed, 10_000), Some(70_000));
        let no_progress = CleanStats {
            truncated: true,
            ..Default::default()
        };
        assert_eq!(janitor_continuation_at(no_progress, 10_000), None);
        let complete = CleanStats {
            files_removed: 9,
            ..Default::default()
        };
        assert_eq!(janitor_continuation_at(complete, 10_000), None);
    }

    #[test]
    fn disk_io_totals_sum_every_nvme_and_saturate() {
        let mut metrics = SystemMetrics::default();
        assert_eq!(disk_io_totals(&metrics), (0, 0));
        metrics.nvmes = vec![
            crate::metrics::NvmeInfo {
                name: "nvme0n1".to_string(),
                io_ticks_ms: 40,
                read_bytes: 1_000,
                write_bytes: 2_000,
                ..Default::default()
            },
            crate::metrics::NvmeInfo {
                name: "nvme1n1".to_string(),
                io_ticks_ms: 2,
                read_bytes: 7,
                write_bytes: 3,
                ..Default::default()
            },
        ];
        assert_eq!(disk_io_totals(&metrics), (3_010, 42));
        // Saturation, not overflow, on absurd hardware counters.
        metrics.nvmes[0].read_bytes = u64::MAX;
        assert_eq!(disk_io_totals(&metrics).0, u64::MAX);
    }

    #[test]
    fn anon_attribution_prefers_smaps_over_total_pss() {
        // smaps_rollup reports Pss_Anon: it is already resident-anon only,
        // so SwapPss must never be subtracted again.
        let with_smaps = ProcEntry {
            pss_kb: 500,
            pss_anon_kb: 300,
            pss_file_kb: 150,
            pss_shmem_kb: 50,
            swap_pss_kb: 999,
            ..Default::default()
        };
        assert_eq!(attributed_anon_kb(&with_smaps), 300);
        // Without smaps data fall back to resident Pss, not Pss minus swap.
        let without_smaps = ProcEntry {
            pss_kb: 500,
            swap_pss_kb: 400,
            ..Default::default()
        };
        assert_eq!(attributed_anon_kb(&without_smaps), 500);
    }

    #[test]
    fn madv_dose_is_bounded_by_budget_and_anon_residency() {
        // Requested below both caps is honoured.
        assert_eq!(madv_bytes(1_024, 500, 10_000, 1), 500);
        // The budget caps a larger request.
        assert_eq!(madv_bytes(1_024, 50_000, 4_096, 1), 4_096);
        // Anon residency (in KiB) caps an over-large request in bytes.
        assert_eq!(madv_bytes(2, 50_000, 1 << 20, 1), 2_048);
        // A dose below the minimum becomes zero instead of a token shave.
        assert_eq!(madv_bytes(1_024, 100, 10_000, 4_096), 0);
        assert_eq!(madv_bytes(0, 4_096, 4_096, 1), 0);
    }

    #[test]
    fn helper_backoff_blocks_until_deadline_but_never_blocks_restore() {
        let mut apply = HelperRequest::new(HelperCmd::MadvCold);
        apply.max_bytes = 4_096;
        assert!(helper_backoff_blocks(&apply, 1_000, 5_000));
        assert!(!helper_backoff_blocks(&apply, 5_000, 5_000));
        // A hardware restore (boost off) must always get through: it is the
        // path that undoes damage, so backoff can never starve it.
        let restore = HelperRequest::new(HelperCmd::SetGamingHw);
        assert!(restore.is_hw_restore());
        assert!(!helper_backoff_blocks(&restore, 1_000, 5_000));
        // The boost-on variant is a fresh mutation, so backoff does apply.
        let mut boost = HelperRequest::new(HelperCmd::SetGamingHw);
        boost.flags = HW_FLAG_ACTIVE;
        boost.arg0 = 1;
        boost.dma_latency_us = 500;
        boost.watermark_scale = 100;
        assert!(!boost.is_hw_restore());
        assert!(helper_backoff_blocks(&boost, 1_000, 5_000));
    }

    #[test]
    fn pss_refresh_policy_trades_freshness_for_cost_when_calm() {
        assert_eq!(
            pss_refresh_policy(true),
            (PSS_TTL_CALM_MS, PSS_REFRESH_CALM)
        );
        assert_eq!(
            pss_refresh_policy(false),
            (PSS_TTL_ACTIVE_MS, PSS_REFRESH_ACTIVE)
        );
        // The calm cycle must be cheaper: longer TTL and a larger batch.
        // Evaluated at compile time so it stays a hard invariant.
        const { assert!(PSS_TTL_CALM_MS > PSS_TTL_ACTIVE_MS) };
        const { assert!(PSS_REFRESH_CALM > PSS_REFRESH_ACTIVE) };
    }

    #[test]
    fn pss_identity_keeps_cache_on_empty_read_and_drops_it_on_exec() {
        // A failed readlink proves nothing, so the cached identity stands.
        assert!(cached_pss_matches_exe("/usr/bin/old", ""));
        assert!(cached_pss_matches_exe("/usr/bin/same", "/usr/bin/same"));
        // A different successful exec means the PID was reused.
        assert!(!cached_pss_matches_exe("/usr/bin/old", "/usr/bin/new"));
    }

    #[test]
    fn pss_refresh_selection_takes_the_oldest_then_the_largest() {
        // (index, attempted_at_ms, pss_kb)
        let stale = vec![(7, 100, 900), (3, 50, 10), (9, 50, 500), (1, 400, 1_000)];
        // Oldest first; ties broken by larger PSS.
        assert_eq!(select_pss_refreshes(stale.clone(), 2), vec![9, 3]);
        assert_eq!(select_pss_refreshes(stale.clone(), 4), vec![9, 3, 7, 1]);
        assert!(select_pss_refreshes(stale, 0).is_empty());
    }

    #[test]
    fn candidate_score_favours_idle_anonymous_residency() {
        let anon = Candidate {
            pid: 1,
            starttime: 0,
            comm: "anon",
            cgroup: "a",
            role: Role::Background,
            resident_pss_kb: 100,
            anon_pss_kb: 100,
            file_pss_kb: 0,
            idle_ms: 1_000,
        };
        // Candidate borrows its strings, so rebuild rather than clone.
        let file_backed = Candidate {
            pid: 1,
            starttime: 0,
            comm: "anon",
            cgroup: "a",
            role: Role::Background,
            resident_pss_kb: 100,
            anon_pss_kb: 0,
            file_pss_kb: 100,
            idle_ms: 1_000,
        };
        // Anonymous pages are the real MADV_COLD/PAGEOUT target, so the
        // same residency weighs four times more than purely file PSS.
        assert!(anon.score() > file_backed.score());
        assert_eq!(anon.score(), 1_000 * 100);
        assert_eq!(file_backed.score(), 1_000 * 25);
        let idle = Candidate {
            pid: 1,
            starttime: 0,
            comm: "anon",
            cgroup: "a",
            role: Role::Background,
            resident_pss_kb: 100,
            anon_pss_kb: 100,
            file_pss_kb: 0,
            idle_ms: 4_000,
        };
        assert!(idle.score() > anon.score());
    }

    #[test]
    fn ready_room_budget_never_warms_cache_under_scarcity() {
        // Below the pageout floor: paging the cache back in would fight reclaim.
        assert_eq!(ready_room_budget_bytes(1_000, 2_048, 8_192), 0);
        // Between the floors: a small, bounded top-up only.
        assert_eq!(ready_room_budget_bytes(4_096, 2_048, 8_192), 16 * MIB);
        // Comfortable headroom: the full budget.
        assert_eq!(ready_room_budget_bytes(16_384, 2_048, 8_192), 64 * MIB);
    }

    #[test]
    fn due_and_topology_eligibility_follow_their_contracts() {
        assert!(due(None, 0, 1_000));
        assert!(!due(Some(0), 999, 1_000));
        assert!(due(Some(0), 1_000, 1_000));
        // Saturation: a clock that went backwards reads as "not due" and
        // must never panic or spin.
        assert!(!due(Some(5_000), 10, 1_000));
        // Only Indexers and unanimously deferrable Background scopes may be
        // squeezed by topology steering; games, protected and plain
        // background scopes must never be.
        assert!(PolicyEngine::topology_steer_eligible(Role::Indexer, false));
        assert!(PolicyEngine::topology_steer_eligible(
            Role::Background,
            true
        ));
        assert!(!PolicyEngine::topology_steer_eligible(
            Role::Background,
            false
        ));
        assert!(!PolicyEngine::topology_steer_eligible(Role::Game, true));
        assert!(!PolicyEngine::topology_steer_eligible(
            Role::Protected,
            true
        ));
    }

    #[test]
    fn net_guard_records_and_clears_the_applied_state_consistently() {
        let mut engine = gaming_engine();
        assert!(!engine.net_guard_needs_restore());

        let desired = NetGuardDesired {
            interface: "enp9s0".to_string(),
            ifindex: 2,
            priority: true,
            wifi_latency: false,
            rps_mask: 0x00ff,
            bufferbloat_guard: false,
            up_mbps: 0,
            down_mbps: 0,
            scopes: vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-bulk.scope".to_string(),
            ],
        };
        assert!(desired.validate(), "sample desired must be valid");

        let key = desired.canonical_key();
        engine.record_net_guard_desired(&desired, key.clone(), 1_000);
        assert!(
            engine.net_guard_needs_restore(),
            "a recorded key needs restore"
        );
        assert_eq!(engine.net_guard_key, key);
        assert_eq!(engine.net_guard_key_id, desired.key_id());
        assert_eq!(engine.net_guard_interface, "enp9s0");
        assert!(engine.net_guard_priority);
        assert!(!engine.net_guard_wifi_latency);
        assert_eq!(engine.net_guard_rps_mask, 0x00ff);
        assert_eq!(engine.net_guard_scopes, 1);
        assert_eq!(engine.net_guard_last_heartbeat_ms, 1_000);
        assert!(
            engine.net_guard_pending_key.is_empty(),
            "recording clears the debounce"
        );

        // The recorded intent alone is what the clear path owns; the applied
        // and unknown flags belong to the transport outcome and are cleared
        // separately once restore has been confirmed.
        engine.clear_net_guard_recorded_state();
        assert!(!engine.net_guard_needs_restore());
        assert!(engine.net_guard_key.is_empty());
        assert!(engine.net_guard_key_id.is_empty());
        assert!(engine.net_guard_interface.is_empty());
        assert!(!engine.net_guard_priority);
        assert!(!engine.net_guard_wifi_latency);
        assert_eq!(engine.net_guard_rps_mask, 0);
        assert_eq!(engine.net_guard_scopes, 0);
    }

    #[test]
    fn net_guard_needs_restore_tracks_every_outstanding_state_class() {
        let mut engine = gaming_engine();
        // Nothing applied, nothing unknown, no key: nothing to restore.
        assert!(!engine.net_guard_needs_restore());

        engine.net_guard_applied = true;
        assert!(engine.net_guard_needs_restore());
        engine.net_guard_applied = false;

        // An apply whose result is unknown may have mutated the helper.
        engine.net_guard_unknown = true;
        assert!(engine.net_guard_needs_restore());
        engine.net_guard_unknown = false;

        // A recorded key without the applied flag still means ownership.
        engine.net_guard_key = "enp9s0|1|1|0|0|0".to_string();
        assert!(engine.net_guard_needs_restore());
    }

    #[test]
    fn read_fg_hot_cpumask_follows_only_game_processes_with_live_tasks() {
        let engine = gaming_engine();
        // No processes at all: nothing to protect, no hot mask.
        assert_eq!(engine.read_fg_hot_cpumask(&[], &[]), 0);

        // A background process must never feed the foreground mask, even
        // when it is the only one present.
        let bg = proc_entry(99, "bash", "app.slice/app-shell.scope", 1_000);
        assert_eq!(engine.read_fg_hot_cpumask(&[bg], &[Role::Background]), 0);

        // A game process whose /proc entry does not exist cannot produce a
        // mask; the reader must degrade to 0 instead of panicking.
        let gone = proc_entry(i32::MAX - 2, "sober", "app.slice/app-sober.scope", 900_000);
        assert_eq!(engine.read_fg_hot_cpumask(&[gone], &[Role::Game]), 0);

        // The current process is a real, live task tree, so asking for it as
        // the game yields at least the CPU one of its threads runs on.
        let me = proc_entry(
            std::process::id() as i32,
            "syszen-test",
            "app.slice/app-test.scope",
            900_000,
        );
        let mask = engine.read_fg_hot_cpumask(&[me], &[Role::Game]);
        assert_ne!(mask, 0, "a live game task must report its hot CPU");
    }

    #[test]
    fn topology_steering_eligibility_excludes_interactive_background() {
        // Eligibility is Indexer or unanimously deferrable Background only:
        // an interactive Background may be a visible window on Linux, so it
        // must never be pinned into a narrow cpuset "for the game".
        assert!(PolicyEngine::topology_steer_eligible(Role::Indexer, false));
        assert!(PolicyEngine::topology_steer_eligible(Role::Indexer, true));
        assert!(PolicyEngine::topology_steer_eligible(
            Role::Background,
            true
        ));
        assert!(!PolicyEngine::topology_steer_eligible(
            Role::Background,
            false
        ));
        assert!(!PolicyEngine::topology_steer_eligible(Role::Game, true));
        assert!(!PolicyEngine::topology_steer_eligible(
            Role::Protected,
            true
        ));
    }

    #[test]
    fn topology_target_count_shrinks_with_aggressiveness_and_guards_small_machines() {
        use crate::config::Aggressiveness;
        // Tiny partitions are never steered: they have no slack.
        assert_eq!(
            PolicyEngine::topology_bg_target_count(2, Aggressiveness::Aggressive),
            0
        );
        assert_eq!(
            PolicyEngine::topology_bg_target_count(3, Aggressiveness::Balanced),
            0
        );
        // Balanced keeps half, aggressive three eighths, extreme a quarter.
        assert_eq!(
            PolicyEngine::topology_bg_target_count(16, Aggressiveness::Balanced),
            8
        );
        assert_eq!(
            PolicyEngine::topology_bg_target_count(16, Aggressiveness::Aggressive),
            6
        );
        assert_eq!(
            PolicyEngine::topology_bg_target_count(16, Aggressiveness::Extreme),
            4
        );
        // Never zero once the machine is big enough, and never above the total.
        for cpus in 4..=64usize {
            for level in [
                Aggressiveness::Balanced,
                Aggressiveness::Aggressive,
                Aggressiveness::Extreme,
            ] {
                let count = PolicyEngine::topology_bg_target_count(cpus, level);
                assert!(count >= 1, "{cpus} cpus at {level:?} gave 0");
                assert!(count <= cpus, "{cpus} cpus at {level:?} exceeded the total");
            }
        }
    }
}
