use super::clean::{
    candidate_roots, clean_dir_safe_budgeted, CleanBudget, CleanStats, DEFAULT_CLEAN_DELETES,
    DEFAULT_CLEAN_ENTRIES,
};
use super::ffi::*;
use super::power::{ProcessTweaks, TimerResolutionGuard};
use super::probe::{
    collect_metrics_into, collect_procs_into, compute_cpu_pct, is_deferrable_process_cfg,
    is_game_process_cfg, is_protected_process_cfg, visible_window_pids_into, WinProc,
    WinSystemMetrics,
};
use crate::config::{Aggressiveness, Config};
use crate::profile::{normalize_app_key, profiles_path, ProfileStore};
use crate::state::{state_path, ScopeSnapshot, StateSnapshot};
use crate::stutter::{StutterActionKind, StutterIncident, StutterSample, StutterTracker, CAUSES};
use crate::telemetry::{
    compute_responsiveness_risk, telemetry_live_json, FrameTimeMetrics, Phase2Telemetry,
    ResponsivenessInput,
};
use crate::webui::{policy_state_path, stutter_state_path, telemetry_state_path};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::fmt::Write as FmtWrite;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static STOP_EVENT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> BOOL {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
    let ev = STOP_EVENT.load(Ordering::Acquire);
    if !ev.is_null() {
        SetEvent(ev);
    }
    1
}

pub fn data_dir() -> PathBuf {
    if let Some(local) = crate::config::env_dir("LOCALAPPDATA") {
        return local.join("syszen");
    }
    std::env::temp_dir().join("syszen")
}

pub fn lock_path() -> PathBuf {
    data_dir().join("syszen.lock")
}

pub fn incidents_path() -> PathBuf {
    data_dir().join("incidents.jsonl")
}

fn write_rt(p: &Path, body: &str) -> bool {
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = p.with_file_name(format!(
        "{}.tmp.{}",
        p.file_name().and_then(|s| s.to_str()).unwrap_or("syszen"),
        std::process::id()
    ));
    if fs::write(&tmp, body)
        .and_then(|()| fs::rename(&tmp, p))
        .is_ok()
    {
        return true;
    }
    let _ = fs::remove_file(&tmp);
    false
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_mono_ms() -> u64 {
    unsafe { GetTickCount64() }
}

fn sorted_top_indices(procs: &[WinProc], indices: &mut Vec<usize>) {
    indices.clear();
    indices.extend(0..procs.len());
    indices.sort_by_key(|&idx| std::cmp::Reverse(procs[idx].working_set_kb));
}

#[derive(Clone, Copy, Default)]
struct ProcFlags {
    game: bool,
    protected: bool,
    deferrable: bool,
}

fn classify_procs(
    procs: &[WinProc],
    cfg: &Config,
    self_pid: u32,
    flags: &mut Vec<ProcFlags>,
) -> bool {
    flags.clear();
    flags.reserve(procs.len());
    let mut game_active = false;
    for p in procs {
        let game = is_game_process_cfg(p, &cfg.game_whitelist);
        game_active |= game;
        // Protected is only consulted for non-game processes, deferrable
        // only for non-protected ones outside dry-run; every consumer
        // (restore, trim, snapshot kind, stutter candidate) checks game
        // first, so skipping the unused checks changes no decision.
        let protected = !game && is_protected_process_cfg(p, self_pid, &cfg.protect_whitelist);
        let deferrable = !cfg.dry_run
            && !game
            && !protected
            && is_deferrable_process_cfg(p, &cfg.deferrable_whitelist);
        flags.push(ProcFlags {
            game,
            protected,
            deferrable,
        });
    }
    game_active
}

fn windows_clean_due(
    enable_janitor: bool,
    gaming_mode: bool,
    now_ms: u64,
    last_clean_ms: u64,
    pending_clean_at_ms: Option<u64>,
) -> bool {
    enable_janitor
        && !gaming_mode
        && match pending_clean_at_ms {
            Some(due_ms) => now_ms >= due_ms,
            None => now_ms.saturating_sub(last_clean_ms) >= 6 * 60 * 60 * 1000,
        }
}

fn windows_clean_continuation_at(stats: CleanStats, now_ms: u64) -> Option<u64> {
    // Continue a truncated pass soon only when it made progress; a tree
    // that is merely too deep or has nothing old must not be rescanned
    // every minute.
    (stats.truncated && stats.files_removed.saturating_add(stats.dirs_removed) > 0)
        .then_some(now_ms.saturating_add(60_000))
}

fn trim_attempt_budget(profile: Aggressiveness) -> usize {
    // Thresholds and cooldowns are unchanged; this only spreads the
    // EmptyWorkingSet calls across ticks instead of trimming every
    // eligible process in one pass.
    match profile {
        Aggressiveness::Balanced => 4,
        Aggressiveness::Aggressive => 8,
        Aggressiveness::Extreme => 16,
    }
}

fn background_priority(
    profile: Aggressiveness,
    gaming_mode: bool,
    deferrable: bool,
) -> Option<u32> {
    match (profile, gaming_mode, deferrable) {
        (Aggressiveness::Balanced, _, true) => Some(BELOW_NORMAL_PRIORITY_CLASS),
        (Aggressiveness::Balanced, _, false) => None,
        (Aggressiveness::Aggressive, true, true) => Some(IDLE_PRIORITY_CLASS),
        (Aggressiveness::Aggressive, false, true) => Some(BELOW_NORMAL_PRIORITY_CLASS),
        (Aggressiveness::Aggressive, true, false) => Some(BELOW_NORMAL_PRIORITY_CLASS),
        (Aggressiveness::Aggressive, false, false) => None,
        (Aggressiveness::Extreme, _, true) => Some(IDLE_PRIORITY_CLASS),
        (Aggressiveness::Extreme, _, false) => Some(BELOW_NORMAL_PRIORITY_CLASS),
    }
}

fn background_eco_qos(profile: Aggressiveness, deferrable: bool) -> bool {
    deferrable || profile != Aggressiveness::Balanced
}

fn write_incident(m: &WinSystemMetrics, procs: &[WinProc], mode: &str, reason: &str) {
    let mut sorted = Vec::with_capacity(procs.len());
    sorted_top_indices(procs, &mut sorted);
    let avail_kb = m.mem.avail_phys_bytes / 1024;
    let mut line = String::with_capacity(512);
    let _ = write!(
        line,
        r#"{{"ts":{},"mode":"{}","reason":"{}","psi_mem_full_total_us":0,"psi_io_full_total_us":0,"mem_avail_kb":{},"zram_used_kb":0,"swap_disk_kb":0,"refault_anon":0,"gpu_busy":-1,"gpu_vram_mb":0,"procs":["#,
        now_unix_secs(),
        mode,
        reason,
        avail_kb,
    );
    for (i, &idx) in sorted.iter().take(5).enumerate() {
        let p = &procs[idx];
        if i > 0 {
            line.push(',');
        }
        let _ = write!(line, r#"{{"pid":{},"comm":""#, p.pid);
        for ch in p.name.chars() {
            line.push(if ch == '"' { '\'' } else { ch });
        }
        let _ = write!(
            line,
            r#"","rss_kb":{},"pss_kb":{},"swap_pss_kb":0,"oom_score_adj":0}}"#,
            p.working_set_kb, p.private_kb
        );
    }
    line.push_str("]}\n");
    append_incident_line(&line);
}

fn append_incident_line(line: &str) {
    static LAST_ERROR: Mutex<Option<Instant>> = Mutex::new(None);
    let path = incidents_path();
    if let Err(e) = append_incident_line_to(&path, line) {
        let report = incident_error_due(&mut LAST_ERROR.lock().unwrap(), Instant::now());
        if report {
            eprintln!("syszen: incident journal {}: {e}", path.display());
        }
    }
}

fn incident_error_due(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_some_and(|previous| now.duration_since(previous) < Duration::from_secs(60)) {
        return false;
    }
    *last = Some(now);
    true
}

fn append_incident_line_to(path: &Path, line: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::metadata(path) {
        Ok(meta) if meta.len() > 512 * 1024 => {
            let mut rotated = path.as_os_str().to_os_string();
            rotated.push(".1");
            fs::rename(path, PathBuf::from(rotated))
                .map_err(|e| io::Error::new(e.kind(), format!("rotation failed: {e}")))?;
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}

fn write_stutter_incident(mode: &str, inc: &StutterIncident) {
    let action_json = match &inc.action_taken {
        Some(a) => format!(r#""{}""#, a.replace('"', "'")),
        None => "null".to_string(),
    };
    let outcome_json = match inc.outcome_pct {
        Some(pct) if pct.is_finite() => format!("{pct:.2}"),
        _ => "null".to_string(),
    };
    let line = format!(
        r#"{{"type":"stutter_dna","ts":{},"mode":"{}","reason":"stutter_dna","top_cause":"{}","dur_ms":{},"peak_stall_ms":{:.2},"confidence":{:.3},"target_pid":{},"target_name":"{}","shares":[{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4}],"unknown":{:.4},"action":{},"outcome_pct":{},"psi_mem_full_total_us":0,"psi_io_full_total_us":0,"mem_avail_kb":0,"zram_used_kb":0,"swap_disk_kb":0,"refault_anon":0,"gpu_busy":-1,"gpu_vram_mb":0}}"#,
        now_unix_secs(),
        mode,
        inc.top_cause.replace('"', "'"),
        inc.dur_ms,
        inc.peak_stall_ms,
        inc.confidence,
        inc.target_pid,
        inc.target_name.replace('"', "'"),
        inc.weighted_shares[0],
        inc.weighted_shares[1],
        inc.weighted_shares[2],
        inc.weighted_shares[3],
        inc.weighted_shares[4],
        inc.weighted_shares[5],
        inc.weighted_shares[6],
        inc.weighted_unknown,
        action_json,
        outcome_json,
    );
    append_incident_line(&(line + "\n"));
}

const DAEMON_MUTEX_NAME: &str = "Local\\syszen-user-daemon";
const DAEMON_STOP_EVENT_NAME: &str = "Local\\syszen-user-daemon-stop";
const DAEMON_DONE_EVENT_NAME: &str = "Local\\syszen-user-daemon-done";
const DAEMON_FAILED_EVENT_NAME: &str = "Local\\syszen-user-daemon-restore-failed";
const WAIT_RESTORE_FAILED: u32 = WAIT_OBJECT_0 + 1;

fn wide_name(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}

pub(super) fn is_running() -> bool {
    let name = wide_name(DAEMON_STOP_EVENT_NAME);
    let raw = unsafe { OpenEventW(SYNCHRONIZE, 0, name.as_ptr()) };
    OwnedHandle::from_raw(raw)
        .is_some_and(|event| unsafe { WaitForSingleObject(event.as_raw(), 0) } == WAIT_TIMEOUT)
}

fn create_daemon_event(name: &str) -> io::Result<OwnedHandle> {
    let wide = wide_name(name);
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, wide.as_ptr()) };
    let error = unsafe { GetLastError() };
    let event =
        OwnedHandle::from_raw(raw).ok_or_else(|| io::Error::from_raw_os_error(error as i32))?;
    // A previous stop client may still hold its event handles. Never reset
    // or signal events that could belong to that daemon instance.
    if error == ERROR_ALREADY_EXISTS {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(event)
}

pub fn stop_daemon() -> i32 {
    let stop_name = wide_name(DAEMON_STOP_EVENT_NAME);
    let stop_raw = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, 0, stop_name.as_ptr()) };
    let Some(stop_event) = OwnedHandle::from_raw(stop_raw) else {
        eprintln!("syszen: Windows daemon is not running (stop event unavailable)");
        return 1;
    };
    let done_name = wide_name(DAEMON_DONE_EVENT_NAME);
    let done_raw = unsafe { OpenEventW(SYNCHRONIZE, 0, done_name.as_ptr()) };
    let done_event = OwnedHandle::from_raw(done_raw);
    let failed_name = wide_name(DAEMON_FAILED_EVENT_NAME);
    let failed_raw = unsafe { OpenEventW(SYNCHRONIZE, 0, failed_name.as_ptr()) };
    let failed_error = unsafe { GetLastError() };
    let failed_event = OwnedHandle::from_raw(failed_raw);
    if unsafe { SetEvent(stop_event.as_raw()) } == 0 {
        eprintln!("syszen: failed to signal Windows daemon stop");
        return 1;
    }
    let Some(done_event) = done_event else {
        eprintln!("syszen: stop was signalled, but daemon completion could not be confirmed");
        return 1;
    };
    let has_restore_status = failed_event.is_some();
    let wait = match failed_event {
        Some(event) => {
            let events = [done_event.as_raw(), event.as_raw()];
            unsafe { WaitForMultipleObjects(events.len() as u32, events.as_ptr(), 0, 15_000) }
        }
        // Older daemons expose only the stop and done events.
        None if failed_error == ERROR_FILE_NOT_FOUND => unsafe {
            WaitForSingleObject(done_event.as_raw(), 15_000)
        },
        None => {
            eprintln!("syszen: stop was signalled, but the restore result is unavailable");
            return 1;
        }
    };
    match wait {
        WAIT_OBJECT_0 if has_restore_status => {
            println!("syszen Windows daemon stopped and restored its tweaks");
            0
        }
        WAIT_OBJECT_0 => {
            println!("syszen Windows daemon stopped (restore result unavailable)");
            0
        }
        WAIT_RESTORE_FAILED => {
            eprintln!("syszen: Windows daemon stopped with incomplete tweak restoration");
            1
        }
        WAIT_TIMEOUT => {
            eprintln!("syszen: Windows daemon did not finish restoring within 15 seconds");
            1
        }
        _ => {
            eprintln!("syszen: failed while waiting for Windows daemon to stop");
            1
        }
    }
}

fn signal_stop_result(done: &OwnedHandle, failed: &OwnedHandle, result: io::Result<()>) -> i32 {
    // Legacy clients interpret the done event as successful restoration.
    let (event, code) = match result {
        Ok(()) => (done, 0),
        Err(e) => {
            eprintln!("syszen: incomplete tweak restoration at shutdown: {e}");
            (failed, 1)
        }
    };
    if unsafe { SetEvent(event.as_raw()) } == 0 {
        eprintln!(
            "syszen: failed to signal daemon stop result: {}",
            last_os_error()
        );
        return 1;
    }
    code
}

pub fn run_daemon(cfg: Config, foreground: bool) -> i32 {
    let mutex_name = wide_name(DAEMON_MUTEX_NAME);
    let mutex_raw = unsafe { CreateMutexW(ptr::null(), 0, mutex_name.as_ptr()) };
    let mutex_error = unsafe { GetLastError() };
    let Some(_instance_mutex) = OwnedHandle::from_raw(mutex_raw) else {
        eprintln!("syszen: failed to create daemon mutex (error {mutex_error})");
        return 1;
    };
    if mutex_error == ERROR_ALREADY_EXISTS {
        eprintln!("syszen: another daemon instance is already running");
        return 1;
    }

    STOP_REQUESTED.store(false, Ordering::SeqCst);
    let events = (|| {
        let failed = create_daemon_event(DAEMON_FAILED_EVENT_NAME)?;
        let done = create_daemon_event(DAEMON_DONE_EVENT_NAME)?;
        // Publish the stop event only once both result events are available.
        let stop = create_daemon_event(DAEMON_STOP_EVENT_NAME)?;
        Ok::<_, io::Error>((stop, failed, done))
    })();
    let (stop_event, failed_event, done_event) = match events {
        Ok(events) => events,
        Err(e) => {
            eprintln!("syszen: failed to create daemon stop events: {e}");
            return 1;
        }
    };
    STOP_EVENT.store(stop_event.as_raw(), Ordering::Release);
    if unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), 1) } == 0 {
        let error = last_os_error();
        STOP_EVENT.store(ptr::null_mut(), Ordering::SeqCst);
        eprintln!("syszen: failed to install console control handler: {error}");
        return signal_stop_result(&done_event, &failed_event, Err(error));
    }

    let self_pid = unsafe { GetCurrentProcessId() };
    let lock = lock_path();
    if let Some(parent) = lock.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&lock, format!("{self_pid}\n"));

    eprintln!(
        "syszen Windows daemon started{} (dry_run={})",
        if foreground { " (foreground)" } else { "" },
        cfg.dry_run
    );
    let mut last_policy_json = String::new();
    // Recovery runs here, after the single-instance mutex and before the
    // first tick. Dry-run gets no journal, so it cannot restore or rewrite
    // leftovers from a real run.
    let mut tweaks = if cfg.dry_run {
        ProcessTweaks::default()
    } else {
        match ProcessTweaks::with_journal(data_dir().join("tweaks.tsv")) {
            Ok(tweaks) => tweaks,
            Err(e) => {
                eprintln!("syszen: tweaks journal recovery failed: {e}");
                unsafe {
                    SetConsoleCtrlHandler(Some(ctrl_handler), 0);
                }
                STOP_EVENT.store(ptr::null_mut(), Ordering::SeqCst);
                let _ = fs::remove_file(&lock);
                return signal_stop_result(&done_event, &failed_event, Err(e));
            }
        }
    };
    let mut profiles = ProfileStore::load_default();
    let mut proc_activity: HashMap<(u32, u64), (u64, u64)> = HashMap::with_capacity(256); // (last_cpu, last_active_ms)
    let mut trim_cooldown: HashMap<(u32, u64), u64> = HashMap::with_capacity(256);
    let mut current_keys: HashSet<(u32, u64)> = HashSet::with_capacity(256);
    let mut metrics = WinSystemMetrics::default();
    let mut procs_buf: Vec<WinProc> = Vec::with_capacity(256);
    let mut visible_pids: HashSet<u32> = HashSet::with_capacity(64);
    let mut snap = StateSnapshot::default();
    let mut proc_flags: Vec<ProcFlags> = Vec::with_capacity(256);
    let mut trim_candidates: Vec<usize> = Vec::with_capacity(256);
    let mut top_indices: Vec<usize> = Vec::with_capacity(256);
    let mut trimmed_events: VecDeque<(u64, u64)> = VecDeque::with_capacity(64);
    let mut cold_bytes_total = 0u64;
    let mut seq = 0u64;
    let mut gaming_mode = false;
    let mut mode_since_ms = now_mono_ms();
    let mut timer_guard: Option<TimerResolutionGuard> = None;
    let mut power_active = false;
    let mut last_clean_ms = mode_since_ms;
    let mut pending_clean_at_ms: Option<u64> = None;
    let mut last_profile_observe_ms = mode_since_ms.saturating_sub(60_000);
    let mut last_profile_save_ms = mode_since_ms.saturating_sub(60_000);
    let mut last_runtime_write_ms = mode_since_ms.saturating_sub(60_000);
    let mut last_policy_check_ms = mode_since_ms.saturating_sub(60_000);
    let mut last_prune_ms = mode_since_ms;
    let mut stutter = StutterTracker::default();
    let foreground_pid = visible_window_pids_into(&mut visible_pids);
    collect_metrics_into(&mut metrics, foreground_pid);
    let mut prev_cpu_times = metrics.cpu_times;
    let mut prev_sample_ms = now_mono_ms();
    let mut win_cpu_cont_us = 0u64;
    let mut win_mem_full_us = 0u64;
    let mut win_mem_some_us = 0u64;
    let mut win_allocstall = 0u64;

    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        let now_ms = now_mono_ms();
        let foreground_pid = visible_window_pids_into(&mut visible_pids);
        collect_metrics_into(&mut metrics, foreground_pid);
        let proc_count = collect_procs_into(&mut procs_buf, &visible_pids, foreground_pid);
        let m = &metrics;
        let procs = &procs_buf[..proc_count];
        let total_mb = (m.mem.total_phys_bytes / (1024 * 1024)).max(512);
        let avail_mb = m.mem.avail_phys_bytes / (1024 * 1024);
        let eff = cfg.effective_thresholds(total_mb);

        let game_active = classify_procs(procs, &cfg, self_pid, &mut proc_flags);
        let battery_guard = cfg.enable_battery_guard && m.on_battery;
        let mut mode_changed = false;
        if game_active != gaming_mode {
            mode_changed = true;
            stutter.cancel_pending_verify(now_ms);
            gaming_mode = game_active;
            mode_since_ms = now_ms;
            if gaming_mode {
                if !cfg.dry_run {
                    if cfg.enable_dma_latency {
                        timer_guard = TimerResolutionGuard::one_ms().ok();
                    }
                    if cfg.enable_gpu_boost && cfg.gpu_profile > 0 && !battery_guard {
                        match tweaks.activate_high_performance() {
                            Ok(_) => power_active = true,
                            Err(e) => {
                                eprintln!("syszen: power scheme boost skipped: {e}")
                            }
                        }
                    }
                }
                write_incident(m, procs, "gaming", "mode_enter_gaming");
                eprintln!("syszen: entered gaming mode");
            } else {
                timer_guard = None;
                power_active = false;
                match tweaks.restore_all() {
                    Ok(()) => {
                        write_incident(m, procs, "desktop", "mode_restore_desktop");
                        eprintln!("syszen: restored desktop mode");
                    }
                    Err(e) => {
                        write_incident(m, procs, "desktop", "mode_restore_desktop_failed");
                        eprintln!("syszen: incomplete tweak restoration on game exit: {e}");
                    }
                }
            }
        }

        let profile_observe_due = now_ms.saturating_sub(last_profile_observe_ms) >= 10_000;
        // One journal write for the whole tick, and none when nothing changed.
        tweaks.begin_batch();
        for (p, flags) in procs.iter().zip(&proc_flags) {
            let key = (p.pid, p.creation_100ns);
            match proc_activity.get_mut(&key) {
                Some((prev_cpu, last_act)) => {
                    if p.cpu_100ns.saturating_sub(*prev_cpu) > 200_000 {
                        *last_act = now_ms;
                    }
                    *prev_cpu = p.cpu_100ns;
                }
                None => {
                    proc_activity.insert(key, (p.cpu_100ns, now_ms));
                }
            }
            if profile_observe_due && p.working_set_kb >= 64 * 1024 {
                profiles.observe(
                    &normalize_app_key(&p.name),
                    p.private_kb.max(p.working_set_kb),
                    now_unix_secs(),
                );
            }
            if !cfg.dry_run {
                if gaming_mode && flags.game {
                    let _ = tweaks.set_priority_saved_at_least(
                        p.pid,
                        p.creation_100ns,
                        ABOVE_NORMAL_PRIORITY_CLASS,
                    );
                    let _ = tweaks.set_eco_qos(p.pid, p.creation_100ns, false);
                } else if flags.game || flags.protected {
                    tweaks.restore_key(p.pid, p.creation_100ns);
                } else {
                    if let Some(priority) =
                        background_priority(cfg.aggressiveness, gaming_mode, flags.deferrable)
                    {
                        let _ =
                            tweaks.set_priority_saved_at_most(p.pid, p.creation_100ns, priority);
                    }
                    let _ = tweaks.set_eco_qos(
                        p.pid,
                        p.creation_100ns,
                        background_eco_qos(cfg.aggressiveness, flags.deferrable),
                    );
                }
            }
        }
        let _ = tweaks.end_batch();
        if profile_observe_due {
            last_profile_observe_ms = now_ms;
        }

        // Working-set trim is profile-scaled and identity-guarded. In
        // Gaming mode only deferrable sync/index/backup work is evacuated;
        // ordinary background apps are squeezed by EcoQoS/priority instead.
        let trim_pressure = avail_mb < eff.low_mem_cold_mb;
        if cfg.enable_madv_cold && !cfg.dry_run && (trim_pressure || gaming_mode) {
            let (min_ws_kb, min_idle_ms, cooldown_ms) = match cfg.aggressiveness {
                Aggressiveness::Balanced => (256 * 1024, 60_000, 60_000),
                Aggressiveness::Aggressive => (128 * 1024, 30_000, 60_000),
                Aggressiveness::Extreme => (64 * 1024, 15_000, 30_000),
            };
            trim_candidates.clear();
            for (idx, (p, flags)) in procs.iter().zip(&proc_flags).enumerate() {
                if flags.protected || flags.game || p.working_set_kb < min_ws_kb {
                    continue;
                }
                if gaming_mode && !flags.deferrable {
                    continue;
                }
                let key = (p.pid, p.creation_100ns);
                let idle_ms = proc_activity
                    .get(&key)
                    .map_or(0, |(_, last)| now_ms.saturating_sub(*last));
                let cooled_down = trim_cooldown
                    .get(&key)
                    .is_none_or(|&t| now_ms.saturating_sub(t) >= cooldown_ms);
                if idle_ms >= min_idle_ms && cooled_down {
                    trim_candidates.push(idx);
                }
            }
            trim_candidates.sort_by_key(|&idx| std::cmp::Reverse(procs[idx].working_set_kb));
            for idx in trim_candidates
                .iter()
                .copied()
                .take(trim_attempt_budget(cfg.aggressiveness))
            {
                let p = &procs[idx];
                let key = (p.pid, p.creation_100ns);
                match ProcessTweaks::trim_working_set(p.pid, p.creation_100ns) {
                    Ok(()) => {
                        trim_cooldown.insert(key, now_ms);
                        let trimmed = p.working_set_kb.saturating_mul(1024) / 4;
                        cold_bytes_total = cold_bytes_total.saturating_add(trimmed);
                        trimmed_events.push_back((now_ms, trimmed));
                    }
                    Err(_) => {
                        // A failing trim must not be retried every tick or
                        // starve the remaining candidates behind it.
                        trim_cooldown.insert(key, now_ms);
                    }
                }
            }
        }

        if windows_clean_due(
            cfg.enable_janitor,
            gaming_mode,
            now_ms,
            last_clean_ms,
            pending_clean_at_ms,
        ) {
            last_clean_ms = now_ms;
            let age = cfg.effective_clean_max_age_days().saturating_mul(86_400);
            let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
            let mut stats = CleanStats::default();
            for (_, path) in candidate_roots() {
                let mut slice = budget.slice(100_000, 20_000);
                if let Ok(s) = clean_dir_safe_budgeted(&path, age, cfg.dry_run, &mut slice) {
                    stats.absorb(s);
                }
                budget.merge_slice(slice);
            }
            pending_clean_at_ms = windows_clean_continuation_at(stats, now_ms);
            if stats.files_removed > 0
                || stats.dirs_removed > 0
                || stats.errors > 0
                || stats.truncated
            {
                eprintln!(
                    "syszen janitor: {} files, {} dirs, {} bytes, {} errors, truncated={} (dry_run={})",
                    stats.files_removed,
                    stats.dirs_removed,
                    stats.bytes_freed,
                    stats.errors,
                    stats.truncated,
                    cfg.dry_run
                );
            }
        }

        if now_ms.saturating_sub(last_prune_ms) >= 60_000 {
            current_keys.clear();
            current_keys.extend(procs.iter().map(|p| (p.pid, p.creation_100ns)));
            proc_activity.retain(|key, _| current_keys.contains(key));
            trim_cooldown.retain(|key, trimmed_at| {
                current_keys.contains(key) && now_ms.saturating_sub(*trimmed_at) < 60_000
            });
            tweaks.retain_keys(|key| current_keys.contains(key));
            last_prune_ms = now_ms;
        }

        if profiles.is_dirty()
            && now_ms.saturating_sub(last_profile_save_ms) >= 60_000
            && profiles.save_atomic(&profiles_path()).is_ok()
        {
            last_profile_save_ms = now_ms;
        }

        while let Some(&(ts, _)) = trimmed_events.front() {
            if now_ms.saturating_sub(ts) > 5 * 60 * 1000 {
                trimmed_events.pop_front();
            } else {
                break;
            }
        }
        let cold_5m: u64 = trimmed_events.iter().map(|(_, b)| *b).sum();

        let runtime_write_interval_ms = if gaming_mode || avail_mb < eff.low_mem_cold_mb {
            cfg.active_poll_ms.max(1_000)
        } else {
            cfg.idle_poll_ms.max(5_000)
        };
        let runtime_write_due = mode_changed
            || now_ms.saturating_sub(last_runtime_write_ms) >= runtime_write_interval_ms;
        // Detection and stutter verification wake at most every 5 s, even
        // when idle_poll_ms is longer; runtime JSON writes use the longer
        // idle interval above.
        let tick_ms = (if gaming_mode || avail_mb < eff.low_mem_cold_mb {
            cfg.active_poll_ms
        } else {
            cfg.idle_poll_ms
        })
        .min(5_000);
        let mut top_indices_ready = false;
        if runtime_write_due {
            seq = seq.saturating_add(1);
            snap.seq = seq;
            snap.pid = self_pid as i32;
            snap.ts_mono_ms = now_ms;
            snap.ts_wall_s = now_unix_secs();
            snap.mode.clear();
            snap.mode
                .push_str(if gaming_mode { "gaming" } else { "desktop" });
            snap.mode_since_mono_ms = mode_since_ms;
            snap.tick_ms = tick_ms;
            snap.mem_total_kb = m.mem.total_phys_bytes / 1024;
            snap.mem_available_kb = m.mem.avail_phys_bytes / 1024;
            snap.learned_profiles = profiles.len();
            snap.advised.cold_bytes_total = cold_bytes_total;
            snap.advised.cold_bytes_5m = cold_5m;
            snap.helper.hw_boost = gaming_mode && (timer_guard.is_some() || power_active);
            snap.helper.pp_profile.clear();
            snap.helper.pp_profile.push_str(&m.power_scheme_name);

            if !top_indices_ready {
                sorted_top_indices(procs, &mut top_indices);
                top_indices_ready = true;
            }
            let mut scope_count = 0usize;
            for &idx in top_indices.iter().take(6) {
                let p = &procs[idx];
                let flags = proc_flags[idx];
                if scope_count == snap.scopes.len() {
                    snap.scopes.push(ScopeSnapshot {
                        unit: String::new(),
                        kind: String::new(),
                        memory_current_kb: 0,
                        memory_low_kb: 0,
                        memory_high_kb: u64::MAX,
                        cpu_weight: 100,
                        uclamp_min_x1000: 0,
                        io_weight: 100,
                        boosted: false,
                        clamped: false,
                    });
                }
                let scope = &mut snap.scopes[scope_count];
                scope.unit.clear();
                scope.unit.push_str(&p.name);
                scope.kind.clear();
                scope.kind.push_str(if flags.game {
                    "game"
                } else if flags.protected {
                    "protected"
                } else {
                    "background"
                });
                scope.memory_current_kb = p.working_set_kb;
                scope.memory_low_kb = 0;
                scope.memory_high_kb = u64::MAX;
                scope.cpu_weight = 100;
                scope.uclamp_min_x1000 = 0;
                scope.io_weight = 100;
                scope.boosted = gaming_mode && flags.game;
                scope.clamped = trim_cooldown
                    .get(&(p.pid, p.creation_100ns))
                    .is_some_and(|&t| now_ms.saturating_sub(t) < 60_000);
                scope_count += 1;
            }
            snap.scopes.truncate(scope_count);
            let _ = snap.write_atomic(&state_path());
            last_runtime_write_ms = now_ms;
        }

        // Windows Stutter DNA sampling + closed-loop verification
        let dt_ms = now_ms.saturating_sub(prev_sample_ms).clamp(50, 10_000) as f64;
        let cpu_pct = compute_cpu_pct(prev_cpu_times, m.cpu_times);
        prev_cpu_times = m.cpu_times;
        prev_sample_ms = now_ms;
        if cpu_pct >= 88.0 {
            let add_us = ((cpu_pct - 85.0) / 15.0 * dt_ms * 250.0) as u64;
            win_cpu_cont_us = win_cpu_cont_us.saturating_add(add_us);
        }
        if avail_mb < eff.low_mem_cold_mb || m.mem.memory_load_pct >= 88 {
            let sev = ((m.mem.memory_load_pct as f64 - 84.0).max(1.0) / 16.0).min(1.5);
            win_mem_some_us = win_mem_some_us.saturating_add((sev * dt_ms * 400.0) as u64);
            if avail_mb < eff.low_mem_pageout_mb || m.mem.memory_load_pct >= 93 {
                win_mem_full_us = win_mem_full_us.saturating_add((sev * dt_ms * 300.0) as u64);
                win_allocstall = win_allocstall.saturating_add(4);
            }
        }
        let fg_target = procs
            .iter()
            .zip(&proc_flags)
            .find(|(_, flags)| flags.game)
            .map(|(p, _)| p)
            .or_else(|| procs.iter().find(|p| p.is_foreground));
        let (tpid, tstart, tname) = fg_target.map_or((0i32, 0u64, String::new()), |p| {
            (p.pid as i32, p.creation_100ns, p.name.clone())
        });
        let fg_app_key = {
            let k = normalize_app_key(&tname);
            if k.is_empty() {
                "system".to_string()
            } else {
                k
            }
        };
        let sample = StutterSample {
            t_mono_ns: now_ms.saturating_mul(1_000_000),
            target_pid: tpid,
            target_starttime: tstart,
            target_name: tname,
            psi_cpu_some_us: win_cpu_cont_us,
            psi_mem_some_us: win_mem_some_us,
            psi_mem_full_us: win_mem_full_us,
            allocstall: win_allocstall,
            pgsteal_direct: win_allocstall.saturating_mul(128),
            psi_irq_supported: false,
            quality: 0.7,
            ..Default::default()
        };
        let shares = stutter.observe(sample, now_ms);
        let now_u = now_unix_secs();
        if let Some(out) = stutter.take_outcome() {
            let key = if out.app_key.is_empty() {
                "system"
            } else {
                out.app_key.as_str()
            };
            profiles.record_policy_outcome(
                key,
                &out.cause,
                out.action.as_str(),
                out.reward_pct,
                out.quality,
                now_u,
            );
        }
        if let Some(rb) = stutter.take_rollback() {
            if !cfg.dry_run {
                if let Some((pid_s, cr_s)) = rb.scope.split_once(':') {
                    if let (Ok(pid), Ok(cr)) = (pid_s.parse::<u32>(), cr_s.parse::<u64>()) {
                        tweaks.restore_priority_key(pid, cr);
                    }
                }
            }
            eprintln!(
                "syszen stutter-verify: rolled back {} on {} ({} stall {:.1}ms -> {:.1}ms)",
                rb.action.as_str(),
                rb.scope,
                rb.cause,
                rb.pre_stall_ms,
                rb.post_stall_ms
            );
        } else if !stutter.is_verifying() && !cfg.dry_run {
            if let Some(cause_idx) = stutter.triggered_cause() {
                let cause = CAUSES[cause_idx];
                if !top_indices_ready {
                    sorted_top_indices(procs, &mut top_indices);
                }
                if let Some(bg) = top_indices
                    .iter()
                    .copied()
                    .find(|&idx| {
                        let p = &procs[idx];
                        let flags = proc_flags[idx];
                        p.pid as i32 != tpid
                            && normalize_app_key(&p.name) != fg_app_key
                            && p.working_set_kb >= 64 * 1024
                            && !p.is_foreground
                            && !flags.protected
                            && !flags.game
                    })
                    .map(|idx| &procs[idx])
                {
                    let scope = format!("{}:{}", bg.pid, bg.creation_100ns);
                    if stutter.can_act(&scope, cause, now_ms) {
                        match cause_idx {
                            0 => {
                                let act = StutterActionKind::CpuClamp;
                                let dec = profiles.policy_decision(
                                    &fg_app_key,
                                    cause,
                                    act.as_str(),
                                    now_u,
                                );
                                if dec.allow {
                                    let prio = if dec.escalation_level >= 1 {
                                        IDLE_PRIORITY_CLASS
                                    } else {
                                        BELOW_NORMAL_PRIORITY_CLASS
                                    };
                                    if tweaks
                                        .set_priority_saved_at_most(bg.pid, bg.creation_100ns, prio)
                                        .is_ok()
                                    {
                                        stutter.record_action_with_verify(
                                            &fg_app_key,
                                            &scope,
                                            cause,
                                            act,
                                            now_ms,
                                        );
                                    }
                                }
                            }
                            1 => {
                                let act = StutterActionKind::DirectReclaim;
                                let dec = profiles.policy_decision(
                                    &fg_app_key,
                                    cause,
                                    act.as_str(),
                                    now_u,
                                );
                                if dec.allow
                                    && ProcessTweaks::trim_working_set(bg.pid, bg.creation_100ns)
                                        .is_ok()
                                {
                                    stutter.record_action_with_verify(
                                        &fg_app_key,
                                        &scope,
                                        cause,
                                        act,
                                        now_ms,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        let mode_str = if gaming_mode { "gaming" } else { "desktop" };
        for inc in stutter.drain_closed_incidents() {
            write_stutter_incident(mode_str, &inc);
        }
        if runtime_write_due {
            write_rt(&stutter_state_path(), &stutter.to_live_json());
            if mode_changed || now_ms.saturating_sub(last_policy_check_ms) >= 5_000 {
                last_policy_check_ms = now_ms;
                let pjson = profiles.policy_json(now_u);
                if pjson != last_policy_json && write_rt(&policy_state_path(), &pjson) {
                    last_policy_json = pjson;
                }
            }
            let tel_body = telemetry_live_json(
                &compute_responsiveness_risk(&ResponsivenessInput {
                    cpu_wait_ratio: (shares.runq_ms / dt_ms.max(1.0)).clamp(0.0, 1.0),
                    mem_psi_some10: if avail_mb < eff.low_mem_cold_mb {
                        6.0
                    } else {
                        0.0
                    },
                    cpu_psi_some10: if cpu_pct > 85.0 {
                        (cpu_pct - 80.0) * 0.5
                    } else {
                        0.0
                    },
                    ..Default::default()
                }),
                &FrameTimeMetrics {
                    source: "unavailable",
                    ..Default::default()
                },
                None,
                None,
                0.0,
                &Phase2Telemetry {
                    phase: mode_str,
                    ..Default::default()
                },
            );
            write_rt(&telemetry_state_path(), &tel_body);
        }

        let wait_ms = tick_ms as u32;
        if unsafe { WaitForSingleObject(stop_event.as_raw(), wait_ms) } == WAIT_OBJECT_0 {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
        }
    }

    if profiles.is_dirty() {
        let _ = profiles.save_atomic(&profiles_path());
    }
    drop(timer_guard);
    let restore_result = tweaks.finish();
    let _ = fs::remove_file(state_path());
    let _ = fs::remove_file(stutter_state_path());
    let _ = fs::remove_file(policy_state_path());
    let _ = fs::remove_file(telemetry_state_path());
    let _ = fs::remove_file(lock_path());
    unsafe {
        SetConsoleCtrlHandler(Some(ctrl_handler), 0);
    }
    STOP_EVENT.store(ptr::null_mut(), Ordering::SeqCst);
    signal_stop_result(&done_event, &failed_event, restore_result)
}

#[cfg(test)]
mod tests {
    use super::super::clean::CleanStats;
    use super::{fs, write_rt};
    use super::{trim_attempt_budget, windows_clean_continuation_at, windows_clean_due};
    use crate::config::Aggressiveness;

    #[test]
    fn windows_incident_rotation_failure_leaves_full_log_for_retry() {
        let dir = std::env::temp_dir().join(format!("syszen-incidents-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("incidents.jsonl");
        let rotated = dir.join("incidents.jsonl.1");
        let old_log = vec![b' '; 512 * 1024 + 1];
        fs::write(&path, &old_log).unwrap();
        fs::create_dir(&rotated).unwrap();
        let error = super::append_incident_line_to(&path, "{}\n").unwrap_err();
        let after_failure = fs::read(&path).unwrap();
        fs::remove_dir(&rotated).unwrap();
        super::append_incident_line_to(&path, "{\"retry\":true}\n").unwrap();
        let after_retry = fs::read_to_string(&path).unwrap();
        let backup = fs::read(&rotated).unwrap();
        fs::remove_dir_all(dir).unwrap();

        assert!(error.to_string().contains("rotation failed"));
        assert_eq!(after_failure, old_log);
        assert_eq!(backup, old_log);
        assert_eq!(after_retry, "{\"retry\":true}\n");
    }

    #[test]
    fn windows_incident_append_failure_can_retry() {
        let dir =
            std::env::temp_dir().join(format!("syszen-incidents-append-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("incidents.jsonl");
        fs::create_dir(&path).unwrap();
        let failed = super::append_incident_line_to(&path, "{}\n");
        fs::remove_dir(&path).unwrap();
        super::append_incident_line_to(&path, "{}\n").unwrap();
        let written = fs::read_to_string(&path).unwrap();
        fs::remove_dir_all(dir).unwrap();

        assert!(failed.is_err());
        assert_eq!(written, "{}\n");
    }

    #[test]
    fn windows_incident_error_logging_is_rate_limited() {
        use super::{incident_error_due, Duration, Instant};

        let start = Instant::now();
        let mut last = None;
        assert!(incident_error_due(&mut last, start));
        assert!(!incident_error_due(
            &mut last,
            start + Duration::from_secs(59)
        ));
        assert!(incident_error_due(
            &mut last,
            start + Duration::from_secs(60)
        ));
        assert!(!incident_error_due(
            &mut last,
            start + Duration::from_secs(61)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_stop_signals_only_the_actual_restore_result() {
        use super::*;

        let event = || {
            OwnedHandle::from_raw(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) }).unwrap()
        };
        let (done, failed) = (event(), event());
        let error = io::Error::other("rollback pending");
        assert_eq!(signal_stop_result(&done, &failed, Err(error)), 1);
        assert_eq!(
            unsafe { WaitForSingleObject(done.as_raw(), 0) },
            WAIT_TIMEOUT
        );
        assert_eq!(
            unsafe { WaitForSingleObject(failed.as_raw(), 0) },
            WAIT_OBJECT_0
        );

        let (done, failed) = (event(), event());
        assert_eq!(signal_stop_result(&done, &failed, Ok(())), 0);
        assert_eq!(
            unsafe { WaitForSingleObject(done.as_raw(), 0) },
            WAIT_OBJECT_0
        );
        assert_eq!(
            unsafe { WaitForSingleObject(failed.as_raw(), 0) },
            WAIT_TIMEOUT
        );
    }

    #[test]
    fn runtime_json_retries_after_io_failure() {
        let dir = std::env::temp_dir().join(format!("syszen-runtime-retry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let parent = dir.join("runtime");
        fs::write(&parent, "blocked").unwrap();
        let path = parent.join("state.json");
        let body = "{\"ok\":true}";

        let write_failed = !write_rt(&path, body);
        fs::remove_file(&parent).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&path).unwrap();
        let rename_failed = !write_rt(&path, body);
        assert!(path.is_dir());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);

        fs::remove_dir(&path).unwrap();
        let retried = write_rt(&path, body);
        assert_eq!(fs::read_to_string(&path).unwrap(), body);
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();

        assert!(write_failed);
        assert!(rename_failed);
        assert!(retried);
    }

    #[test]
    fn windows_clean_respects_janitor_and_gaming() {
        let due_ms = 6 * 60 * 60 * 1000;
        assert!(windows_clean_due(true, false, due_ms, 0, None));
        assert!(!windows_clean_due(false, false, due_ms, 0, None));
        assert!(!windows_clean_due(true, true, due_ms, 0, None));
        assert!(!windows_clean_due(true, false, due_ms - 1, 0, None));
        assert!(windows_clean_due(true, false, 61_000, due_ms, Some(61_000)));
        assert!(!windows_clean_due(true, true, 61_000, due_ms, Some(61_000)));
        assert_eq!(
            windows_clean_continuation_at(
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
            windows_clean_continuation_at(
                CleanStats {
                    truncated: true,
                    ..CleanStats::default()
                },
                1_000
            ),
            None
        );
        assert_eq!(trim_attempt_budget(Aggressiveness::Balanced), 4);
        assert_eq!(trim_attempt_budget(Aggressiveness::Aggressive), 8);
        assert_eq!(trim_attempt_budget(Aggressiveness::Extreme), 16);
    }
}
