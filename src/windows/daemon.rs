use super::clean::{clean_dir_safe, candidate_roots};
use super::ffi::*;
use super::power::{PowerSchemeGuard, ProcessTweaks, TimerResolutionGuard};
use super::probe::{
    collect_metrics, collect_procs, is_game_process, is_game_process_cfg, is_indexer_process,
    is_protected_process, is_protected_process_cfg, WinProc, WinSystemMetrics,
};
use crate::config::Config;
use crate::profile::{normalize_app_key, profiles_path, ProfileStore};
use crate::state::{state_path, ScopeSnapshot, StateSnapshot};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static mut STOP_EVENT: HANDLE = ptr::null_mut();

unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> BOOL {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
    if !STOP_EVENT.is_null() {
        SetEvent(STOP_EVENT);
    }
    1
}

pub fn data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("syszen");
        }
    }
    std::env::temp_dir().join("syszen")
}

pub fn lock_path() -> PathBuf {
    data_dir().join("syszen.lock")
}

pub fn incidents_path() -> PathBuf {
    data_dir().join("incidents.jsonl")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_mono_ms() -> u64 {
    unsafe { GetTickCount64() }
}

fn write_incident(m: &WinSystemMetrics, procs: &[WinProc], mode: &str, reason: &str) {
    let mut sorted: Vec<&WinProc> = procs.iter().collect();
    sorted.sort_by(|a, b| b.working_set_kb.cmp(&a.working_set_kb));
    let avail_kb = m.mem.avail_phys_bytes / 1024;
    let mut line = format!(
        r#"{{"ts":{},"mode":"{}","reason":"{}","psi_mem_full_total_us":0,"psi_io_full_total_us":0,"mem_avail_kb":{},"zram_used_kb":0,"swap_disk_kb":0,"refault_anon":0,"gpu_busy":-1,"gpu_vram_mb":0,"procs":["#,
        now_unix_secs(),
        mode,
        reason,
        avail_kb,
    );
    for (i, p) in sorted.iter().take(5).enumerate() {
        if i > 0 {
            line.push(',');
        }
        let clean_name = p.name.replace('"', "'");
        line.push_str(&format!(
            r#"{{"pid":{},"comm":"{}","rss_kb":{},"pss_kb":{},"swap_pss_kb":0,"oom_score_adj":0}}"#,
            p.pid, clean_name, p.working_set_kb, p.private_kb
        ));
    }
    line.push_str("]}\n");
    let path = incidents_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn run_daemon(cfg: Config, foreground: bool) -> i32 {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    let stop_raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    let stop_event = OwnedHandle::from_raw(stop_raw);
    if let Some(ref ev) = stop_event {
        unsafe {
            STOP_EVENT = ev.as_raw();
            SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }
    }

    eprintln!(
        "syszen Windows daemon started{} (dry_run={})",
        if foreground { " (foreground)" } else { "" },
        cfg.dry_run
    );

    let self_pid = unsafe { GetCurrentProcessId() };
    let mut tweaks = ProcessTweaks::default();
    let mut profiles = ProfileStore::load_default();
    let mut proc_activity: HashMap<(u32, u64), (u64, u64)> = HashMap::new(); // (last_cpu, last_active_ms)
    let mut trim_cooldown: HashMap<(u32, u64), u64> = HashMap::new();
    let mut trimmed_events: VecDeque<(u64, u64)> = VecDeque::new();
    let mut cold_bytes_total = 0u64;
    let mut seq = 0u64;
    let mut gaming_mode = false;
    let mut mode_since_ms = now_mono_ms();
    let mut timer_guard: Option<TimerResolutionGuard> = None;
    let mut power_guard: Option<PowerSchemeGuard> = None;
    let mut last_clean_ms = 0u64;

    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        let now_ms = now_mono_ms();
        let m = collect_metrics();
        let procs = collect_procs();
        let total_mb = (m.mem.total_phys_bytes / (1024 * 1024)).max(512);
        let avail_mb = m.mem.avail_phys_bytes / (1024 * 1024);
        let eff = cfg.effective_thresholds(total_mb);

        let game_active = procs
            .iter()
            .any(|p| is_game_process_cfg(p, &cfg.game_whitelist));
        let battery_guard = cfg.enable_battery_guard && m.on_battery;
        if game_active != gaming_mode {
            gaming_mode = game_active;
            mode_since_ms = now_ms;
            if gaming_mode {
                if !cfg.dry_run {
                    if cfg.enable_dma_latency {
                        timer_guard = TimerResolutionGuard::one_ms().ok();
                    }
                    if cfg.enable_gpu_boost && cfg.gpu_profile > 0 && !battery_guard {
                        power_guard = PowerSchemeGuard::activate_high_performance().ok();
                    }
                }
                write_incident(&m, &procs, "gaming", "mode_enter_gaming");
                eprintln!("syszen: entered gaming mode");
            } else {
                power_guard = None;
                timer_guard = None;
                tweaks.restore_all();
                write_incident(&m, &procs, "desktop", "mode_restore_desktop");
                eprintln!("syszen: restored desktop mode");
            }
        }

        for p in &procs {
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
            if p.working_set_kb >= 64 * 1024 {
                profiles.observe(&normalize_app_key(&p.name), p.private_kb.max(p.working_set_kb), now_unix_secs());
            }
            if !cfg.dry_run {
                if gaming_mode && is_game_process_cfg(p, &cfg.game_whitelist) {
                    let _ = tweaks.set_priority_saved(p.pid, p.creation_100ns, ABOVE_NORMAL_PRIORITY_CLASS);
                } else if is_indexer_process(p) {
                    let _ = tweaks.set_priority_saved(p.pid, p.creation_100ns, BELOW_NORMAL_PRIORITY_CLASS);
                    let _ = tweaks.set_eco_qos(p.pid, p.creation_100ns, true);
                }
            }
        }

        // Conservative working set trim ONLY when RAM is genuinely under pressure
        if avail_mb < eff.low_mem_cold_mb && !gaming_mode && cfg.enable_madv_cold && !cfg.dry_run {
            for p in &procs {
                if is_protected_process_cfg(p, self_pid, &cfg.protect_whitelist)
                    || is_game_process_cfg(p, &cfg.game_whitelist)
                    || p.working_set_kb < 256 * 1024
                {
                    continue;
                }
                let key = (p.pid, p.creation_100ns);
                let idle_ms = proc_activity
                    .get(&key)
                    .map_or(0, |(_, last)| now_ms.saturating_sub(*last));
                let cooled_down = trim_cooldown
                    .get(&key)
                    .is_none_or(|&t| now_ms.saturating_sub(t) >= 60_000);
                if idle_ms >= 60_000 && cooled_down {
                    if ProcessTweaks::trim_working_set(p.pid).is_ok() {
                        trim_cooldown.insert(key, now_ms);
                        let trimmed = p.working_set_kb.saturating_mul(1024) / 4;
                        cold_bytes_total = cold_bytes_total.saturating_add(trimmed);
                        trimmed_events.push_back((now_ms, trimmed));
                    }
                }
            }
        }

        if !gaming_mode && now_ms.saturating_sub(last_clean_ms) >= 6 * 60 * 60 * 1000 {
            last_clean_ms = now_ms;
            let age = cfg.clean_max_age_days.saturating_mul(86_400);
            for (_, path) in candidate_roots() {
                let _ = clean_dir_safe(&path, age, cfg.dry_run);
            }
        }

        if profiles.is_dirty() {
            let _ = profiles.save_atomic(&profiles_path());
        }

        while let Some(&(ts, _)) = trimmed_events.front() {
            if now_ms.saturating_sub(ts) > 5 * 60 * 1000 {
                trimmed_events.pop_front();
            } else {
                break;
            }
        }
        let cold_5m: u64 = trimmed_events.iter().map(|(_, b)| *b).sum();

        seq = seq.saturating_add(1);
        let mut snap = StateSnapshot::default();
        snap.seq = seq;
        snap.pid = self_pid as i32;
        snap.ts_mono_ms = now_ms;
        snap.ts_wall_s = now_unix_secs();
        snap.mode = if gaming_mode { "gaming" } else { "desktop" }.to_string();
        snap.mode_since_mono_ms = mode_since_ms;
        snap.tick_ms = if gaming_mode || avail_mb < eff.low_mem_cold_mb {
            cfg.active_poll_ms
        } else {
            cfg.idle_poll_ms
        };
        snap.mem_total_kb = m.mem.total_phys_bytes / 1024;
        snap.mem_available_kb = m.mem.avail_phys_bytes / 1024;
        snap.learned_profiles = profiles.len();
        snap.advised.cold_bytes_total = cold_bytes_total;
        snap.advised.cold_bytes_5m = cold_5m;
        snap.helper.hw_boost = gaming_mode && (timer_guard.is_some() || power_guard.is_some());
        snap.helper.pp_profile = m.power_scheme_name.clone();

        let mut top_procs: Vec<&WinProc> = procs.iter().collect();
        top_procs.sort_by(|a, b| b.working_set_kb.cmp(&a.working_set_kb));
        for p in top_procs.into_iter().take(6) {
            snap.scopes.push(ScopeSnapshot {
                unit: p.name.clone(),
                kind: if is_game_process(p) {
                    "game"
                } else if is_protected_process(p, self_pid) {
                    "protected"
                } else {
                    "background"
                }
                .to_string(),
                memory_current_kb: p.working_set_kb,
                memory_low_kb: 0,
                memory_high_kb: u64::MAX,
                cpu_weight: 100,
                uclamp_min_x1000: 0,
                io_weight: 100,
                boosted: gaming_mode && is_game_process(p),
                clamped: trim_cooldown.contains_key(&(p.pid, p.creation_100ns)),
            });
        }
        let _ = snap.write_atomic(&state_path());

        let wait_ms = snap.tick_ms.min(5_000) as u32;
        if let Some(ref ev) = stop_event {
            unsafe { WaitForSingleObject(ev.as_raw(), wait_ms) };
        } else {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(wait_ms)));
        }
    }

    drop(power_guard);
    drop(timer_guard);
    tweaks.restore_all();
    let _ = fs::remove_file(state_path());
    unsafe {
        STOP_EVENT = ptr::null_mut();
        SetConsoleCtrlHandler(Some(ctrl_handler), 0);
    }
    0
}
