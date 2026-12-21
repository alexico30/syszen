use crate::config::{env_dir, Config};
use crate::metrics::{collect_metrics_into, SystemMetrics};
use crate::policy::{Mode, PolicyEngine};
use crate::procfs::{
    collect_procs_light, collect_procs_light_into, enrich_proc_with_scratch, ProcEntry,
    ProcfsScratch,
};
use crate::profile::{remove_failed_stage, stage_file};
use crate::state::state_path;
use crate::sys::{
    acquire_flock, clock_ticks_per_second, current_uid, disk_free_bytes, now_monotonic_ms,
    now_unix_secs, open_psi_trigger, page_size_bytes, sd_notify, Epoll, EpollEvent, Inotify,
    SignalFd, TimerFd, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLPRI, SIGHUP, SIGINT, SIGTERM,
};
use crate::telemetry::{
    compute_responsiveness_risk, read_drm_fdinfo_engine_ns, telemetry_live_json, MangoHudTailer,
    Phase2Telemetry, ResponsivenessInput,
};
use crate::webui::{policy_state_path, stutter_state_path, telemetry_state_path};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

pub fn lock_path() -> PathBuf {
    if let Some(dir) = env_dir("XDG_RUNTIME_DIR") {
        return dir.join("syszen.lock");
    }
    PathBuf::from(format!("/tmp/syszen-{}.lock", current_uid()))
}

pub fn incidents_path() -> PathBuf {
    if let Some(dir) = env_dir("XDG_STATE_HOME") {
        return dir.join("syszen").join("incidents.jsonl");
    }
    let home = env_dir("HOME").unwrap_or_else(std::env::temp_dir);
    home.join(".local/state/syszen/incidents.jsonl")
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => {
                out.push('\\');
                out.push('"');
            }
            '\\' => {
                out.push('\\');
                out.push('\\');
            }
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Builds one incident record. Kept free of I/O so the JSON contract,
/// the RSS ordering and the five-process cap can be tested directly.
fn incident_line(m: &SystemMetrics, procs: &mut [ProcEntry], mode: Mode, reason: &str) -> String {
    procs.sort_by_key(|p| std::cmp::Reverse(p.rss_kb));
    let mode_str = match mode {
        Mode::Desktop => "desktop",
        Mode::Gaming => "gaming",
        Mode::Build => "build",
    };
    let non_zram_swap_kb: u64 = m
        .swaps
        .iter()
        .filter(|s| s.kind != "zram" && !s.path.contains("zram"))
        .map(|s| s.used_bytes / 1024)
        .sum();
    let (gpu_busy, gpu_vram_mb, gpu_edge) = m
        .gpus
        .iter()
        .max_by_key(|g| g.vram_used_b)
        .map(|g| (g.gpu_busy_pct, g.vram_used_b / 1_048_576, g.temp_edge_c))
        .unwrap_or((-1, 0, 0.0));
    let mut line = format!(
        r#"{{"ts":{},"mode":"{}","reason":"{}","psi_mem_full_total_us":{},"psi_io_full_total_us":{},"psi_mem_some10":{:.2},"psi_io_some10":{:.2},"mem_avail_kb":{},"zram_used_kb":{},"swap_disk_kb":{},"refault_anon":{},"gpu_busy":{},"gpu_vram_mb":{},"gpu_edge_c":{:.1},"procs":["#,
        now_unix_secs(),
        mode_str,
        esc(reason),
        m.psi_mem.full_total_us,
        m.psi_io.full_total_us,
        m.psi_mem.some10,
        m.psi_io.some10,
        m.mem.avail_kb,
        m.zram.mem_used_total / 1024,
        non_zram_swap_kb,
        m.vmstat.workingset_refault_anon,
        gpu_busy,
        gpu_vram_mb,
        gpu_edge
    );
    let mut scratch = ProcfsScratch::default();
    for (i, p) in procs.iter_mut().take(5).enumerate() {
        // Policy enrichment covers exe/PSS only; incident records still
        // need the full io/status/oom enrichment.
        p.enriched = false;
        enrich_proc_with_scratch(p, &mut scratch);
        if i > 0 {
            line.push(',');
        }
        line.push_str(&format!(
            r#"{{"pid":{},"comm":"{}","exe":"{}","cmdline":"{}","rss_kb":{},"pss_kb":{},"swap_pss_kb":{},"oom_score_adj":{}}}"#,
            p.pid, esc(&p.comm), esc(&p.exe), esc(&p.cmdline), p.rss_kb, p.pss_kb,
            p.swap_pss_kb, p.oom_score_adj
        ));
    }
    line.push_str("]}\n");
    line
}

fn append_incident_line_to(path: &Path, line: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let len = file.metadata()?.len();
    if len > 512 * 1024 {
        rotate_incident_log(path, line)
    } else {
        append_incident_record(&mut file, len, |file| file.write_all(line.as_bytes()))
    }
}

fn rotate_incident_log(path: &Path, line: &str) -> io::Result<()> {
    let mut rotated = path.as_os_str().to_os_string();
    rotated.push(".1");
    let rotated = PathBuf::from(rotated);
    stage_file(
        path,
        0o666,
        |file| {
            file.write_all(line.as_bytes())?;
            file.sync_all()
        },
        |tmp| {
            let mut backup = tmp.as_os_str().to_os_string();
            backup.push(".previous");
            let backup = PathBuf::from(backup);
            // Keep the old log linked until the new log and archive are both in place.
            fs::hard_link(path, &backup)?;
            if let Err(error) = fs::rename(tmp, path) {
                return Err(remove_failed_stage(&backup, error));
            }
            if let Err(error) = fs::rename(&backup, &rotated) {
                let cause = format!("cannot rotate to {}: {error}", rotated.display());
                let message = match fs::rename(&backup, path) {
                    Ok(()) => cause,
                    Err(restore) => format!(
                        "{cause}; cannot restore the previous log from {}: {restore}",
                        backup.display()
                    ),
                };
                return Err(io::Error::new(error.kind(), message));
            }
            Ok(())
        },
    )
}

const MAX_PENDING_INCIDENTS: usize = 64;

#[derive(Default)]
struct IncidentLog {
    pending: VecDeque<String>,
    failures: u64,
    last_error_ms: Option<u64>,
}

impl IncidentLog {
    fn enqueue(&mut self, line: String, now_ms: u64) -> bool {
        if self.pending.len() >= MAX_PENDING_INCIDENTS {
            self.report_failure(&incidents_path(), now_ms, "incident queue is full");
            return false;
        }
        self.pending.push_back(line);
        true
    }

    fn flush(&mut self, path: &Path, now_ms: u64) {
        while let Some(line) = self.pending.front() {
            if let Err(error) = append_incident_line_to(path, line) {
                self.report_failure(path, now_ms, error);
                break;
            }
            self.pending.pop_front();
        }
    }

    fn report_failure(&mut self, path: &Path, now_ms: u64, cause: impl std::fmt::Display) {
        self.failures = self.failures.saturating_add(1);
        if self
            .last_error_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= INCIDENT_MIN_INTERVAL_MS)
        {
            self.last_error_ms = Some(now_ms);
            eprintln!(
                "syszen: incident log {}: {cause} ({} failures)",
                path.display(),
                self.failures
            );
        }
    }
}

fn append_incident_record(
    file: &mut File,
    len: u64,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    write(file).map_err(|error| match file.set_len(len) {
        Ok(()) => error,
        Err(restore) => io::Error::new(
            error.kind(),
            format!("{error}; cannot truncate the partial record: {restore}"),
        ),
    })
}

fn stutter_incident_line(mode: Mode, inc: &crate::stutter::StutterIncident) -> String {
    let mode_str = match mode {
        Mode::Desktop => "desktop",
        Mode::Gaming => "gaming",
        Mode::Build => "build",
    };
    let action_json = match &inc.action_taken {
        Some(a) => format!(r#""{}""#, esc(a)),
        None => "null".to_string(),
    };
    let outcome_json = match inc.outcome_pct {
        Some(pct) if pct.is_finite() => format!("{pct:.2}"),
        _ => "null".to_string(),
    };
    let line = format!(
        r#"{{"type":"stutter_dna","ts":{},"mode":"{}","reason":"stutter_dna","top_cause":"{}","dur_ms":{},"peak_stall_ms":{:.2},"confidence":{:.3},"target_pid":{},"target_name":"{}","shares":[{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4}],"unknown":{:.4},"action":{},"outcome_pct":{},"psi_mem_full_total_us":0,"psi_io_full_total_us":0,"mem_avail_kb":0,"zram_used_kb":0,"swap_disk_kb":0,"refault_anon":0,"gpu_busy":-1,"gpu_vram_mb":0}}"#,
        now_unix_secs(),
        mode_str,
        esc(&inc.top_cause),
        inc.dur_ms,
        inc.peak_stall_ms,
        inc.confidence,
        inc.target_pid,
        esc(&inc.target_name),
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
    line
}

fn doctor_issues(m: &SystemMetrics) -> Vec<(&'static str, String)> {
    let mut issues = Vec::new();
    if m.sched.sched_ext_state != "enabled" {
        issues.push((
            "sched_ext",
            format!(
                "sched_ext is '{}' (ops: {})",
                m.sched.sched_ext_state, m.sched.sched_ext_ops
            ),
        ));
    }
    if let Ok((_total, free)) = disk_free_bytes("/") {
        if free < 1_932_735_283 {
            issues.push((
                "disk_root",
                format!("only {:.2} GiB free on /", free as f64 / 1_073_741_824.0),
            ));
        }
    }
    let non_zram_used: u64 = m
        .swaps
        .iter()
        .filter(|s| s.kind != "zram" && !s.path.contains("zram"))
        .map(|s| s.used_bytes)
        .sum();
    if non_zram_used > 256 * 1024 * 1024 {
        issues.push((
            "swap_spill",
            format!(
                "{:.0} MiB used in non-zram swap",
                non_zram_used as f64 / 1_048_576.0
            ),
        ));
    }
    for g in &m.gpus {
        let t = g.temp_edge_c.max(g.temp_junc_c);
        if t > 88.0 {
            issues.push(("gpu_temp", format!("GPU {} at {:.0} C", g.model, t)));
        }
    }
    for n in &m.nvmes {
        if let Some(t) = n.temp_c {
            if t > 72.0 {
                issues.push(("nvme_temp", format!("NVMe {} at {:.0} C", n.name, t)));
            }
        }
    }
    if m.psi_irq.present && m.psi_irq.some10 >= 5.0 {
        issues.push((
            "irq_psi",
            format!("irq PSI some10 = {:.1}", m.psi_irq.some10),
        ));
    }
    let all = collect_procs_light(None);
    if all
        .iter()
        .any(|p| p.comm == "ananicy-cpp" || p.comm == "ananicy")
    {
        issues.push((
            "ananicy",
            "ananicy-cpp is running and may fight syszen policy".to_string(),
        ));
    }
    issues
}

fn reap(children: &mut Vec<Child>) {
    children.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
}

const NOTIFY_MIN_INTERVAL_SECS: u64 = 3_600;

/// Decides which issues deserve a desktop notification and records the
/// decision, without touching the desktop. Notifications are muted inside
/// Gaming and when the user disabled them, and each key is rate limited so
/// a chronic condition cannot spam the shell.
fn notify_due(
    issues: &[(&'static str, String)],
    mode: Mode,
    enable_notify: bool,
    last: &mut HashMap<&'static str, u64>,
    now: u64,
) -> Vec<(&'static str, String)> {
    if !enable_notify || matches!(mode, Mode::Gaming) {
        return Vec::new();
    }
    let mut due = Vec::new();
    for (key, msg) in issues {
        if now.saturating_sub(*last.get(key).unwrap_or(&0)) < NOTIFY_MIN_INTERVAL_SECS {
            continue;
        }
        last.insert(key, now);
        due.push((*key, msg.clone()));
    }
    due
}

fn notify_issues(
    issues: &[(&'static str, String)],
    mode: Mode,
    enable_notify: bool,
    last: &mut HashMap<&'static str, u64>,
    children: &mut Vec<Child>,
) {
    reap(children);
    let now = now_unix_secs();
    for (_, msg) in notify_due(issues, mode, enable_notify, last, now) {
        match Command::new("notify-send")
            .args(["-u", "normal", "--", "syszen", msg.as_str()])
            .spawn()
        {
            Ok(child) => children.push(child),
            Err(e) => eprintln!("syszen: notify-send failed: {e}"),
        }
    }
}

#[derive(Default)]
struct DaemonTelemetry {
    incident_log: IncidentLog,
    mangohud: MangoHudTailer,
    prev_drm: Option<(i32, u64, u64, u64)>,
    prev_majflt: Option<(u64, u64)>,
    overhead: OverheadBudget,
    last_stutter_ms: u64,
    last_stutter_check_ms: u64,
    last_stutter_hash: u64,
    last_policy_ms: u64,
    last_policy_check_ms: u64,
    last_policy_hash: u64,
    last_policy_version: Option<u64>,
    last_policy_built_ms: u64,
    last_policy_body: String,
    last_telemetry_ms: u64,
    last_telemetry_check_ms: u64,
    last_telemetry_hash: u64,
    metrics_scratch: String,
    metrics: SystemMetrics,
    procs: Vec<ProcEntry>,
}

#[derive(Default)]
struct OverheadBudget {
    level: u8,
    tick_ema_ms: f64,
    last_self_sample_ms: u64,
    prev_cpu_ticks: Option<u64>,
    self_cpu_pct: f64,
    rss_bytes: u64,
    hot_since_ms: Option<u64>,
    cool_since_ms: Option<u64>,
}

impl OverheadBudget {
    fn observe_tick(&mut self, now_ms: u64, duration_ms: u64, interval_ms: u64) {
        if self.prev_cpu_ticks.is_none() || now_ms.saturating_sub(self.last_self_sample_ms) >= 5_000
        {
            if let Some((cpu_ticks, rss_pages)) = sample_self() {
                if let Some(prev_ticks) = self.prev_cpu_ticks {
                    let elapsed_ms = now_ms.saturating_sub(self.last_self_sample_ms);
                    if elapsed_ms >= 1_000 {
                        self.self_cpu_pct = cpu_pct_from_ticks(
                            cpu_ticks.saturating_sub(prev_ticks),
                            clock_ticks_per_second(),
                            elapsed_ms,
                        );
                    }
                }
                self.prev_cpu_ticks = Some(cpu_ticks);
                self.rss_bytes = rss_pages.saturating_mul(page_size_bytes());
            }
            self.last_self_sample_ms = now_ms;
        }
        self.observe_sample(
            now_ms,
            duration_ms,
            interval_ms,
            self.self_cpu_pct,
            self.rss_bytes,
        );
    }

    fn observe_sample(
        &mut self,
        now_ms: u64,
        duration_ms: u64,
        interval_ms: u64,
        cpu_pct: f64,
        rss_bytes: u64,
    ) {
        // Cap one-off maintenance work (doctor/clean) so a single long
        // tick cannot masquerade as sustained daemon overhead.
        let sample_ms = duration_ms.min(100) as f64;
        self.tick_ema_ms = if self.tick_ema_ms == 0.0 {
            sample_ms
        } else {
            self.tick_ema_ms * 0.8 + sample_ms * 0.2
        };
        let interval = interval_ms.max(50) as f64;
        let hot = self.tick_ema_ms > 25.0f64.max(interval * 0.05)
            || cpu_pct > 2.0
            || rss_bytes > 16 * 1024 * 1024;
        let cool = self.tick_ema_ms <= 12.5f64.max(interval * 0.025)
            && cpu_pct <= 1.0
            && rss_bytes <= 12 * 1024 * 1024;
        if hot {
            self.cool_since_ms = None;
            let since = *self.hot_since_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= 10_000 && self.level < 4 {
                self.level += 1;
                self.hot_since_ms = Some(now_ms);
            }
        } else if cool {
            self.hot_since_ms = None;
            if self.level > 0 {
                let since = *self.cool_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= 60_000 {
                    self.level -= 1;
                    self.cool_since_ms = Some(now_ms);
                }
            } else {
                self.cool_since_ms = None;
            }
        } else {
            self.hot_since_ms = None;
            self.cool_since_ms = None;
        }
    }

    fn state_interval_ms(&self) -> u64 {
        [200, 1_000, 2_000, 5_000, 10_000][usize::from(self.level.min(4))]
    }

    fn aux_interval_ms(&self) -> u64 {
        [200, 5_000, 10_000, 15_000, 30_000][usize::from(self.level.min(4))]
    }

    fn policy_interval_ms(&self) -> u64 {
        // Policy Memory changes on experiment outcomes, not every tick.
        // Building its JSON sorts every learned cell, so keep it off the
        // 200 ms aux path even when the overhead budget is fully healthy.
        self.aux_interval_ms().max(5_000)
    }

    fn poll_floor_ms(&self) -> u64 {
        [0, 0, 0, 2_000, 5_000][usize::from(self.level.min(4))]
    }
}

fn cpu_pct_from_ticks(ticks: u64, ticks_per_second: u64, elapsed_ms: u64) -> f64 {
    if ticks_per_second == 0 || elapsed_ms == 0 {
        return 0.0;
    }
    ticks as f64 * 100_000.0 / (ticks_per_second as f64 * elapsed_ms as f64)
}

fn parse_self_stat(text: &str) -> Option<(u64, u64)> {
    let close = text.rfind(')')?;
    let fields: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    let rss_pages = fields.get(21)?.parse::<i64>().ok()?.max(0) as u64;
    Some((utime.saturating_add(stime), rss_pages))
}

fn sample_self() -> Option<(u64, u64)> {
    parse_self_stat(&fs::read_to_string("/proc/self/stat").ok()?)
}

fn body_hash(body: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in body.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn body_write_due(
    force: bool,
    now_ms: u64,
    last_ms: u64,
    interval_ms: u64,
    hash: u64,
    last_hash: u64,
) -> bool {
    let elapsed = now_ms.saturating_sub(last_ms);
    force || (elapsed >= interval_ms && (hash != last_hash || elapsed >= 30_000))
}

// RULE watchdog-fd-recovery / audit-2026-12-20 P1-3: bounded backoff for a
// PSI trigger the kernel errored out. Doubles from 500 ms up to a 30 s cap and
// turns terminal after `attempts` reaches 6, so a dead fd is retried but never
// spins.
fn psi_reopen_delay_ms(attempts: u32) -> Option<u64> {
    if attempts >= 6 {
        return None;
    }
    Some(
        500u64
            .saturating_mul(1u64 << (attempts.min(6) as u64))
            .min(30_000),
    )
}

fn epoll_timeout_ms(
    now_ms: u64,
    next_timer_ms: u64,
    pending_deadline_ms: Option<u64>,
    last_watchdog_ms: u64,
) -> i32 {
    let mut deadline = next_timer_ms.min(last_watchdog_ms.saturating_add(10_000));
    if let Some(pending) = pending_deadline_ms {
        deadline = deadline.min(pending);
    }
    // A deadline in the past still gets a small timeout: the timer/PSI/
    // signal fds wake epoll immediately, and this avoids a busy loop if
    // the expected tick time drifts slightly ahead of the real timer.
    deadline.saturating_sub(now_ms).clamp(50, 10_000) as i32
}

fn write_runtime_json(path: &PathBuf, body: &str) -> bool {
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("syszen"),
        std::process::id()
    ));
    if fs::write(&tmp, body)
        .and_then(|()| fs::rename(&tmp, path))
        .is_ok()
    {
        return true;
    }
    let _ = fs::remove_file(&tmp);
    false
}

/// PSI full totals grew past the 100 ms stall budget on either resource.
fn psi_full_grew(cur: (u64, u64), prev: Option<(u64, u64)>) -> bool {
    match prev {
        Some((pm, pi)) => cur.0.saturating_sub(pm) > 100_000 || cur.1.saturating_sub(pi) > 100_000,
        None => false,
    }
}

fn incident_reason(mem_full_trigger: bool, mode_changed: bool, mode: Mode) -> &'static str {
    if mem_full_trigger {
        "memory_full_psi_trigger"
    } else if mode_changed {
        match mode {
            Mode::Gaming => "mode_enter_gaming",
            Mode::Build => "mode_enter_build",
            Mode::Desktop => "mode_restore_desktop",
        }
    } else {
        "psi_full_growth"
    }
}

/// DRM engine busy percentage over the sampling window, or `None` when the
/// foreground process changed or the window is too short to trust.
fn drm_busy_pct(
    prev: Option<(i32, u64, u64, u64)>,
    fg_pid: i32,
    engine_ns: u64,
    engines: u64,
    now_ms: u64,
) -> Option<f64> {
    let (ppid, pns, _peng, pms) = prev?;
    let dt_ns = now_ms.saturating_sub(pms).saturating_mul(1_000_000);
    if ppid != fg_pid || dt_ns < 100_000_000 {
        return None;
    }
    let busy =
        engine_ns.saturating_sub(pns) as f64 / (dt_ns as f64 * engines.max(1) as f64) * 100.0;
    Some(busy.clamp(0.0, 100.0))
}

/// Major-fault rate per second; a window shorter than 200 ms reports zero
/// instead of an unstable spike, and a counter reset saturates at zero.
fn majflt_rate(prev: Option<(u64, u64)>, current: u64, now_ms: u64) -> f64 {
    let Some((pm, pms)) = prev else {
        return 0.0;
    };
    let dt = now_ms.saturating_sub(pms) as f64 / 1000.0;
    if dt >= 0.2 {
        current.saturating_sub(pm) as f64 / dt
    } else {
        0.0
    }
}

fn doctor_due(
    now_ms: u64,
    last_doctor_ms: u64,
    defer_maintenance: bool,
    force_doctor: bool,
) -> bool {
    !defer_maintenance && (force_doctor || now_ms.saturating_sub(last_doctor_ms) >= 30 * 60 * 1000)
}

const INCIDENT_MIN_INTERVAL_MS: u64 = 60_000;

fn incident_due(mode_changed: bool, now_ms: u64, last_incident_ms: u64) -> bool {
    mode_changed || now_ms.saturating_sub(last_incident_ms) >= INCIDENT_MIN_INTERVAL_MS
}

fn io_event_min_interval_ms(poll_interval_ms: u64) -> u64 {
    (poll_interval_ms / 2).clamp(2_000, 10_000)
}

#[allow(clippy::too_many_arguments)]
fn tick_once(
    policy: &mut PolicyEngine,
    telemetry: &mut DaemonTelemetry,
    prev_full: &mut Option<(u64, u64)>,
    prev_mode: &mut Option<Mode>,
    mem_full_trigger: bool,
    children: &mut Vec<Child>,
    notify_last: &mut HashMap<&'static str, u64>,
    enable_notify: bool,
    last_doctor_ms: &mut u64,
    state_seq: &mut u64,
    last_state_write_ms: &mut u64,
    last_incident_ms: &mut u64,
    wake_jitter_ms: f64,
    force_doctor: bool,
) -> Mode {
    let mut scratch = std::mem::take(&mut telemetry.metrics_scratch);
    if scratch.capacity() < 8192 {
        scratch.reserve(8192 - scratch.len());
    }
    let mut m = std::mem::take(&mut telemetry.metrics);
    collect_metrics_into(&mut scratch, &mut m);
    telemetry.metrics_scratch = scratch;
    let mut procs = std::mem::take(&mut telemetry.procs);
    collect_procs_light_into(Some(current_uid()), &mut procs);
    let mode = policy.tick(&m, &mut procs);
    let now_ms = now_monotonic_ms();
    let mode_changed = prev_mode.is_some_and(|pm| pm != mode);
    *prev_mode = Some(mode);

    let cur = (m.psi_mem.full_total_us, m.psi_io.full_total_us);
    let grew = psi_full_grew(cur, *prev_full);
    let mut queued = false;
    if (grew || mem_full_trigger || mode_changed)
        && incident_due(mode_changed, now_ms, *last_incident_ms)
    {
        let reason = incident_reason(mem_full_trigger, mode_changed, mode);
        let line = incident_line(&m, &mut procs, mode, reason);
        queued = telemetry.incident_log.enqueue(line, now_ms);
        if queued {
            *last_incident_ms = now_ms;
        }
    }
    // Keep the old baseline while an incident is waiting to be queued so the next
    // eligible record aggregates the whole stall instead of losing it.
    if queued || !grew {
        *prev_full = Some(cur);
    }

    for inc in policy.drain_stutter_incidents() {
        let mut line = stutter_incident_line(mode, &inc);
        line.push('\n');
        telemetry.incident_log.enqueue(line, now_ms);
    }
    if !telemetry.incident_log.pending.is_empty() {
        telemetry.incident_log.flush(&incidents_path(), now_ms);
    }

    let force_write = force_doctor || mode_changed;
    if force_write
        || now_ms.saturating_sub(*last_state_write_ms) >= telemetry.overhead.state_interval_ms()
    {
        *state_seq = state_seq.saturating_add(1);
        *last_state_write_ms = now_ms;
        let snap = policy.snapshot(&m, now_ms, *state_seq);
        let _ = snap.write_atomic(&state_path());
        let aux_interval = telemetry.overhead.aux_interval_ms();
        if force_write || now_ms.saturating_sub(telemetry.last_stutter_check_ms) >= aux_interval {
            let body = policy.stutter_live_json();
            let hash = body_hash(&body);
            if body_write_due(
                force_write,
                now_ms,
                telemetry.last_stutter_ms,
                0,
                hash,
                telemetry.last_stutter_hash,
            ) && write_runtime_json(&stutter_state_path(), &body)
            {
                telemetry.last_stutter_hash = hash;
                telemetry.last_stutter_ms = now_ms;
            }
            telemetry.last_stutter_check_ms = now_ms;
        }
        if force_write
            || now_ms.saturating_sub(telemetry.last_policy_check_ms)
                >= telemetry.overhead.policy_interval_ms()
        {
            let version = policy.policy_version();
            // Samples and refault hits do not change Policy Memory cells.
            // Re-sort and re-render them only when an outcome/prune bumps
            // the version, plus a 30 s heartbeat so time-dependent state
            // labels such as an expired cooldown cannot stay frozen.
            if telemetry.last_policy_body.is_empty()
                || telemetry.last_policy_version != Some(version)
                || now_ms.saturating_sub(telemetry.last_policy_built_ms) >= 30_000
            {
                telemetry.last_policy_body = policy.policy_live_json();
                telemetry.last_policy_version = Some(version);
                telemetry.last_policy_built_ms = now_ms;
            }
            let body = &telemetry.last_policy_body;
            let hash = body_hash(body);
            if body_write_due(
                force_write,
                now_ms,
                telemetry.last_policy_ms,
                0,
                hash,
                telemetry.last_policy_hash,
            ) && write_runtime_json(&policy_state_path(), body)
            {
                telemetry.last_policy_hash = hash;
                telemetry.last_policy_ms = now_ms;
            }
            telemetry.last_policy_check_ms = now_ms;
        }

        if force_write || now_ms.saturating_sub(telemetry.last_telemetry_check_ms) >= aux_interval {
            let fg_pid = procs.iter().max_by_key(|p| p.rss_kb).map_or(0, |p| p.pid);
            let drm_busy_pct = read_drm_fdinfo_engine_ns(fg_pid)
                .and_then(|(ns, eng)| {
                    let res = drm_busy_pct(telemetry.prev_drm, fg_pid, ns, eng, now_ms);
                    telemetry.prev_drm = Some((fg_pid, ns, eng, now_ms));
                    res
                })
                .or_else(|| {
                    m.gpus
                        .iter()
                        .map(|g| g.gpu_busy_pct as f64)
                        .filter(|v| *v >= 0.0)
                        .reduce(f64::max)
                });

            let majflt_s = majflt_rate(telemetry.prev_majflt, m.vmstat.pgmajfault, now_ms);
            telemetry.prev_majflt = Some((m.vmstat.pgmajfault, now_ms));

            let ft = telemetry.mangohud.poll(now_ms, None);
            let st = policy.last_stutter();
            let wait_ratio =
                (st.runq_ms / policy.poll_interval_ms().max(100) as f64).clamp(0.0, 1.0);
            let score = compute_responsiveness_risk(&ResponsivenessInput {
                cpu_wait_ratio: wait_ratio,
                mem_psi_some10: m.psi_mem.some10,
                cpu_psi_some10: m.psi_cpu.some10,
                io_psi_some10: m.psi_io.some10,
                io_psi_corroborated: st.io_corroborated,
                majflt_per_sec: majflt_s,
                gpu_busy_ratio: drm_busy_pct.unwrap_or(0.0) / 100.0,
                canary_p95_ms: wake_jitter_ms,
            });
            let tel_json = telemetry_live_json(
                &score,
                &ft,
                drm_busy_pct,
                policy.thermal_time_to_limit_s(),
                wake_jitter_ms,
                &Phase2Telemetry {
                    phase: policy.workload_phase_str(),
                    pred_psi: policy.last_predictive_psi(),
                    refault_halt: policy.refault_halt_active(),
                    thermal_tier: policy.thermal_horizon_tier(),
                    bg_cpuset: policy.active_bg_cpuset(),
                },
            );
            let hash = body_hash(&tel_json);
            if body_write_due(
                force_write,
                now_ms,
                telemetry.last_telemetry_ms,
                0,
                hash,
                telemetry.last_telemetry_hash,
            ) && write_runtime_json(&telemetry_state_path(), &tel_json)
            {
                telemetry.last_telemetry_hash = hash;
                telemetry.last_telemetry_ms = now_ms;
            }
            telemetry.last_telemetry_check_ms = now_ms;
        }
    }

    let defer_maintenance = telemetry.overhead.level >= 2 && !force_doctor;
    if doctor_due(now_ms, *last_doctor_ms, defer_maintenance, force_doctor) {
        *last_doctor_ms = now_ms;
        let issues = doctor_issues(&m);
        for (_, msg) in &issues {
            eprintln!("syszen doctor: {msg}");
        }
        notify_issues(&issues, mode, enable_notify, notify_last, children);
    }
    telemetry.procs = procs;
    telemetry.metrics = m;
    mode
}

pub fn run_daemon(cfg: Config, foreground: bool) -> i32 {
    let mut enable_notify = cfg.enable_notify;
    let _lock = match acquire_flock(&lock_path()) {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "syszen: another daemon holds {} ({e})",
                lock_path().display()
            );
            return 1;
        }
    };
    let mut policy = PolicyEngine::new(cfg);
    if let Err(error) = policy.configure_cgroup_journal() {
        // RULE fail-closed-without-crashloop: a bad journal must not take the
        // daemon down into a Restart=on-failure loop. Unparsable files are
        // quarantined by the recovery path; anything else is reported and the
        // daemon continues with journaling disabled for this run.
        eprintln!("syszen: cgroup journal recovery: {error}; continuing without journal recovery");
    }
    if policy.cgroup_journal_degraded() {
        eprintln!("syszen: cgroup journal degraded; live clamps left in place, no guessing");
    }
    let epoll = match Epoll::new() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("syszen: epoll: {e}");
            return 1;
        }
    };
    let signal = match SignalFd::new(&[SIGTERM, SIGINT, SIGHUP]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("syszen: signalfd: {e}");
            return 1;
        }
    };
    let timer = match TimerFd::new() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("syszen: timerfd: {e}");
            return 1;
        }
    };
    let mut cur_interval = policy.poll_interval_ms().max(50);
    let _ = timer.set_interval_ms(cur_interval);
    if epoll.add(signal.as_raw_fd(), EPOLLIN, 1).is_err()
        || epoll.add(timer.as_raw_fd(), EPOLLIN, 2).is_err()
    {
        eprintln!("syszen: epoll add failed");
        return 1;
    }
    let psi_specs: [(u64, &str, &str); 3] = [
        (3, "/proc/pressure/memory", "some 50000 2000000"),
        (4, "/proc/pressure/memory", "full 50000 2000000"),
        (5, "/proc/pressure/io", "some 200000 2000000"),
    ];
    let mut psi_files: Vec<(u64, File)> = Vec::new();
    // RULE watchdog-fd-recovery: an errored PSI trigger is not silently
    // dropped. The token is remembered and reopened with a bounded backoff, so
    // a transient boot race or a single bad event cannot cost the urgent
    // memory wakeup for the rest of the session.
    let mut psi_dead: Vec<(u64, &'static str, &'static str)> = Vec::new();
    let mut psi_reopen_at_ms: HashMap<u64, u64> = HashMap::new();
    let mut psi_reopen_attempts: HashMap<u64, u32> = HashMap::new();
    for (token, path, trigger) in psi_specs {
        match open_psi_trigger(path, trigger) {
            Ok(fd) => {
                let file = File::from(fd);
                if epoll
                    .add(file.as_raw_fd(), EPOLLPRI | EPOLLERR | EPOLLHUP, token)
                    .is_ok()
                {
                    psi_files.push((token, file));
                } else {
                    eprintln!(
                        "syszen: warning: epoll add PSI {path} '{trigger}' failed; timer only"
                    );
                }
            }
            Err(e) => eprintln!(
                "syszen: warning: PSI trigger {path} '{trigger}' unavailable ({e}); timer only"
            ),
        }
    }
    let uid = current_uid();
    let app_slice = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    ));
    let scope_watch = Inotify::new().ok().filter(|ino| {
        app_slice.is_dir()
            && ino.add_watch_create_delete(&app_slice).is_ok()
            && epoll.add(ino.as_raw_fd(), EPOLLIN, 6).is_ok()
    });
    if scope_watch.is_some() {
        eprintln!(
            "syszen: watching {} via inotify for instant game/app detection",
            app_slice.display()
        );
    }
    eprintln!(
        "syszen daemon started{}",
        if foreground { " (foreground)" } else { "" }
    );
    sd_notify("READY=1\n");
    let mut children: Vec<Child> = Vec::new();
    let mut notify_last: HashMap<&'static str, u64> = HashMap::new();
    let mut prev_full: Option<(u64, u64)> = None;
    let mut prev_mode: Option<Mode> = None;
    let mut last_doctor_ms = 0u64;
    let mut state_seq = 0u64;
    let mut last_state_write_ms = 0u64;
    let mut last_incident_ms = 0u64;
    let mut last_tick_ms;
    let mut pending_event_min_ms: Option<u64> = None;
    let mut pending_mem_full_trigger = false;
    let mut last_watchdog_ms = now_monotonic_ms();
    let mut telemetry = DaemonTelemetry::default();
    let mut next_expected_tick_ms;
    policy.probe_helper();
    let initial_tick_started_ms = now_monotonic_ms();
    let _ = tick_once(
        &mut policy,
        &mut telemetry,
        &mut prev_full,
        &mut prev_mode,
        false,
        &mut children,
        &mut notify_last,
        enable_notify,
        &mut last_doctor_ms,
        &mut state_seq,
        &mut last_state_write_ms,
        &mut last_incident_ms,
        0.0,
        true,
    );
    telemetry.overhead.observe_tick(
        now_monotonic_ms(),
        now_monotonic_ms().saturating_sub(initial_tick_started_ms),
        cur_interval,
    );
    policy.set_overhead_poll_floor_ms(telemetry.overhead.poll_floor_ms());
    policy.set_maintenance_deferred(telemetry.overhead.level >= 2);
    cur_interval = policy.poll_interval_ms().max(50);
    let _ = timer.set_interval_ms(cur_interval);
    next_expected_tick_ms = now_monotonic_ms().saturating_add(cur_interval);
    last_tick_ms = now_monotonic_ms();
    let mut exit_code = 0;
    'main: loop {
        reap(&mut children);
        // RULE watchdog-fd-recovery: bounded reopen of PSI triggers that the
        // kernel errored out, with a visible notice on degrade and recovery.
        if !psi_dead.is_empty() {
            let now = now_monotonic_ms();
            psi_dead.retain(|&(token, path, trigger)| {
                if now < psi_reopen_at_ms.get(&token).copied().unwrap_or(0) {
                    return true;
                }
                let attempts = psi_reopen_attempts.entry(token).or_insert(0);
                let reopened = match open_psi_trigger(path, trigger) {
                    Ok(fd) => {
                        let file = File::from(fd);
                        epoll
                            .add(file.as_raw_fd(), EPOLLPRI | EPOLLERR | EPOLLHUP, token)
                            .is_ok()
                            .then(|| {
                                psi_files.push((token, file));
                            })
                    }
                    Err(_) => None,
                };
                if reopened.is_some() {
                    psi_reopen_at_ms.remove(&token);
                    psi_reopen_attempts.remove(&token);
                    eprintln!("syszen: PSI trigger {path} '{trigger}' recovered");
                    return false;
                }
                *attempts = attempts.saturating_add(1);
                match psi_reopen_delay_ms(*attempts) {
                    Some(delay) => {
                        psi_reopen_at_ms.insert(token, now.saturating_add(delay));
                        true
                    }
                    None => {
                        eprintln!(
                            "syszen: PSI trigger {path} '{trigger}' permanently degraded; timer only"
                        );
                        false
                    }
                }
            });
        }
        let mut events: [EpollEvent; 16] = std::array::from_fn(|_| EpollEvent::default());
        let pending_deadline_ms =
            pending_event_min_ms.map(|min_ms| last_tick_ms.saturating_add(min_ms));
        let timeout_ms = epoll_timeout_ms(
            now_monotonic_ms(),
            next_expected_tick_ms,
            pending_deadline_ms,
            last_watchdog_ms,
        );
        let n = match epoll.wait(&mut events, timeout_ms) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("syszen: epoll wait: {e}");
                exit_code = 1;
                break;
            }
        };
        let mut do_tick = false;
        let mut timer_tick = false;
        let mut urgent_tick = false;
        let mut event_min_ms: Option<u64> = None;
        let mut mem_full_trigger = false;
        for ev in &events[..n.min(events.len())] {
            match ev.data {
                1 => {
                    while let Some(sig) = signal.read_signal() {
                        match sig {
                            SIGHUP => match Config::load_strict() {
                                Ok((new_cfg, _)) => {
                                    enable_notify = new_cfg.enable_notify;
                                    policy.update_config(new_cfg);
                                    urgent_tick = true;
                                    eprintln!("syszen: config reloaded");
                                }
                                Err(errs) => {
                                    for e in &errs {
                                        eprintln!("syszen config error: {e}");
                                    }
                                    eprintln!("syszen: config reload rejected, keeping previous valid config");
                                }
                            },
                            SIGTERM | SIGINT => break 'main,
                            _ => {}
                        }
                    }
                }
                2 => {
                    timer.drain();
                    timer_tick = true;
                }
                3..=5 => {
                    if (ev.events & (EPOLLERR | EPOLLHUP)) != 0 && (ev.events & EPOLLPRI) == 0 {
                        // Drop the errored fd so epoll cannot spin on it, but
                        // keep the token: reopening on the next loop turn keeps
                        // the urgent memory wakeup alive.
                        if let Some(&(token, path, trigger)) =
                            psi_specs.iter().find(|(t, _, _)| *t == ev.data)
                        {
                            psi_dead.push((token, path, trigger));
                        }
                        psi_files.retain(|(t, _)| *t != ev.data);
                        continue;
                    }
                    if let Some((_, f)) = psi_files.iter().find(|(t, _)| *t == ev.data) {
                        let mut buf = [0u8; 64];
                        let _ = (&*f).read(&mut buf);
                    }
                    if ev.data == 4 {
                        mem_full_trigger = true;
                    }
                    // Memory PSI is urgent. Chronic IO PSI must not turn the
                    // idle daemon into a full process scan every trigger.
                    let min_ms = if ev.data == 5 {
                        io_event_min_interval_ms(policy.poll_interval_ms())
                    } else {
                        1_000
                    };
                    event_min_ms = Some(event_min_ms.map_or(min_ms, |old| old.min(min_ms)));
                }
                6 => {
                    if let Some(ref ino) = scope_watch {
                        ino.drain();
                    }
                    event_min_ms = Some(event_min_ms.map_or(1_000, |old| old.min(1_000)));
                }
                _ => {}
            }
            let _ = ev.events;
        }
        if timer_tick || urgent_tick {
            do_tick = true;
            pending_event_min_ms = None;
            pending_mem_full_trigger = false;
        } else {
            if let Some(min_ms) = event_min_ms {
                pending_event_min_ms =
                    Some(pending_event_min_ms.map_or(min_ms, |old| old.min(min_ms)));
                pending_mem_full_trigger |= mem_full_trigger;
            }
            if let Some(min_ms) = pending_event_min_ms {
                if now_monotonic_ms().saturating_sub(last_tick_ms) >= min_ms {
                    do_tick = true;
                    mem_full_trigger = pending_mem_full_trigger;
                    pending_event_min_ms = None;
                    pending_mem_full_trigger = false;
                }
            }
        }
        if do_tick {
            let tick_now = now_monotonic_ms();
            let wake_jitter_ms =
                (tick_now.saturating_sub(next_expected_tick_ms) as f64).clamp(0.0, 50.0);
            let tick_started_ms = now_monotonic_ms();
            let _ = tick_once(
                &mut policy,
                &mut telemetry,
                &mut prev_full,
                &mut prev_mode,
                mem_full_trigger,
                &mut children,
                &mut notify_last,
                enable_notify,
                &mut last_doctor_ms,
                &mut state_seq,
                &mut last_state_write_ms,
                &mut last_incident_ms,
                wake_jitter_ms,
                false,
            );
            telemetry.overhead.observe_tick(
                now_monotonic_ms(),
                now_monotonic_ms().saturating_sub(tick_started_ms),
                cur_interval,
            );
            policy.set_overhead_poll_floor_ms(telemetry.overhead.poll_floor_ms());
            policy.set_maintenance_deferred(telemetry.overhead.level >= 2);
            last_tick_ms = now_monotonic_ms();
            let interval = policy.poll_interval_ms().max(50);
            if interval != cur_interval {
                cur_interval = interval;
                let _ = timer.set_interval_ms(cur_interval);
            }
            next_expected_tick_ms = now_monotonic_ms().saturating_add(cur_interval);
        }
        let now_ms = now_monotonic_ms();
        if now_ms.saturating_sub(last_watchdog_ms) >= 10_000 {
            last_watchdog_ms = now_ms;
            sd_notify("WATCHDOG=1\n");
        }
    }
    policy.shutdown();
    let _ = fs::remove_file(state_path());
    let _ = fs::remove_file(stutter_state_path());
    let _ = fs::remove_file(policy_state_path());
    let _ = fs::remove_file(telemetry_state_path());
    sd_notify("STOPPING=1\n");
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn incident_metrics() -> SystemMetrics {
        let mut m = SystemMetrics::default();
        m.psi_mem.full_total_us = 860;
        m.psi_io.full_total_us = 5_791_967;
        m.psi_mem.some10 = 0.86;
        m.psi_io.some10 = 4.11;
        m.mem.avail_kb = 10_230_224;
        m.zram.mem_used_total = 69_001_216;
        m.vmstat.workingset_refault_anon = 577;
        m.gpus = vec![crate::metrics::GpuInfo {
            card: "card0".to_string(),
            model: "RX 6700".to_string(),
            vram_total_b: 8_589_934_592,
            vram_used_b: 1_250_000_000,
            gpu_busy_pct: 51,
            temp_edge_c: 46.0,
            temp_junc_c: 52.0,
            ..Default::default()
        }];
        m.swaps = vec![
            crate::metrics::SwapTier {
                kind: "zram".to_string(),
                path: "/dev/zram0".to_string(),
                size_bytes: 8 << 30,
                used_bytes: 69_001_216,
                priority: 100,
            },
            crate::metrics::SwapTier {
                kind: "file".to_string(),
                path: "/swapfile".to_string(),
                size_bytes: 4 << 30,
                used_bytes: 300 << 20,
                priority: -2,
            },
        ];
        m
    }

    fn stub_proc(pid: i32, comm: &str, rss_kb: u64) -> ProcEntry {
        ProcEntry {
            pid,
            ppid: 1,
            uid: 1000,
            starttime: 7,
            comm: comm.to_string(),
            exe: String::new(),
            cmdline: String::new(),
            cgroup: String::new(),
            state: 'S',
            rss_kb,
            ..Default::default()
        }
    }

    #[test]
    fn incident_line_records_the_most_expensive_processes_first() {
        let m = incident_metrics();
        let mut procs = vec![
            stub_proc(1, "small", 10),
            stub_proc(2, "huge", 900_000),
            stub_proc(3, "medium", 4_000),
            stub_proc(4, "p4", 100),
            stub_proc(5, "p5", 200),
            stub_proc(6, "p6", 300),
            stub_proc(7, "dropped", 50),
        ];
        let line = incident_line(&m, &mut procs, Mode::Build, "mode_enter_build");
        assert!(
            line.ends_with("]}\n"),
            "procs array and record are closed, newline kept"
        );
        assert!(line.contains(r#""mode":"build""#));
        assert!(line.contains(r#""reason":"mode_enter_build""#));
        assert!(line.contains(r#""psi_mem_full_total_us":860"#));
        assert!(line.contains(r#""psi_io_some10":4.11"#));
        assert!(line.contains(r#""gpu_busy":51"#));
        assert!(line.contains(r#""gpu_vram_mb":1192"#));
        assert!(
            line.contains(r#""gpu_edge_c":46.0"#),
            "edge temperature is recorded"
        );
        // Non-zram swap only: the 300 MiB swapfile, never the zram tier.
        assert!(
            line.contains(r#""swap_disk_kb":307200"#),
            "swapfile counted: {line}"
        );
        assert!(
            !line.contains(r#""swap_disk_kb":369408"#),
            "zram not double counted"
        );
        // Only the five biggest processes survive, ordered by RSS descending:
        // huge(900000) > medium(4000) > p6(300) > p5(200) > p4(100); the
        // 50 KiB and 10 KiB entries fall off the end of the cap.
        let huge = line.find("huge").expect("huge kept");
        let medium = line.find("medium").expect("medium kept");
        let p6 = line.find("p6").expect("p6 kept");
        let p5 = line.find("p5").expect("p5 kept");
        let p4 = line.find("p4").expect("p4 kept");
        assert!(
            huge < medium && medium < p6 && p6 < p5 && p5 < p4,
            "sorted by rss desc: {line}"
        );
        assert!(!line.contains("dropped"), "the 50 KiB entry is capped out");
        assert!(
            !line.contains("\"small\""),
            "the 10 KiB entry is capped out"
        );
        let entries = line.matches(r#"{"pid":"#).count();
        assert_eq!(entries, 5, "exactly five process records: {line}");
    }

    #[test]
    fn stutter_incident_line_keeps_numbers_finite_and_action_optional() {
        let inc = crate::stutter::StutterIncident {
            t_start_ms: 0,
            dur_ms: 16_024,
            peak_stall_ms: 14.52,
            weighted_shares: [0.9486, 0.0, 0.0, 0.0, 0.0003, 0.0, 0.0],
            weighted_unknown: 0.0511,
            confidence: 0.791,
            target_pid: 6773,
            target_name: "helium".to_string(),
            top_cause: "cpu_runqueue_contention".to_string(),
            action_taken: None,
            outcome_pct: None,
        };
        let line = stutter_incident_line(Mode::Gaming, &inc);
        assert!(line.starts_with(r#"{"type":"stutter_dna""#));
        assert!(line.contains(r#""action":null"#), "absent action is null");
        assert!(line.contains(r#""outcome_pct":null"#));
        assert!(!line.contains("NaN") && !line.contains("inf"), "{line}");

        let with_action = crate::stutter::StutterIncident {
            action_taken: Some("cpu_weight_clamp".to_string()),
            outcome_pct: Some(f64::NAN),
            ..inc
        };
        let line = stutter_incident_line(Mode::Desktop, &with_action);
        assert!(line.contains(r#""action":"cpu_weight_clamp""#));
        assert!(
            line.contains(r#""outcome_pct":null"#),
            "a non-finite outcome must not leak NaN into the log: {line}"
        );
    }

    #[test]
    fn append_incident_line_rotates_past_the_size_limit() {
        let dir =
            std::env::temp_dir().join(format!("syszen-incident-rotate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("incidents.jsonl");
        fs::write(&path, "x".repeat(512 * 1024 + 1)).unwrap();
        append_incident_line_to(&path, "{\"fresh\":true}\n").unwrap();
        let rotated = dir.join("incidents.jsonl.1");
        assert!(rotated.exists(), "oversized log is rotated aside");
        assert_eq!(
            fs::metadata(&rotated).unwrap().len(),
            512 * 1024 + 1,
            "the previous log is preserved intact"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"fresh\":true}\n");
        append_incident_line_to(&path, "{\"second\":true}\n").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "{\"fresh\":true}\n{\"second\":true}\n",
            "appends accumulate without rewriting history"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_incident_record_preserves_log_on_partial_write_and_retries() {
        let dir =
            std::env::temp_dir().join(format!("syszen-incident-write-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("incidents.jsonl");
        let previous = "{\"previous\":true}\n";
        fs::write(&path, previous).unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        let error = append_incident_record(&mut file, len, |file| {
            file.write_all(b"{\"fresh\"")?;
            Err(io::Error::other("injected write failure"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "injected write failure");
        assert_eq!(fs::read_to_string(&path).unwrap(), previous);

        drop(file);
        append_incident_line_to(&path, "{\"fresh\":true}\n").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!("{previous}{{\"fresh\":true}}\n")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn append_incident_line_preserves_log_on_rotation_failure_and_retries() {
        let dir =
            std::env::temp_dir().join(format!("syszen-incident-retry-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("incidents.jsonl");
        let rotated = dir.join("incidents.jsonl.1");
        let previous = "x".repeat(512 * 1024 + 1);
        fs::write(&path, &previous).unwrap();
        fs::create_dir(&rotated).unwrap();
        fs::write(rotated.join("previous"), "previous archive").unwrap();

        let line = "{\"fresh\":true}\n";
        let mut log = IncidentLog::default();
        assert!(log.enqueue(line.to_owned(), 0));
        log.flush(&path, 0);
        log.flush(&path, INCIDENT_MIN_INTERVAL_MS - 1);
        assert_eq!(log.failures, 2);
        assert_eq!(log.last_error_ms, Some(0));
        log.flush(&path, INCIDENT_MIN_INTERVAL_MS);
        assert_eq!(log.failures, 3);
        assert_eq!(log.last_error_ms, Some(INCIDENT_MIN_INTERVAL_MS));
        assert_eq!(log.pending.len(), 1);
        assert!(fs::read(&path).unwrap() == previous.as_bytes());
        assert_eq!(
            fs::read_to_string(rotated.join("previous")).unwrap(),
            "previous archive"
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);

        fs::remove_dir_all(&rotated).unwrap();
        log.flush(&path, INCIDENT_MIN_INTERVAL_MS + 1);
        assert!(log.pending.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), line);
        assert!(fs::read(&rotated).unwrap() == previous.as_bytes());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn incident_reason_prefers_memory_then_mode_then_psi() {
        assert_eq!(
            incident_reason(true, true, Mode::Gaming),
            "memory_full_psi_trigger"
        );
        assert_eq!(
            incident_reason(false, true, Mode::Gaming),
            "mode_enter_gaming"
        );
        assert_eq!(
            incident_reason(false, true, Mode::Build),
            "mode_enter_build"
        );
        assert_eq!(
            incident_reason(false, true, Mode::Desktop),
            "mode_restore_desktop"
        );
        assert_eq!(
            incident_reason(false, false, Mode::Gaming),
            "psi_full_growth"
        );
    }

    // RULE watchdog-fd-recovery / audit-2026-12-20 P1-3: a dead PSI trigger is
    // retried with bounded doubling backoff and then a terminal state, so the
    // urgent memory wakeup comes back after a transient error instead of being
    // lost for the session — without spinning forever on a permanently dead fd.
    #[test]
    fn psi_reopen_backoff_doubles_caps_and_goes_terminal() {
        assert_eq!(psi_reopen_delay_ms(0), Some(500));
        assert_eq!(psi_reopen_delay_ms(1), Some(1_000));
        assert_eq!(psi_reopen_delay_ms(2), Some(2_000));
        assert_eq!(psi_reopen_delay_ms(3), Some(4_000));
        assert_eq!(psi_reopen_delay_ms(4), Some(8_000));
        assert_eq!(psi_reopen_delay_ms(5), Some(16_000));
        // Monotonic non-decreasing and never above the 30 s cap.
        let mut prev = 0;
        for attempts in 0..6 {
            let delay = psi_reopen_delay_ms(attempts).unwrap();
            assert!(delay >= prev, "backoff must not shrink");
            assert!(delay <= 30_000);
            prev = delay;
        }
        // Terminal after six attempts: the caller stops retrying and logs it.
        assert_eq!(psi_reopen_delay_ms(6), None);
        assert_eq!(psi_reopen_delay_ms(100), None);
    }

    #[test]
    fn psi_full_growth_needs_a_baseline_and_a_real_stall() {
        assert!(!psi_full_grew((1_000, 1_000), None));
        assert!(!psi_full_grew((1_100_000, 500), Some((1_000_000, 500))));
        assert!(psi_full_grew((1_100_001, 500), Some((1_000_000, 500))));
        assert!(psi_full_grew((500, 1_100_001), Some((500, 1_000_000))));
        // A clock jump backwards saturates to a zero delta.
        assert!(!psi_full_grew((500, 500), Some((2_000_000, 2_000_000))));
    }

    #[test]
    fn drm_busy_needs_the_same_pid_and_a_long_enough_window() {
        // No baseline yet.
        assert_eq!(drm_busy_pct(None, 7, 50_000_000, 1, 1_000), None);
        // Foreground changed between samples.
        let prev = Some((7i32, 0u64, 1u64, 0u64));
        assert_eq!(drm_busy_pct(prev, 9, 50_000_000, 1, 1_000), None);
        // Window shorter than 100 ms.
        assert_eq!(drm_busy_pct(prev, 7, 50_000_000, 1, 50), None);
        // Half-busy single engine over exactly one second.
        let busy = drm_busy_pct(prev, 7, 500_000_000, 1, 1_000).unwrap();
        assert!((busy - 50.0).abs() < 1e-9, "{busy}");
        // Two engines, one fully busy: same 50%.
        let busy = drm_busy_pct(prev, 7, 1_000_000_000, 2, 1_000).unwrap();
        assert!((busy - 50.0).abs() < 1e-9, "{busy}");
        // Overflowing engine time clamps at 100%.
        assert_eq!(drm_busy_pct(prev, 7, 9_000_000_000, 1, 1_000), Some(100.0));
    }

    #[test]
    fn majflt_rate_reports_zero_for_short_windows_and_resets() {
        assert_eq!(majflt_rate(None, 100, 1_000), 0.0);
        // 150 ms window is below the 200 ms floor.
        assert_eq!(majflt_rate(Some((0, 850)), 40, 1_000), 0.0);
        // 40 faults over half a second = 80 per second.
        let rate = majflt_rate(Some((0, 500)), 40, 1_000);
        assert!((rate - 80.0).abs() < 1e-9, "{rate}");
        // Counter went down (reboot/restart) saturates at zero.
        let rate = majflt_rate(Some((100, 500)), 10, 1_000);
        assert_eq!(rate, 0.0);
    }

    #[test]
    fn doctor_gate_defers_under_overhead_but_yields_to_force() {
        // 30 minutes elapsed and nothing deferred.
        assert!(doctor_due(1_900_000, 0, false, false));
        // Doctor ran recently.
        assert!(!doctor_due(1_000, 1_000_000, false, false));
        // Overhead level >= 2 defers maintenance even when the window elapsed.
        assert!(!doctor_due(1_900_000, 0, true, false));
        // Deferral outranks an explicit request: the daemon must not trade
        // its own overhead for diagnostics while it is already saturated.
        assert!(!doctor_due(1_900_000, 0, true, true));
        // A forced doctor run outside deferral fires immediately.
        assert!(doctor_due(1_000, 1_000_000, false, true));
    }

    #[test]
    fn incidents_are_rate_limited_except_mode_changes() {
        assert!(!incident_due(false, 59_999, 0));
        assert!(incident_due(false, 60_000, 0));
        assert!(incident_due(true, 1, 0));
    }

    #[test]
    fn io_psi_events_are_coalesced() {
        assert_eq!(io_event_min_interval_ms(1_000), 2_000);
        assert_eq!(io_event_min_interval_ms(15_000), 7_500);
        assert_eq!(io_event_min_interval_ms(120_000), 10_000);
    }

    #[test]
    fn self_stat_parser_handles_parentheses_in_comm() {
        let text =
            "123 (sys zen (daemon)) S 1 2 3 4 5 6 7 8 9 10 100 50 0 0 20 0 4 0 999 123456 512";
        assert_eq!(parse_self_stat(text), Some((150, 512)));
        assert_eq!(parse_self_stat("broken"), None);
        assert_eq!(cpu_pct_from_ticks(100, 100, 1_000), 100.0);
        assert_eq!(cpu_pct_from_ticks(250, 250, 2_000), 50.0);
        assert_eq!(cpu_pct_from_ticks(10, 0, 1_000), 0.0);
    }

    #[test]
    fn overhead_budget_escalates_and_recovers_with_hysteresis() {
        let mut budget = OverheadBudget::default();
        budget.observe_sample(0, 100, 1_000, 3.0, 20 * 1024 * 1024);
        assert_eq!(budget.level, 0);
        budget.observe_sample(10_000, 100, 1_000, 3.0, 20 * 1024 * 1024);
        assert_eq!(budget.level, 1);
        for now_ms in (11_000..=80_000).step_by(1_000) {
            budget.observe_sample(now_ms, 0, 1_000, 0.0, 0);
        }
        assert_eq!(budget.level, 0);
    }

    #[test]
    fn write_coalescing_and_epoll_deadlines() {
        assert!(!body_write_due(false, 4_999, 0, 5_000, 2, 1));
        assert!(body_write_due(false, 5_000, 0, 5_000, 2, 1));
        assert!(!body_write_due(false, 5_000, 0, 5_000, 1, 1));
        assert!(body_write_due(false, 30_000, 0, 5_000, 1, 1));
        assert_eq!(epoll_timeout_ms(1_000, 16_000, None, 0), 9_000);
        assert_eq!(epoll_timeout_ms(1_000, 16_000, Some(3_000), 0), 2_000);
        assert_eq!(epoll_timeout_ms(20_000, 16_000, None, 0), 50);
    }

    #[test]
    fn esc_keeps_json_lines_on_one_line() {
        assert_eq!(esc("plain"), "plain");
        assert_eq!(esc("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(esc("a\nb\rc\td"), "a b c d");
        // C0 controls vanish, but DEL and non-ASCII survive unchanged.
        assert_eq!(esc("a\u{1}b\u{7f}c"), "ab\u{7f}c");
        assert_eq!(esc("привет"), "привет");
    }

    #[test]
    fn body_hash_is_stable_and_detects_a_single_byte_change() {
        assert_eq!(body_hash(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(body_hash("syszen"), body_hash("syszen"));
        assert_ne!(body_hash("syszen"), body_hash("syszen "));
    }

    #[test]
    fn doctor_issues_name_each_health_class() {
        // sched_ext not enabled is always reported.
        let mut m = SystemMetrics::default();
        m.sched.sched_ext_state = "disabled".to_string();
        m.sched.sched_ext_ops = "none".to_string();
        let issues = doctor_issues(&m);
        assert!(issues.iter().any(|(k, _)| *k == "sched_ext"));
        assert!(!issues.iter().any(|(k, _)| *k == "gpu_temp"));

        m.sched.sched_ext_state = "enabled".to_string();
        assert!(!doctor_issues(&m).iter().any(|(k, _)| *k == "sched_ext"));

        // GPU temperature uses the hotter of edge/junction and only above 88 C.
        m.gpus = vec![crate::metrics::GpuInfo {
            model: "test".to_string(),
            temp_edge_c: 70.0,
            temp_junc_c: 89.5,
            ..Default::default()
        }];
        assert!(doctor_issues(&m).iter().any(|(k, _)| *k == "gpu_temp"));

        // NVMe only reports when a temperature was actually read.
        m.gpus.clear();
        m.nvmes = vec![crate::metrics::NvmeInfo {
            name: "nvme0".to_string(),
            temp_c: None,
            ..Default::default()
        }];
        assert!(!doctor_issues(&m).iter().any(|(k, _)| *k == "nvme_temp"));
        m.nvmes[0].temp_c = Some(73.0);
        assert!(doctor_issues(&m).iter().any(|(k, _)| *k == "nvme_temp"));

        // Non-zram swap spill is counted separately from zram.
        m.nvmes.clear();
        m.swaps = vec![
            crate::metrics::SwapTier {
                kind: "zram".to_string(),
                path: "/dev/zram0".to_string(),
                used_bytes: 8 * 1024 * 1024 * 1024,
                ..Default::default()
            },
            crate::metrics::SwapTier {
                kind: "file".to_string(),
                path: "/swapfile".to_string(),
                used_bytes: 0,
                ..Default::default()
            },
        ];
        assert!(!doctor_issues(&m).iter().any(|(k, _)| *k == "swap_spill"));
        m.swaps[1].used_bytes = 257 * 1024 * 1024;
        assert!(doctor_issues(&m).iter().any(|(k, _)| *k == "swap_spill"));

        // IRQ PSI only fires above the floor and only when present.
        m.swaps.clear();
        m.psi_irq.present = false;
        m.psi_irq.some10 = 50.0;
        assert!(!doctor_issues(&m).iter().any(|(k, _)| *k == "irq_psi"));
        m.psi_irq.present = true;
        m.psi_irq.some10 = 5.0;
        assert!(doctor_issues(&m).iter().any(|(k, _)| *k == "irq_psi"));
    }

    #[test]
    fn notify_due_mutes_gaming_and_rate_limits_each_key() {
        let issues = vec![
            ("net_retrans", "retransmissions are high".to_string()),
            ("irq", "single queue without rps".to_string()),
        ];
        let mut last: HashMap<&'static str, u64> = HashMap::new();

        // A brand-new key is rate limited for the first hour after epoch
        // zero, so nothing fires until the window has passed.
        assert!(notify_due(&issues, Mode::Desktop, true, &mut last, 1_000).is_empty());

        // Disabled notifications and Gaming produce nothing and record nothing.
        assert!(notify_due(&issues, Mode::Desktop, false, &mut last, 10_000).is_empty());
        assert!(notify_due(&issues, Mode::Gaming, true, &mut last, 10_000).is_empty());
        assert!(last.is_empty(), "muted calls must not consume the budget");

        // The first eligible Desktop pass reports both and stamps them.
        let first = notify_due(&issues, Mode::Desktop, true, &mut last, 10_000);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].0, "net_retrans");
        assert_eq!(last.get("net_retrans"), Some(&10_000));

        // Inside the hour it stays silent, one second past it is due again.
        assert!(notify_due(&issues, Mode::Desktop, true, &mut last, 11_000).is_empty());
        let later = notify_due(&issues, Mode::Desktop, true, &mut last, 10_000 + 3_601);
        assert_eq!(later.len(), 2, "rate limit expires after an hour");
    }

    #[test]
    fn incident_and_io_event_windows_are_bounded() {
        assert!(incident_due(true, 0, 0), "a mode change always records");
        assert!(!incident_due(false, 59_999, 0));
        assert!(incident_due(false, 60_000, 0));
        assert!(
            !incident_due(false, 30_000, 90_000),
            "a clock jump back saturates to no elapsed time"
        );
        assert_eq!(io_event_min_interval_ms(0), 2_000);
        assert_eq!(io_event_min_interval_ms(4_000), 2_000);
        assert_eq!(io_event_min_interval_ms(8_000), 4_000);
        assert_eq!(io_event_min_interval_ms(60_000), 10_000);
    }

    #[test]
    fn cpu_percentage_handles_zero_denominators() {
        assert_eq!(cpu_pct_from_ticks(100, 0, 1_000), 0.0);
        assert_eq!(cpu_pct_from_ticks(100, 100, 0), 0.0);
        // 50 ticks of 100 Hz over one second is half of one core.
        assert!((cpu_pct_from_ticks(50, 100, 1_000) - 50.0).abs() < 0.001);
        // A full second of one core at 100 Hz is 100 percent, not 100_000.
        assert!((cpu_pct_from_ticks(100, 100, 1_000) - 100.0).abs() < 0.001);
    }

    #[test]
    fn reap_drops_finished_children_only() {
        let mut children: Vec<Child> = Vec::new();
        children.push(
            Command::new("/bin/true")
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn /bin/true"),
        );
        let mut long = Command::new("/bin/sleep");
        long.arg("30");
        children.push(long.spawn().expect("spawn /bin/sleep"));
        // Give the short child time to exit.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            reap(&mut children);
            if children.len() == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(children.len(), 1, "only the sleeping child survives");
        for child in &mut children {
            let _ = child.kill();
            let _ = child.wait();
        }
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

        let write_failed = !write_runtime_json(&path, body);
        fs::remove_file(&parent).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&path).unwrap();
        let rename_failed = !write_runtime_json(&path, body);
        assert!(path.is_dir());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);

        fs::remove_dir(&path).unwrap();
        let retried = write_runtime_json(&path, body);
        assert_eq!(fs::read_to_string(&path).unwrap(), body);
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();

        assert!(write_failed);
        assert!(rename_failed);
        assert!(retried);
    }

    #[test]
    fn runtime_json_is_written_atomically_and_leaves_no_tmp() {
        let dir = std::env::temp_dir().join(format!("syszen-runtime-json-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        write_runtime_json(&path, "{\"ok\":true}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"ok\":true}");
        write_runtime_json(&path, "{\"ok\":false}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"ok\":false}");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary files are left behind"
        );
        // A missing parent directory fails without panicking.
        write_runtime_json(&dir.join("missing").join("state.json"), "{}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn body_write_due_honours_force_interval_and_the_heartbeat() {
        // force always writes, even when nothing changed and no time passed.
        assert!(body_write_due(true, 1_000, 1_000, 5_000, 7, 7));
        // Inside the window nothing happens without force.
        assert!(!body_write_due(false, 3_000, 1_000, 5_000, 9, 7));
        // The window elapsed and the body changed: write now.
        assert!(body_write_due(false, 6_000, 1_000, 5_000, 9, 7));
        // Same body inside 30 s: skip, so idle ticks do not rewrite the file.
        assert!(!body_write_due(false, 6_000, 1_000, 5_000, 7, 7));
        // Same body past the 30 s heartbeat: write anyway to prove liveness.
        assert!(body_write_due(false, 31_000, 1_000, 5_000, 7, 7));
        // A clock that jumps backwards must not look like a huge elapsed time.
        assert!(!body_write_due(false, 500, 1_000, 5_000, 9, 7));
    }

    #[test]
    fn epoll_timeout_stays_inside_the_busy_loop_and_poll_bounds() {
        // A deadline 3 s ahead yields a 3 s epoll timeout.
        assert_eq!(epoll_timeout_ms(1_000, 4_000, None, 1_000), 3_000);
        // A deadline in the past never becomes zero, which would spin.
        assert_eq!(epoll_timeout_ms(10_000, 9_000, None, 10_000), 50);
        // The watchdog caps a far-future timer at ten seconds.
        assert_eq!(epoll_timeout_ms(0, 999_000, None, 0), 10_000);
        // A pending debounce deadline narrows the wait.
        assert_eq!(epoll_timeout_ms(0, 9_000, Some(1_200), 0), 1_200);
        // A pending deadline far past the watchdog cap still respects the cap.
        assert_eq!(epoll_timeout_ms(0, 60_000, Some(59_000), 0), 10_000);
    }

    #[test]
    fn overhead_budget_intervals_match_levels() {
        let mut budget = OverheadBudget::default();
        assert_eq!(budget.aux_interval_ms(), 200);
        assert_eq!(budget.policy_interval_ms(), 5_000);
        assert_eq!(budget.poll_floor_ms(), 0);
        budget.level = 2;
        assert_eq!(budget.aux_interval_ms(), 10_000);
        assert_eq!(budget.policy_interval_ms(), 10_000);
        budget.level = 4;
        assert_eq!(budget.poll_floor_ms(), 5_000);
    }
}
