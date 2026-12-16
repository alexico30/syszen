use crate::clean::{clean_dir_max_bytes, clean_user_tmp_top};
use crate::config::Config;
use crate::metrics::{collect_metrics, SystemMetrics};
use crate::policy::{Mode, PolicyEngine};
use crate::procfs::{collect_procs_light, enrich_proc, ProcEntry};
use crate::state::state_path;
use crate::sys::{
    acquire_flock, current_uid, disk_free_bytes, now_monotonic_ms, now_unix_secs, open_psi_trigger,
    sd_notify, Epoll, EpollEvent, Inotify, SignalFd, TimerFd, EPOLLERR, EPOLLHUP, EPOLLIN,
    EPOLLPRI, SIGHUP, SIGINT, SIGTERM,
};
use crate::telemetry::{
    compute_responsiveness_risk, read_drm_fdinfo_engine_ns, telemetry_live_json, MangoHudTailer,
    Phase2Telemetry, ResponsivenessInput,
};
use crate::webui::{policy_state_path, stutter_state_path, telemetry_state_path};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, Command};

pub fn lock_path() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("syszen.lock");
        }
    }
    PathBuf::from(format!("/tmp/syszen-{}.lock", current_uid()))
}

pub fn incidents_path() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_STATE_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("syszen").join("incidents.jsonl");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".local/state/syszen/incidents.jsonl")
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

fn write_incident(m: &SystemMetrics, procs: &mut [ProcEntry], mode: Mode, reason: &str) {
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
    for (i, p) in procs.iter_mut().take(5).enumerate() {
        enrich_proc(p);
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
    append_incident_line(&line);
}

fn append_incident_line(line: &str) {
    let path = incidents_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > 512 * 1024 {
            let mut rotated = path.clone().into_os_string();
            rotated.push(".1");
            let _ = fs::rename(&path, PathBuf::from(rotated));
        }
    }
    match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(mut f) => {
            let _ = f.write_all(line.as_bytes());
        }
        Err(e) => eprintln!("syszen: cannot write incident log {}: {e}", path.display()),
    }
}

fn write_stutter_incident(mode: Mode, inc: &crate::stutter::StutterIncident) {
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
    append_incident_line(&(line + "\n"));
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

fn notify_issues(
    issues: &[(&'static str, String)],
    mode: Mode,
    enable_notify: bool,
    last: &mut HashMap<&'static str, u64>,
    children: &mut Vec<Child>,
) {
    reap(children);
    if !enable_notify || matches!(mode, Mode::Gaming) {
        return;
    }
    let now = now_unix_secs();
    for (key, msg) in issues {
        if now.saturating_sub(*last.get(key).unwrap_or(&0)) < 3600 {
            continue;
        }
        last.insert(key, now);
        match Command::new("notify-send")
            .args(["-u", "normal", "syszen", msg])
            .spawn()
        {
            Ok(child) => children.push(child),
            Err(e) => eprintln!("syszen: notify-send failed: {e}"),
        }
    }
}

fn run_clean(dry_run: bool) {
    let tmp = clean_user_tmp_top(current_uid(), 86_400, dry_run);
    eprintln!(
        "syszen: clean /tmp top: {} files, {} bytes, {} errors (dry_run={dry_run})",
        tmp.files_removed, tmp.bytes_freed, tmp.errors
    );
    if let Ok(home) = std::env::var("HOME") {
        let thumbs = PathBuf::from(home).join(".cache/thumbnails");
        match clean_dir_max_bytes(&thumbs, 128 * 1024 * 1024, 3 * 86_400, dry_run) {
            Ok(s) => eprintln!(
                "syszen: clean thumbnails: {} files, {} bytes, {} errors",
                s.files_removed, s.bytes_freed, s.errors
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("syszen: clean thumbnails failed: {e}"),
        }
    }
}

#[derive(Default)]
struct DaemonTelemetry {
    mangohud: MangoHudTailer,
    prev_drm: Option<(i32, u64, u64, u64)>,
    prev_majflt: Option<(u64, u64)>,
    last_policy_json: String,
}

fn write_runtime_json(path: &PathBuf, body: &str) {
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("syszen"),
        std::process::id()
    ));
    if fs::write(&tmp, body).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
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
    dry_run: bool,
    last_doctor_ms: &mut u64,
    last_clean_ms: &mut u64,
    state_seq: &mut u64,
    last_state_write_ms: &mut u64,
    last_incident_ms: &mut u64,
    wake_jitter_ms: f64,
    force_doctor: bool,
) -> Mode {
    let m = collect_metrics();
    let mut procs = collect_procs_light(Some(current_uid()));
    let mode = policy.tick(&m, &procs);
    let now_ms = now_monotonic_ms();
    let mode_changed = prev_mode.is_some_and(|pm| pm != mode);
    *prev_mode = Some(mode);

    let cur = (m.psi_mem.full_total_us, m.psi_io.full_total_us);
    let grew = match *prev_full {
        Some((pm, pi)) => cur.0.saturating_sub(pm) > 100_000 || cur.1.saturating_sub(pi) > 100_000,
        None => false,
    };
    let write_incident_now = (grew || mem_full_trigger || mode_changed)
        && incident_due(mode_changed, now_ms, *last_incident_ms);
    if write_incident_now {
        let reason = if mem_full_trigger {
            "memory_full_psi_trigger"
        } else if mode_changed {
            match mode {
                Mode::Gaming => "mode_enter_gaming",
                Mode::Build => "mode_enter_build",
                Mode::Desktop => "mode_restore_desktop",
            }
        } else {
            "psi_full_growth"
        };
        write_incident(&m, &mut procs, mode, reason);
        *last_incident_ms = now_ms;
    }
    // Keep the old baseline while an incident is rate-limited so the next
    // eligible record aggregates the whole stall instead of losing it.
    if write_incident_now || !grew {
        *prev_full = Some(cur);
    }

    for inc in policy.drain_stutter_incidents() {
        write_stutter_incident(mode, &inc);
    }

    if force_doctor || mode_changed || now_ms.saturating_sub(*last_state_write_ms) >= 200 {
        *state_seq = state_seq.saturating_add(1);
        *last_state_write_ms = now_ms;
        let snap = policy.snapshot(&m, now_ms, *state_seq);
        let _ = snap.write_atomic(&state_path());
        write_runtime_json(&stutter_state_path(), &policy.stutter_live_json());
        let pjson = policy.policy_live_json();
        if pjson != telemetry.last_policy_json {
            write_runtime_json(&policy_state_path(), &pjson);
            telemetry.last_policy_json = pjson;
        }

        let fg_pid = procs.iter().max_by_key(|p| p.rss_kb).map_or(0, |p| p.pid);
        let drm_busy_pct = read_drm_fdinfo_engine_ns(fg_pid)
            .and_then(|(ns, eng)| {
                let res = if let Some((ppid, pns, _peng, pms)) = telemetry.prev_drm {
                    let dt_ns = now_ms.saturating_sub(pms).saturating_mul(1_000_000);
                    if ppid == fg_pid && dt_ns >= 100_000_000 {
                        let busy = ns.saturating_sub(pns) as f64
                            / (dt_ns as f64 * eng.max(1) as f64)
                            * 100.0;
                        Some(busy.clamp(0.0, 100.0))
                    } else {
                        None
                    }
                } else {
                    None
                };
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

        let majflt_s = telemetry.prev_majflt.map_or(0.0, |(pm, pms)| {
            let dt = now_ms.saturating_sub(pms) as f64 / 1000.0;
            if dt >= 0.2 {
                m.vmstat.pgmajfault.saturating_sub(pm) as f64 / dt
            } else {
                0.0
            }
        });
        telemetry.prev_majflt = Some((m.vmstat.pgmajfault, now_ms));

        let ft = telemetry.mangohud.poll(now_ms, None);
        let st = policy.last_stutter();
        let wait_ratio = (st.runq_ms / policy.poll_interval_ms().max(100) as f64).clamp(0.0, 1.0);
        let score = compute_responsiveness_risk(&ResponsivenessInput {
            cpu_wait_ratio: wait_ratio,
            mem_psi_some10: m.psi_mem.some10,
            cpu_psi_some10: m.psi_cpu.some10,
            io_psi_some10: m.psi_io.some10,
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
        write_runtime_json(&telemetry_state_path(), &tel_json);
    }

    if force_doctor || now_ms.saturating_sub(*last_doctor_ms) >= 30 * 60 * 1000 {
        *last_doctor_ms = now_ms;
        let issues = doctor_issues(&m);
        for (_, msg) in &issues {
            eprintln!("syszen doctor: {msg}");
        }
        notify_issues(&issues, mode, enable_notify, notify_last, children);
    }
    if (force_doctor || now_ms.saturating_sub(*last_clean_ms) >= 30 * 60 * 1000)
        && !matches!(mode, Mode::Gaming)
    {
        *last_clean_ms = now_ms;
        run_clean(dry_run);
    }
    mode
}

pub fn run_daemon(cfg: Config, foreground: bool) -> i32 {
    let mut dry_run = cfg.dry_run;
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
    let mut last_clean_ms = 0u64;
    let mut state_seq = 0u64;
    let mut last_state_write_ms = 0u64;
    let mut last_incident_ms = 0u64;
    let mut last_tick_ms;
    let mut pending_event_min_ms: Option<u64> = None;
    let mut pending_mem_full_trigger = false;
    let mut last_watchdog_ms = now_monotonic_ms();
    let mut telemetry = DaemonTelemetry::default();
    let mut next_expected_tick_ms = now_monotonic_ms().saturating_add(cur_interval);
    let _ = tick_once(
        &mut policy,
        &mut telemetry,
        &mut prev_full,
        &mut prev_mode,
        false,
        &mut children,
        &mut notify_last,
        enable_notify,
        dry_run,
        &mut last_doctor_ms,
        &mut last_clean_ms,
        &mut state_seq,
        &mut last_state_write_ms,
        &mut last_incident_ms,
        0.0,
        true,
    );
    last_tick_ms = now_monotonic_ms();
    let mut exit_code = 0;
    'main: loop {
        reap(&mut children);
        let mut events: [EpollEvent; 16] = std::array::from_fn(|_| EpollEvent::default());
        let n = match epoll.wait(&mut events, 1000) {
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
                                    dry_run = new_cfg.dry_run;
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
            let _ = tick_once(
                &mut policy,
                &mut telemetry,
                &mut prev_full,
                &mut prev_mode,
                mem_full_trigger,
                &mut children,
                &mut notify_last,
                enable_notify,
                dry_run,
                &mut last_doctor_ms,
                &mut last_clean_ms,
                &mut state_seq,
                &mut last_state_write_ms,
                &mut last_incident_ms,
                wake_jitter_ms,
                false,
            );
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
}
