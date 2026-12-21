use super::clean::{
    candidate_roots, clean_dir_safe_budgeted, dir_usage_bytes_budgeted, CleanBudget,
};
use super::daemon;
use super::ffi::{
    GetConsoleMode, GetCurrentProcessId, GetCurrentThread, GetStdHandle, GetTickCount64,
    PeekConsoleInputW, ReadConsoleInputW, SetConsoleMode, SetThreadPriority, SwitchToThread,
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, ENABLE_VIRTUAL_TERMINAL_PROCESSING, INPUT_EVENT_UNION,
    INPUT_RECORD, KEY_EVENT, KEY_EVENT_RECORD, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_NORMAL, TIMER_ALL_ACCESS,
};
use super::latency;
use super::probe::{collect_metrics, collect_procs, compute_cpu_pct, is_protected_process_cfg};
use crate::config::{user_config_path, Config};
use crate::profile::{profiles_path, ProfileStore};
use crate::render;
use crate::state::{
    find_array, find_f64, find_i64, find_str, find_u64, parse_shares_7, split_objects, state_path,
    StateSnapshot,
};
use crate::webui::{export_cockpit_html, serve_cockpit, stutter_state_path, telemetry_state_path};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

fn enable_vt_output() -> bool {
    if std::env::var_os("NO_COLOR").is_some() || std::env::var("CLICOLOR").as_deref() == Ok("0") {
        return false;
    }
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if handle.is_null() || handle as isize == -1 {
        return false;
    }
    let mut mode = 0u32;
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return false;
    }
    if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
        let _ = unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) };
    }
    true
}

fn paint(color: bool, code: &str, s: &str) -> String {
    if color {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn meter_bar(used: u64, total: u64, width: usize) -> String {
    if total == 0 || width == 0 {
        return String::new();
    }
    let ratio = (used.min(total) as f64 / total as f64).clamp(0.0, 1.0);
    let fill = (ratio * width as f64).round() as usize;
    let empty = width.saturating_sub(fill);
    format!(
        "[{}{}] {:.0}%",
        "#".repeat(fill),
        "-".repeat(empty),
        ratio * 100.0
    )
}

fn poll_console_key() -> Option<u8> {
    let hin = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if hin.is_null() || hin as isize == -1 {
        return None;
    }
    let dummy = INPUT_RECORD {
        EventType: 0,
        _pad: 0,
        Event: INPUT_EVENT_UNION {
            KeyEvent: KEY_EVENT_RECORD::default(),
        },
    };
    let mut rec = [dummy; 4];
    let mut count = 0u32;
    if unsafe { PeekConsoleInputW(hin, rec.as_mut_ptr(), 4, &mut count) } == 0 || count == 0 {
        return None;
    }
    if unsafe { ReadConsoleInputW(hin, rec.as_mut_ptr(), count.min(4), &mut count) } == 0 {
        return None;
    }
    for r in rec.iter().take(count as usize) {
        if r.EventType == KEY_EVENT {
            let ke = unsafe { r.Event.KeyEvent };
            if ke.bKeyDown != 0 && ke.UnicodeChar != 0 && ke.UnicodeChar < 128 {
                return Some(ke.UnicodeChar as u8);
            }
        }
    }
    None
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn snapshot_is_fresh(snapshot: &StateSnapshot, now_mono_ms: u64, now_wall_s: u64) -> bool {
    // The wall clock in the snapshot is rounded to seconds. Its age must fit
    // both the freshness budget and the uptime of this boot.
    let wall_age_ms = now_wall_s
        .saturating_sub(snapshot.ts_wall_s)
        .saturating_sub(1)
        .saturating_mul(1_000);
    snapshot.ts_mono_ms <= now_mono_ms
        && !snapshot.is_stale(now_mono_ms)
        && wall_age_ms <= now_mono_ms
        && !snapshot.is_stale(snapshot.ts_mono_ms.saturating_add(wall_age_ms))
}

fn read_active_snapshot() -> Option<StateSnapshot> {
    let snapshot = StateSnapshot::read_from(&state_path())?;
    let now_mono_ms = unsafe { GetTickCount64() };
    let now_wall_s = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    snapshot_is_fresh(&snapshot, now_mono_ms, now_wall_s).then_some(snapshot)
}

pub fn cmd_status(cfg: &Config, json: bool) -> i32 {
    let m1 = collect_metrics();
    let p1 = collect_procs();
    std::thread::sleep(Duration::from_millis(250));
    let m2 = collect_metrics();
    let mut p2 = collect_procs();
    let cpu_pct = compute_cpu_pct(m1.cpu_times, m2.cpu_times);
    let prev_cpu: HashMap<(u32, u64), u64> = p1
        .iter()
        .map(|p| ((p.pid, p.creation_100ns), p.cpu_100ns))
        .collect();
    p2.sort_by_key(|a| std::cmp::Reverse(a.working_set_kb));

    let snap = read_active_snapshot();
    if json {
        let mut out = format!(
            r#"{{"schema_version":3,"platform":"windows","cpu_count":{},"cpu_pct":{:.2},"mem_load_pct":{},"total_phys_bytes":{},"avail_phys_bytes":{},"power_scheme":"{}","elevated":{},"snapshot":{},"procs":["#,
            m2.cpu_count,
            cpu_pct,
            m2.mem.memory_load_pct,
            m2.mem.total_phys_bytes,
            m2.mem.avail_phys_bytes,
            esc(&m2.power_scheme_name),
            m2.elevated,
            snap.as_ref()
                .map(|s| s.to_json().trim_end().to_string())
                .unwrap_or_else(|| "null".to_string()),
        );
        for (i, p) in p2.iter().take(15).enumerate() {
            let dcpu = p.cpu_100ns.saturating_sub(
                prev_cpu
                    .get(&(p.pid, p.creation_100ns))
                    .copied()
                    .unwrap_or(p.cpu_100ns),
            );
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"pid":{},"name":"{}","working_set_kb":{},"private_kb":{},"cpu_ms_250":{:.1},"threads":{},"foreground":{}}}"#,
                p.pid,
                esc(&p.name),
                p.working_set_kb,
                p.private_kb,
                dcpu as f64 / 10_000.0,
                p.threads,
                p.is_foreground
            ));
        }
        out.push_str("]}");
        println!("{out}");
        return 0;
    }

    let color = enable_vt_output();
    let ui = crate::render::UiStyle::detect();
    let mark = if ui.unicode { "◈" } else { "*" };
    println!(
        "{} {}{} {} {} {}",
        paint(color, "1;36", mark),
        paint(color, "1;37", "sys"),
        paint(color, "1;36", "zen"),
        paint(color, "1", env!("CARGO_PKG_VERSION")),
        paint(color, "36", "(Windows)"),
        paint(color, "2", "— pure-std causal governor")
    );
    if let Some(ref s) = snap {
        let mode_c = if s.mode == "gaming" {
            paint(color, "1;35", &s.mode)
        } else {
            paint(color, "1;32", &s.mode)
        };
        println!(
            "Daemon: {} mode={} profiles={} trimmed={:.1} MiB",
            paint(color, "32", "active"),
            mode_c,
            s.learned_profiles,
            s.advised.cold_bytes_total as f64 / 1_048_576.0
        );
    } else {
        println!("Daemon: not running (foreground daemon optional)");
    }
    println!(
        "CPU: {} logical cores  {:.1}%  power_scheme=\"{}\"  elevated={}",
        m2.cpu_count, cpu_pct, m2.power_scheme_name, m2.elevated
    );
    let used_phys = m2
        .mem
        .total_phys_bytes
        .saturating_sub(m2.mem.avail_phys_bytes);
    println!(
        "Mem: {:.1}/{:.1} GiB avail {}  Commit: {:.1}/{:.1} GiB",
        m2.mem.avail_phys_bytes as f64 / 1_073_741_824.0,
        m2.mem.total_phys_bytes as f64 / 1_073_741_824.0,
        meter_bar(used_phys, m2.mem.total_phys_bytes, 14),
        m2.mem.avail_page_bytes as f64 / 1_073_741_824.0,
        m2.mem.total_page_bytes as f64 / 1_073_741_824.0,
    );
    if m2.has_battery {
        println!(
            "Power: {} ({}%)",
            if m2.on_battery { "Battery" } else { "AC" },
            m2.battery_pct.map_or_else(|| "?".into(), |p| p.to_string())
        );
    }
    let eff = cfg.effective_thresholds((m2.mem.total_phys_bytes / (1024 * 1024)).max(512));
    println!(
        "Config: cold={}M pageout={}M pregame={}M dry_run={}",
        eff.low_mem_cold_mb, eff.low_mem_pageout_mb, eff.pregame_flush_avail_mb, cfg.dry_run
    );
    let now_u = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (p_cells, p_sup, p_trust) = ProfileStore::load_default().policy_stats(now_u);
    let tel_raw = fs::read_to_string(telemetry_state_path()).unwrap_or_default();
    let risk = find_u64(&tel_raw, "risk").unwrap_or(0);
    let dom_sig = find_str(&tel_raw, "dominant").unwrap_or_else(|| "clean".into());
    println!(
        "Telemetry: risk={risk}/100 ({dom_sig}) | FrameTime: unavailable (OS ETW off) | PolicyMemory: {p_cells} cells ({p_trust} trusted, {p_sup} suppressed)"
    );
    println!(
        "{:>7} {:<26} {:>9} {:>9} {:>7} {:>5}",
        "PID", "NAME", "WS MiB", "PRIV MiB", "THR", "FG"
    );
    let self_pid = unsafe { GetCurrentProcessId() };
    for p in p2.iter().take(15) {
        let tag = if p.is_foreground {
            "FG"
        } else if is_protected_process_cfg(p, self_pid, &cfg.protect_whitelist) {
            "SYS"
        } else {
            "-"
        };
        println!(
            "{:>7} {:<26.26} {:>9.1} {:>9.1} {:>7} {:>5}",
            p.pid,
            p.name,
            p.working_set_kb as f64 / 1024.0,
            p.private_kb as f64 / 1024.0,
            p.threads,
            tag
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_freshness_uses_uptime_and_wall_clock() {
        let now_mono_ms = 20_500;
        let now_wall_s = 1_000;
        let mut snapshot = StateSnapshot {
            ts_mono_ms: 20_000,
            ts_wall_s: 999,
            tick_ms: 1_000,
            ..StateSnapshot::default()
        };
        assert!(snapshot_is_fresh(&snapshot, now_mono_ms, now_wall_s));

        snapshot.ts_mono_ms = 15_000;
        assert!(!snapshot_is_fresh(&snapshot, now_mono_ms, now_wall_s));
        snapshot.ts_mono_ms = now_mono_ms + 1;
        assert!(!snapshot_is_fresh(&snapshot, now_mono_ms, now_wall_s));

        snapshot.ts_mono_ms = 20_000;
        snapshot.ts_wall_s = now_wall_s - 7;
        assert!(!snapshot_is_fresh(&snapshot, now_mono_ms, now_wall_s));

        snapshot.ts_mono_ms = 0;
        snapshot.ts_wall_s = now_wall_s - 1;
        assert!(snapshot_is_fresh(&snapshot, 100, now_wall_s));
        snapshot.ts_wall_s -= 1;
        assert!(!snapshot_is_fresh(&snapshot, 100, now_wall_s));
    }
}

struct WinAltScreenGuard(bool);
impl Drop for WinAltScreenGuard {
    fn drop(&mut self) {
        if self.0 {
            print!("\x1b[?1049l\x1b[?25h");
            let _ = io::stdout().flush();
        }
    }
}

#[derive(Clone, Copy)]
enum WinSort {
    Ws,
    Priv,
    Cpu,
}

pub fn cmd_watch(cfg: &Config) -> i32 {
    let vt = enable_vt_output();
    let _alt = WinAltScreenGuard(vt);
    if vt {
        print!("\x1b[?1049h\x1b[?25l");
        let _ = io::stdout().flush();
    }
    let self_pid = unsafe { GetCurrentProcessId() };
    let mut sort = WinSort::Ws;
    let mut prev_m = collect_metrics();
    let mut prev_cpu: HashMap<(u32, u64), u64> = collect_procs()
        .into_iter()
        .map(|p| ((p.pid, p.creation_100ns), p.cpu_100ns))
        .collect();
    let mut cpu_hist: Vec<f64> = Vec::with_capacity(24);
    let mut stall_hist: Vec<f64> = Vec::with_capacity(24);
    let mut style = render::UiStyle::detect();
    if vt {
        style.color = true;
    }
    loop {
        std::thread::sleep(Duration::from_millis(500));
        match poll_console_key() {
            Some(b'q') | Some(b'Q') | Some(3) => break,
            Some(b'w') | Some(b'W') => sort = WinSort::Ws,
            Some(b'p') | Some(b'P') => sort = WinSort::Priv,
            Some(b'c') | Some(b'C') => sort = WinSort::Cpu,
            _ => {}
        }
        let m = collect_metrics();
        let procs = collect_procs();
        let cpu_pct = compute_cpu_pct(prev_m.cpu_times, m.cpu_times);
        let stutter_json = fs::read_to_string(stutter_state_path()).unwrap_or_default();
        let cur_stall = find_f64(&stutter_json, "stall_ms").unwrap_or(0.0);
        let cur_cause = find_str(&stutter_json, "dominant").unwrap_or_else(|| "clean".into());
        let cur_shares = parse_shares_7(&stutter_json);
        let cur_unknown = find_f64(&stutter_json, "unknown").unwrap_or(1.0);
        cpu_hist.push(cpu_pct);
        if cpu_hist.len() > 24 {
            cpu_hist.remove(0);
        }
        stall_hist.push(cur_stall);
        if stall_hist.len() > 24 {
            stall_hist.remove(0);
        }
        let mut rows: Vec<(usize, f64)> = procs
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let dcpu = p.cpu_100ns.saturating_sub(
                    prev_cpu
                        .get(&(p.pid, p.creation_100ns))
                        .copied()
                        .unwrap_or(p.cpu_100ns),
                );
                (i, dcpu as f64 / 10_000.0)
            })
            .collect();
        match sort {
            WinSort::Ws => rows.sort_by_key(|(i, _)| std::cmp::Reverse(procs[*i].working_set_kb)),
            WinSort::Priv => rows.sort_by_key(|(i, _)| std::cmp::Reverse(procs[*i].private_kb)),
            WinSort::Cpu => {
                rows.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
            }
        }
        let sort_name = match sort {
            WinSort::Ws => "ws",
            WinSort::Priv => "priv",
            WinSort::Cpu => "cpu",
        };
        let snap_mode = read_active_snapshot()
            .map(|s| s.mode)
            .unwrap_or_else(|| "offline".into());
        let used_ratio = if m.mem.total_phys_bytes > 0 {
            1.0 - (m.mem.avail_phys_bytes as f64 / m.mem.total_phys_bytes as f64)
        } else {
            0.0
        };
        let box_w = style.width.clamp(72, 104);
        let hdr = vec![
            format!(
                "Mode: {:<12} Power: {:<18} Sort: {}",
                snap_mode, m.power_scheme_name, sort_name
            ),
            format!(
                "RAM : {} ({:.1}/{:.1}G avail)  CPU: {} {:.1}%",
                render::bar(used_ratio, 14, style.color, style.unicode),
                m.mem.avail_phys_bytes as f64 / 1_073_741_824.0,
                m.mem.total_phys_bytes as f64 / 1_073_741_824.0,
                render::sparkline(&cpu_hist, 100.0, 14, style.unicode),
                cpu_pct
            ),
            format!(
                "DNA : {} stall={:.1}ms cause={}{}",
                render::sparkline(&stall_hist, 25.0, 16, style.unicode),
                cur_stall,
                cur_cause,
                cur_shares.map_or_else(String::new, |arr| {
                    let s = crate::stutter::StutterShares {
                        shares: arr,
                        unknown: cur_unknown,
                        ..Default::default()
                    };
                    format!(" [{}]", render::dna_bar(&s, 14, style.color, style.unicode))
                })
            ),
        ];
        let mut frame = String::new();
        for row in render::panel(
            "syszen watch (Windows)",
            &hdr,
            box_w,
            style.color,
            style.unicode,
        ) {
            frame.push_str(&row);
            frame.push_str("\x1b[K\n");
        }
        frame.push_str(&format!(
            "{:>7} {:<26} {:>9} {:>9} {:>9} {:>5}\x1b[K\n",
            "PID", "NAME", "WS MiB", "PRIV MiB", "CPU ms", "TAG"
        ));
        for (idx, dcpu_ms) in rows.iter().take(16) {
            let p = &procs[*idx];
            let tag = if p.is_foreground {
                "FG"
            } else if is_protected_process_cfg(p, self_pid, &cfg.protect_whitelist) {
                "SYS"
            } else {
                "-"
            };
            frame.push_str(&format!(
                "{:>7} {:<26.26} {:>9.1} {:>9.1} {:>9.1} {:>5}\x1b[K\n",
                p.pid,
                p.name,
                p.working_set_kb as f64 / 1024.0,
                p.private_kb as f64 / 1024.0,
                dcpu_ms,
                tag
            ));
        }
        frame.push_str("[w] WS MiB  [p] Private MiB  [c] CPU ms  [q] quit\x1b[K\n");
        if vt {
            print!("\x1b[H{frame}\x1b[J");
        } else {
            println!("{frame}");
        }
        let _ = io::stdout().flush();
        prev_m = m;
        prev_cpu = procs
            .into_iter()
            .map(|p| ((p.pid, p.creation_100ns), p.cpu_100ns))
            .collect();
    }
    0
}

pub fn cmd_doctor(cfg: &Config, json: bool) -> i32 {
    let (_, warnings) = Config::load();
    cmd_doctor_with_warnings(cfg, &warnings, json)
}

pub fn cmd_doctor_with_warnings(cfg: &Config, warnings: &[String], json: bool) -> i32 {
    run_checks(cfg, warnings, json, false)
}

pub fn cmd_check(cfg: &Config, warnings: &[String], json: bool) -> i32 {
    run_checks(cfg, warnings, json, true)
}

fn run_checks(cfg: &Config, warnings: &[String], json: bool, require_daemon: bool) -> i32 {
    let m = collect_metrics();
    let timer_hi = unsafe {
        super::ffi::OwnedHandle::from_raw(super::ffi::CreateWaitableTimerExW(
            ptr::null(),
            ptr::null(),
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
            TIMER_ALL_ACCESS,
        ))
    }
    .is_some();

    let mut checks: Vec<(&'static str, &'static str, String)> = Vec::new();
    checks.push((
        "memory_api",
        if m.mem.total_phys_bytes > 0 {
            "OK"
        } else {
            "FAIL"
        },
        format!(
            "{:.1} GiB physical RAM",
            m.mem.total_phys_bytes as f64 / 1_073_741_824.0
        ),
    ));
    match cfg.validate_with_warnings(warnings) {
        Ok(()) => checks.push(("config_valid", "OK", "invariants OK".into())),
        Err((warnings, errors)) => {
            let detail = warnings
                .iter()
                .chain(&errors)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("; ");
            checks.push(("config_valid", "FAIL", detail));
        }
    }
    checks.push(("power_scheme", "OK", m.power_scheme_name.clone()));
    checks.push((
        "hi_res_timer",
        if timer_hi { "OK" } else { "WARN" },
        if timer_hi {
            "CREATE_WAITABLE_TIMER_HIGH_RESOLUTION supported".into()
        } else {
            "fallback to standard waitable timer".into()
        },
    ));
    checks.push((
        "elevation",
        "OK",
        format!("admin_elevated={} (optional)", m.elevated),
    ));
    let prof_count = ProfileStore::load_from(&profiles_path()).len();
    checks.push(("app_profiles", "OK", format!("learned={prof_count}")));

    let doctor_failed = checks.iter().any(|(_, st, _)| *st == "FAIL");
    let daemon_check = require_daemon.then(|| {
        if !daemon::is_running() {
            ("FAIL", "демон не запущен или останавливается")
        } else if read_active_snapshot().is_none() {
            ("FAIL", "свежий снимок состояния демона недоступен")
        } else {
            ("OK", "демон активен, снимок состояния свежий")
        }
    });
    let dry_run = if cfg.dry_run { " (dry_run)" } else { "" };
    if let Some((status, detail)) = daemon_check {
        checks.push(("daemon", status, format!("{detail}{dry_run}")));
    }

    let ok = !checks.iter().any(|(_, st, _)| *st == "FAIL");
    if json {
        let mut out = format!(
            r#"{{"schema_version":3,"platform":"windows","ok":{},"checks":["#,
            ok
        );
        for (i, (name, st, detail)) in checks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"name":"{}","status":"{}","ok":{},"detail":"{}"}}"#,
                name,
                st.to_ascii_lowercase(),
                *st != "FAIL",
                esc(detail)
            ));
        }
        out.push_str("]}");
        println!("{out}");
    } else if let Some((status, detail)) = daemon_check {
        if status == "FAIL" {
            println!("FAIL — {detail}{dry_run}");
            println!("Запуск демона: Start-ScheduledTask -TaskName syszen-user-daemon");
        } else if doctor_failed {
            println!("FAIL — ошибки диагностики{dry_run}");
        } else if checks.iter().any(|(_, st, _)| *st == "WARN") {
            println!("WARN — демон активен, есть предупреждения диагностики{dry_run}");
        } else {
            println!("OK — демон активен, проверки пройдены{dry_run}");
        }
        if doctor_failed {
            println!("Проверьте конфигурацию командой syszen config check.");
        }
    } else {
        println!("syszen doctor (Windows)");
        for (name, st, detail) in &checks {
            println!("[{:<4}] {:<18} {}", st, name, detail);
        }
    }
    if ok {
        0
    } else {
        1
    }
}

pub fn cmd_latency(cfg: &Config, json: bool) -> i32 {
    match latency::run_latency(cfg) {
        Ok(r) => {
            if json {
                println!(
                    r#"{{"schema_version":3,"platform":"windows","iters":{},"high_res_timer":{},"timer_1ms":{},"min_us":{},"p50_us":{},"p95_us":{},"p99_us":{},"p99_9_us":{},"max_us":{},"over_500us":{},"over_1000us":{}}}"#,
                    r.iters,
                    r.high_res_timer,
                    r.timer_1ms,
                    r.min_us,
                    r.p50_us,
                    r.p95_us,
                    r.p99_us,
                    r.p99_9_us,
                    r.max_us,
                    r.over_500us,
                    r.over_1000us,
                );
            } else {
                println!(
                    "syszen latency (Windows): {} x 1ms (high_res={} 1ms_period={})",
                    r.iters, r.high_res_timer, r.timer_1ms
                );
                println!(
                    "overshoot us: min={} p50={} p95={} p99={} p99.9={} max={}",
                    r.min_us, r.p50_us, r.p95_us, r.p99_us, r.p99_9_us, r.max_us
                );
                println!(">500us={} >1000us={}", r.over_500us, r.over_1000us);
            }
            0
        }
        Err(e) => {
            eprintln!("syszen latency: {e}");
            1
        }
    }
}

pub fn cmd_history(json: bool) -> i32 {
    let path = daemon::incidents_path();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if json {
                println!(r#"{{"incidents":[]}}"#);
            } else {
                println!("no incidents recorded ({})", path.display());
            }
            return 0;
        }
        Err(e) => {
            eprintln!("syszen: read {}: {e}", path.display());
            return 1;
        }
    };
    let lines = crate::json::incident_lines(&text);
    if json {
        print!(r#"{{"total":{},"incidents":["#, lines.len());
        for (i, l) in lines
            .iter()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .enumerate()
        {
            if i > 0 {
                print!(",");
            }
            print!("{}", l.trim());
        }
        println!("]}}");
        return 0;
    }
    println!(
        "syszen incidents (last {} of {}):",
        lines.len().min(20),
        lines.len()
    );
    for (idx, line) in lines
        .iter()
        .rev()
        .take(20)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .enumerate()
    {
        let ts = find_u64(line, "ts").unwrap_or(0);
        let mode = find_str(line, "mode").unwrap_or_else(|| "unknown".into());
        let reason = find_str(line, "reason").unwrap_or_else(|| "unknown".into());
        let avail = find_u64(line, "mem_avail_kb").unwrap_or(0);
        println!(
            "#{} [{}] mode={} reason={} avail={:.0}M",
            idx + 1,
            ts,
            mode,
            reason,
            avail as f64 / 1024.0
        );
    }
    0
}

pub fn cmd_explain(target: Option<&str>, json: bool) -> i32 {
    if target == Some("policy") || target.is_some_and(|t| t.starts_with("policy:")) {
        let filter = target.and_then(|t| t.strip_prefix("policy:")).unwrap_or("");
        let now_u = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let store = ProfileStore::load_default();
        return render::print_policy_memory_panel(
            &store,
            filter,
            json,
            now_u,
            "Learned Causal Policy Memory (Windows)",
        );
    }
    if target == Some("live") {
        return match fs::read_to_string(stutter_state_path()) {
            Ok(raw) => render::print_live_stutter_explain(&raw, json),
            Err(e) => {
                eprintln!("syszen explain: cannot read live stutter state: {e}");
                1
            }
        };
    }
    let path = daemon::incidents_path();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if json {
                println!("null");
            } else {
                println!("no incidents recorded ({})", path.display());
            }
            return 0;
        }
        Err(e) => {
            eprintln!("syszen: read {}: {e}", path.display());
            return 1;
        }
    };
    let lines = crate::json::incident_lines(&text);
    if json && lines.is_empty() {
        println!("null");
        return 0;
    }
    let chosen = match target {
        None | Some("last") | Some("summary") => lines.last().copied(),
        Some(q) => {
            let recent = || lines.iter().rev().copied();
            q.parse::<u64>()
                .ok()
                .and_then(|ts| recent().find(|line| find_u64(line, "ts") == Some(ts)))
                .or_else(|| recent().find(|line| line.contains(q)))
        }
    };
    let Some(raw) = chosen else {
        eprintln!("syszen explain: no matching incident");
        return 1;
    };
    if json {
        println!("{}", raw.trim());
        return 0;
    }
    let style = render::UiStyle::detect();
    if !render::try_print_stutter_dna_incident(raw, style) {
        let ts = find_u64(raw, "ts").unwrap_or(0);
        let mode = find_str(raw, "mode").unwrap_or_else(|| "unknown".into());
        let reason = find_str(raw, "reason").unwrap_or_else(|| "unknown".into());
        let avail = find_u64(raw, "mem_avail_kb").unwrap_or(0);
        println!("syszen incident explain [ts={ts}]");
        println!("  Mode    : {mode}");
        println!("  Trigger : {reason}");
        println!("  Avail   : {:.1} MiB", avail as f64 / 1024.0);
        if let Some(arr) = find_array(raw, "procs") {
            println!("  Top Processes:");
            for obj in split_objects(arr) {
                let pid = find_i64(obj, "pid").unwrap_or(0);
                let comm = find_str(obj, "comm").unwrap_or_default();
                let rss = find_u64(obj, "rss_kb").unwrap_or(0);
                println!(
                    "    - {:<24} pid={:<7} ws={:.1} MiB",
                    comm,
                    pid,
                    rss as f64 / 1024.0
                );
            }
        }
    }
    render::print_stutter_rollup(&lines, target, style);
    0
}

pub fn cmd_config(cfg: &Config, action: &str, apply: bool) -> i32 {
    let warnings = if action == "check" {
        Config::load().1
    } else {
        Vec::new()
    };
    cmd_config_with_warnings(cfg, &warnings, action, apply)
}

pub fn cmd_config_with_warnings(
    cfg: &Config,
    warnings: &[String],
    action: &str,
    apply: bool,
) -> i32 {
    match action {
        "check" => match cfg.validate_with_warnings(warnings) {
            Ok(()) => {
                println!(
                    "syszen config: OK ({})",
                    user_config_path().map_or_else(|| "-".into(), |p| p.display().to_string())
                );
                0
            }
            Err((parse_warnings, invariant_errors)) => {
                for warning in parse_warnings {
                    eprintln!("syszen config error: {warning}");
                }
                for error in invariant_errors {
                    eprintln!("syszen config invariant error: {error}");
                }
                1
            }
        },
        "show" => {
            let m = collect_metrics();
            let eff = cfg.effective_thresholds((m.mem.total_phys_bytes / (1024 * 1024)).max(512));
            print!("{}", cfg.dump());
            println!("\n# effective thresholds:");
            println!("# effective_low_mem_cold_mb = {}", eff.low_mem_cold_mb);
            println!(
                "# effective_low_mem_pageout_mb = {}",
                eff.low_mem_pageout_mb
            );
            println!(
                "# effective_pregame_flush_avail_mb = {}",
                eff.pregame_flush_avail_mb
            );
            0
        }
        "init" => {
            let Some(path) = user_config_path() else {
                eprintln!("syszen config init: APPDATA unavailable");
                return 1;
            };
            if path.exists() && !apply {
                println!(
                    "{} already exists (pass --apply to overwrite)",
                    path.display()
                );
                return 0;
            }
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = path.with_file_name(format!("config.tmp.{}", std::process::id()));
            let body = Config::render_default_conf();
            match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .and_then(|mut f| f.write_all(body.as_bytes()))
                .and_then(|()| fs::rename(&tmp, &path))
            {
                Ok(()) => {
                    println!("wrote default config to {}", path.display());
                    0
                }
                Err(e) => {
                    eprintln!("syszen config init: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("syszen config: unknown subcommand '{other}'");
            2
        }
    }
}

pub fn cmd_clean(cfg: &Config, dry_run: bool) -> i32 {
    let effective_dry = dry_run || cfg.dry_run;
    println!(
        "syszen clean (Windows, {})",
        if effective_dry {
            "dry-run; pass --apply to delete"
        } else {
            "apply"
        }
    );
    let age = cfg.effective_clean_max_age_days().saturating_mul(86_400);
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut skipped = 0u64;
    let mut errors = 0u64;
    let mut truncated = false;
    let roots = candidate_roots();
    if roots.is_empty() {
        eprintln!(
            "syszen clean: LOCALAPPDATA is empty, relative, missing, or invalid; nothing cleaned"
        );
        return 2;
    }
    let mut budget = CleanBudget::new(1_000_000, 200_000);
    for (label, root) in roots {
        let mut usage_budget = budget.slice(100_000, 0);
        let (used, usage_truncated) = dir_usage_bytes_budgeted(&root, &mut usage_budget);
        budget.merge_slice(usage_budget);
        truncated |= usage_truncated;
        let used_prefix = if usage_truncated { ">=" } else { "" };
        let mut slice = budget.slice(100_000, 20_000);
        let result = clean_dir_safe_budgeted(&root, age, effective_dry, &mut slice);
        budget.merge_slice(slice);
        match result {
            Ok(s) => {
                println!(
                    "{label:<12} {} (used {}{:.1} MiB): {} files, {} bytes, {} dirs, {} skipped, truncated={}",
                    root.display(),
                    used_prefix,
                    used as f64 / 1_048_576.0,
                    s.files_removed,
                    s.bytes_freed,
                    s.dirs_removed,
                    s.skipped,
                    s.truncated
                );
                files += s.files_removed;
                bytes += s.bytes_freed;
                skipped += s.skipped;
                errors += s.errors;
                truncated |= s.truncated;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("{label} {}: {e}", root.display());
                errors += 1;
            }
        }
    }
    println!(
        "total: {files} files, {bytes} bytes, {skipped} skipped, {errors} errors{}{}",
        if effective_dry {
            " (nothing deleted)"
        } else {
            ""
        },
        if truncated {
            " (truncated by clean budget; rerun to continue)"
        } else {
            ""
        }
    );
    if errors == 0 && !truncated {
        0
    } else {
        1
    }
}

pub fn cmd_completions(shell: &str) -> i32 {
    match shell {
        "powershell" | "pwsh" => {
            println!(
                r#"Register-ArgumentCompleter -Native -CommandName syszen,syszen.exe -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $cmds = 'status','watch','check','doctor','latency','history','explain','why','config','completions','report','ui','export-html','bench','clean','daemon','help'
    $cmds | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }}
}}"#
            );
            0
        }
        "bash" | "zsh" | "fish" => {
            println!("# Use `powershell` on Windows or run `syszen completions {shell}` on Linux");
            0
        }
        other => {
            eprintln!("syszen completions: unsupported shell '{other}' (expected powershell|bash|zsh|fish)");
            2
        }
    }
}

pub fn cmd_report(cfg: &Config) -> i32 {
    let (_, warnings) = Config::load();
    cmd_report_with_warnings(cfg, &warnings)
}

pub fn cmd_report_with_warnings(cfg: &Config, warnings: &[String]) -> i32 {
    let m = collect_metrics();
    let eff = cfg.effective_thresholds((m.mem.total_phys_bytes / (1024 * 1024)).max(512));
    println!("## syszen Diagnostic Report (Windows)");
    println!("- **syszen:** `{}`", env!("CARGO_PKG_VERSION"));
    println!("- **Logical CPUs:** `{}`", m.cpu_count);
    println!(
        "- **Memory:** `{:.1} GiB` phys (`{:.1} GiB` avail) | effective thresholds: cold=`{}M`, pageout=`{}M`, pregame=`{}M`",
        m.mem.total_phys_bytes as f64 / 1_073_741_824.0,
        m.mem.avail_phys_bytes as f64 / 1_073_741_824.0,
        eff.low_mem_cold_mb,
        eff.low_mem_pageout_mb,
        eff.pregame_flush_avail_mb
    );
    println!(
        "- **Power Scheme:** `{}` | on_battery=`{}`",
        m.power_scheme_name, m.on_battery
    );
    println!(
        "- **Config invariants:** `{}`",
        if cfg.validate_with_warnings(warnings).is_ok() {
            "OK"
        } else {
            "INVALID"
        }
    );
    0
}

fn mad(sorted: &[u64], median: u64) -> f64 {
    if sorted.is_empty() {
        return 1.0;
    }
    let mut devs: Vec<u64> = sorted.iter().map(|&v| v.abs_diff(median)).collect();
    devs.sort_unstable();
    (devs[devs.len() / 2] as f64).max(1.0)
}

pub fn cmd_bench(json: bool) -> i32 {
    let m = collect_metrics();
    let base = match latency::measure_timer_5ms_us(200) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("syszen bench: {e}");
            return 1;
        }
    };
    let base_p50 = latency::percentile(&base, 50.0);
    let base_p99 = latency::percentile(&base, 99.0);

    let stop = Arc::new(AtomicBool::new(false));
    let low_prio = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for tid_idx in 0..4u64 {
        let s = Arc::clone(&stop);
        let lp = Arc::clone(&low_prio);
        handles.push(std::thread::spawn(move || {
            let mut acc = 0x535a_424eu64 ^ tid_idx;
            let mut last_low = false;
            while !s.load(Ordering::Relaxed) {
                let want_low = lp.load(Ordering::Relaxed);
                if want_low != last_low {
                    unsafe {
                        SetThreadPriority(
                            GetCurrentThread(),
                            if want_low {
                                THREAD_PRIORITY_LOWEST
                            } else {
                                THREAD_PRIORITY_NORMAL
                            },
                        );
                    }
                    last_low = want_low;
                }
                for _ in 0..50_000 {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                    std::hint::black_box(acc);
                }
                if want_low {
                    unsafe { SwitchToThread() };
                }
            }
        }));
    }

    let mut unclamped = Vec::new();
    let mut clamped = Vec::new();
    for phase in [false, true, true, false] {
        low_prio.store(phase, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(80));
        if let Ok(mut s) = latency::measure_timer_5ms_us(120) {
            if phase {
                clamped.append(&mut s);
            } else {
                unclamped.append(&mut s);
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    for h in handles {
        let _ = h.join();
    }

    unclamped.sort_unstable();
    clamped.sort_unstable();
    let unc_p50 = latency::percentile(&unclamped, 50.0);
    let unc_p99 = latency::percentile(&unclamped, 99.0);
    let clm_p50 = latency::percentile(&clamped, 50.0);
    let clm_p99 = latency::percentile(&clamped, 99.0);
    let pooled_mad = ((mad(&unclamped, unc_p50) + mad(&clamped, clm_p50)) / 2.0).max(1.0);
    let effect_size = (unc_p50 as f64 - clm_p50 as f64) / pooled_mad;

    if json {
        println!(
            r#"{{"schema_version":1,"os":"windows","cpus":{},"power_scheme":"{}","base_p50_us":{},"base_p99_us":{},"unclamped_p50_us":{},"unclamped_p99_us":{},"clamped_p50_us":{},"clamped_p99_us":{},"effect_size_mad":{:.3}}}"#,
            m.cpu_count,
            m.power_scheme_name,
            base_p50,
            base_p99,
            unc_p50,
            unc_p99,
            clm_p50,
            clm_p99,
            effect_size
        );
    } else {
        let mut style = render::UiStyle::detect();
        if enable_vt_output() {
            style.color = true;
        }
        let lines = vec![
            format!(
                "Logical CPUs: {}   Power: {} (seed=0x535a424e)",
                m.cpu_count, m.power_scheme_name
            ),
            format!(
                "Baseline (idle, 5ms)     : p50={}us   p99={}us",
                base_p50, base_p99
            ),
            format!(
                "Unclamped 4x CPU hogs    : p50={}us   p99={}us",
                unc_p50, unc_p99
            ),
            format!(
                "Isolated (LOWEST/yield)  : p50={}us   p99={}us",
                clm_p50, clm_p99
            ),
            format!(
                "Contention reduction     : p50 {:+}us | effect size {:.2} MAD",
                clm_p50 as i64 - unc_p50 as i64,
                effect_size
            ),
        ];
        for row in render::panel(
            "syszen bench (Windows ABBA)",
            &lines,
            style.width.clamp(76, 92),
            style.color,
            style.unicode,
        ) {
            println!("{row}");
        }
    }
    0
}

pub fn cmd_ui(port: u16) -> i32 {
    serve_cockpit(port)
}

pub fn cmd_export_html(path: &str) -> i32 {
    let p = Path::new(path);
    match export_cockpit_html(p) {
        Ok(()) => {
            println!("exported Flight Recorder HTML to {}", p.display());
            0
        }
        Err(e) => {
            eprintln!("syszen export-html: {e}");
            1
        }
    }
}
