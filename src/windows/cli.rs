use super::clean::{candidate_roots, clean_dir_safe, dir_usage_bytes};
use super::daemon;
use super::ffi::{GetCurrentProcessId, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS};
use super::latency;
use super::probe::{collect_metrics, collect_procs, compute_cpu_pct, is_protected_process};
use crate::config::{user_config_path, Config};
use crate::profile::{profiles_path, ProfileStore};
use crate::state::{find_array, find_i64, find_str, find_u64, split_objects, state_path, StateSnapshot};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::ptr;
use std::time::Duration;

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
    p2.sort_by(|a, b| b.working_set_kb.cmp(&a.working_set_kb));

    let snap = StateSnapshot::read_from(&state_path());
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
            snap.as_ref().map(|s| s.to_json().trim_end().to_string()).unwrap_or_else(|| "null".to_string()),
        );
        for (i, p) in p2.iter().take(15).enumerate() {
            let dcpu = p
                .cpu_100ns
                .saturating_sub(prev_cpu.get(&(p.pid, p.creation_100ns)).copied().unwrap_or(p.cpu_100ns));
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

    println!("syszen status (Windows)");
    if let Some(ref s) = snap {
        println!(
            "Daemon: active mode={} profiles={} trimmed={:.1} MiB",
            s.mode,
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
    println!(
        "Mem: {:.1}/{:.1} GiB available (load {}%)  Commit: {:.1}/{:.1} GiB",
        m2.mem.avail_phys_bytes as f64 / 1_073_741_824.0,
        m2.mem.total_phys_bytes as f64 / 1_073_741_824.0,
        m2.mem.memory_load_pct,
        m2.mem.avail_page_bytes as f64 / 1_073_741_824.0,
        m2.mem.total_page_bytes as f64 / 1_073_741_824.0,
    );
    let eff = cfg.effective_thresholds((m2.mem.total_phys_bytes / (1024 * 1024)).max(512));
    println!(
        "Config: cold={}M pageout={}M pregame={}M dry_run={}",
        eff.low_mem_cold_mb, eff.low_mem_pageout_mb, eff.pregame_flush_avail_mb, cfg.dry_run
    );
    println!(
        "{:>7} {:<26} {:>9} {:>9} {:>7} {:>5}",
        "PID", "NAME", "WS MiB", "PRIV MiB", "THR", "FG"
    );
    let self_pid = unsafe { GetCurrentProcessId() };
    for p in p2.iter().take(15) {
        let tag = if p.is_foreground {
            "FG"
        } else if is_protected_process(p, self_pid) {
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

pub fn cmd_watch(cfg: &Config) -> i32 {
    eprintln!("syszen watch (Ctrl+C to exit)");
    for _ in 0..1000 {
        let code = cmd_status(cfg, false);
        if code != 0 {
            return code;
        }
        std::thread::sleep(Duration::from_secs(1));
        println!("---");
    }
    0
}

pub fn cmd_doctor(cfg: &Config, json: bool) -> i32 {
    let m = collect_metrics();
    let cfg_errs = cfg.validate();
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
        if m.mem.total_phys_bytes > 0 { "OK" } else { "FAIL" },
        format!("{:.1} GiB physical RAM", m.mem.total_phys_bytes as f64 / 1_073_741_824.0),
    ));
    checks.push((
        "config_valid",
        if cfg_errs.is_empty() { "OK" } else { "FAIL" },
        if cfg_errs.is_empty() {
            "invariants OK".into()
        } else {
            cfg_errs.join("; ")
        },
    ));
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

    let ok = !checks.iter().any(|(_, st, _)| *st == "FAIL");
    if json {
        let mut out = format!(r#"{{"schema_version":3,"platform":"windows","ok":{},"checks":["#, ok);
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
    } else {
        println!("syszen doctor (Windows)");
        for (name, st, detail) in &checks {
            println!("[{:<4}] {:<18} {}", st, name, detail);
        }
    }
    if ok { 0 } else { 1 }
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
    let Ok(text) = fs::read_to_string(&path) else {
        if json {
            println!(r#"{{"incidents":[]}}"#);
        } else {
            println!("no incidents recorded ({})", path.display());
        }
        return 0;
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if json {
        print!(r#"{{"total":{},"incidents":["#, lines.len());
        for (i, l) in lines.iter().rev().take(20).collect::<Vec<_>>().into_iter().rev().enumerate() {
            if i > 0 { print!(","); }
            print!("{}", l.trim());
        }
        println!("]}}");
        return 0;
    }
    println!("syszen incidents (last {} of {}):", lines.len().min(20), lines.len());
    for (idx, line) in lines.iter().rev().take(20).collect::<Vec<_>>().into_iter().rev().enumerate() {
        let ts = find_u64(line, "ts").unwrap_or(0);
        let mode = find_str(line, "mode").unwrap_or_else(|| "unknown".into());
        let reason = find_str(line, "reason").unwrap_or_else(|| "unknown".into());
        let avail = find_u64(line, "mem_avail_kb").unwrap_or(0);
        println!("#{} [{}] mode={} reason={} avail={:.0}M", idx + 1, ts, mode, reason, avail as f64 / 1024.0);
    }
    0
}

pub fn cmd_explain(target: Option<&str>, json: bool) -> i32 {
    let path = daemon::incidents_path();
    let Ok(text) = fs::read_to_string(&path) else {
        println!("no incidents recorded ({})", path.display());
        return 0;
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let chosen = match target {
        None | Some("last") => lines.last().copied(),
        Some(q) => lines.iter().rev().find(|l| l.contains(q)).copied(),
    };
    let Some(raw) = chosen else {
        eprintln!("syszen explain: no matching incident");
        return 1;
    };
    if json {
        println!("{}", raw.trim());
        return 0;
    }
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
            println!("    - {:<24} pid={:<7} ws={:.1} MiB", comm, pid, rss as f64 / 1024.0);
        }
    }
    0
}

pub fn cmd_config(cfg: &Config, action: &str, apply: bool) -> i32 {
    match action {
        "check" => {
            let (_p, warn) = Config::load();
            let errs = cfg.validate();
            if warn.is_empty() && errs.is_empty() {
                println!(
                    "syszen config: OK ({})",
                    user_config_path().map_or_else(|| "-".into(), |p| p.display().to_string())
                );
                0
            } else {
                for w in warn { eprintln!("syszen config error: {w}"); }
                for e in errs { eprintln!("syszen config invariant error: {e}"); }
                1
            }
        }
        "show" => {
            let m = collect_metrics();
            let eff = cfg.effective_thresholds((m.mem.total_phys_bytes / (1024 * 1024)).max(512));
            print!("{}", cfg.dump());
            println!("\n# effective thresholds:");
            println!("# effective_low_mem_cold_mb = {}", eff.low_mem_cold_mb);
            println!("# effective_low_mem_pageout_mb = {}", eff.low_mem_pageout_mb);
            println!("# effective_pregame_flush_avail_mb = {}", eff.pregame_flush_avail_mb);
            0
        }
        "init" => {
            let Some(path) = user_config_path() else {
                eprintln!("syszen config init: APPDATA unavailable");
                return 1;
            };
            if path.exists() && !apply {
                println!("{} already exists (pass --apply to overwrite)", path.display());
                return 0;
            }
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = path.with_file_name(format!("config.tmp.{}", std::process::id()));
            let body = Config::render_default_conf();
            match OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)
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
        if effective_dry { "dry-run; pass --apply to delete" } else { "apply" }
    );
    let age = cfg.clean_max_age_days.saturating_mul(86_400);
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut skipped = 0u64;
    for (label, root) in candidate_roots() {
        let used = dir_usage_bytes(&root);
        match clean_dir_safe(&root, age, effective_dry) {
            Ok(s) => {
                println!(
                    "{label:<12} {} (used {:.1} MiB): {} files, {} bytes, {} skipped",
                    root.display(),
                    used as f64 / 1_048_576.0,
                    s.files_removed,
                    s.bytes_freed,
                    s.skipped
                );
                files += s.files_removed;
                bytes += s.bytes_freed;
                skipped += s.skipped;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("{label} {}: {e}", root.display()),
        }
    }
    println!(
        "total: {files} files, {bytes} bytes, {skipped} skipped{}",
        if effective_dry { " (nothing deleted)" } else { "" }
    );
    0
}
