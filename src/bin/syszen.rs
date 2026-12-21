use std::env;
use syszen::config::Config;
use syszen::render::{paint, UiStyle};
#[cfg(target_os = "windows")]
use syszen::windows::{cli, daemon};
#[cfg(target_os = "linux")]
use syszen::{cli, daemon};

fn print_help() {
    let ui = UiStyle::detect();
    let ver = env!("CARGO_PKG_VERSION");
    let mark = if ui.unicode { "◉" } else { "*" };
    println!(
        "{} {}{}  {}",
        paint(ui.color, "1;36", mark),
        paint(ui.color, "1;37", "sys"),
        paint(ui.color, "1;36", "zen"),
        paint(
            ui.color,
            "2",
            &format!("v{ver} — autonomous causal latency & memory governor")
        )
    );
    println!();
    println!(
        "{}  syszen [command] [args] [flags]",
        paint(ui.color, "1", "Usage:")
    );
    println!();
    println!("{}", paint(ui.color, "1;36", "Telemetry & Cockpit"));
    println!("  check               quick health check, requires a running daemon");
    println!("  status              one-shot system + live daemon status (default)");
    println!("  watch               live TUI dashboard (r/w/c sort, q quit)");
    println!("  ui [--port=7878]    localhost web cockpit (SSE, Mini-HUD, DNS-rebinding safe)");
    println!("  export-html <file>  export standalone offline Flight Recorder HTML bundle");
    println!();
    println!("{}", paint(ui.color, "1;36", "Causal Diagnostics"));
    #[cfg(not(target_os = "windows"))]
    {
        println!("  doctor              system, cgroup v2, PSI & invariant health checks");
        println!("  latency             1ms clock_nanosleep overshoot percentiles + IRQ PSI");
    }
    #[cfg(target_os = "windows")]
    {
        println!("  doctor              Windows version, power plan & invariant health checks");
        println!("  latency             1ms high-res waitable-timer overshoot percentiles");
    }
    println!("  history             recent PSI, Mode, Phase & Refault incidents");
    println!("  explain [target]    diagnose incident/live/policy (last|live|policy|<ts>|<match>)");
    println!("  why                 explain the latest freeze from the in-memory black box");
    println!("  bench               reproducible ABBA scheduler contention benchmark");
    #[cfg(target_os = "linux")]
    println!("  net <action>        network status | bench (TCP connect ABBA contention)");
    println!("  report              anonymized Markdown system report for GitHub Issues");
    println!();
    println!("{}", paint(ui.color, "1;36", "Config & Maintenance"));
    println!("  config <action>     check | show | init user config");
    #[cfg(not(target_os = "windows"))]
    {
        println!("  completions <sh>    generate shell completions (bash|zsh|fish)");
        println!(
            "  clean               audit/clean /tmp top & thumbnails (dry-run unless --apply)"
        );
        println!("  daemon              run policy daemon (--foreground for non-systemd)");
    }
    #[cfg(target_os = "windows")]
    {
        println!("  completions <sh>    generate shell completions (powershell|bash|zsh|fish)");
        println!(
            "  clean               audit/clean temp & crash-dump caches (dry-run unless --apply)"
        );
        println!("  daemon [--foreground|stop]  run Win32 governor or stop it gracefully");
    }
    println!("  help                show this help");
    println!();
    println!(
        "{}  --json  --dry-run (clean only)  --apply  --foreground  --port=<N>  --version (-V)  --help (-h)",
        paint(ui.color, "1", "Flags:")
    );
}

fn run() -> i32 {
    let mut command: Option<String> = None;
    let mut extra_arg: Option<String> = None;
    let mut json = false;
    let mut dry_run_flag = false;
    let mut apply = false;
    let mut foreground = false;
    let mut port: u16 = 7878;
    for arg in env::args().skip(1) {
        if let Some(p) = arg.strip_prefix("--port=") {
            if let Ok(n) = p.parse::<u16>() {
                port = n;
                continue;
            }
        }
        match arg.as_str() {
            "--json" => json = true,
            "--dry-run" => dry_run_flag = true,
            "--apply" => apply = true,
            "--foreground" => foreground = true,
            "--version" | "-V" => {
                println!(
                    "syszen {} (pure-std causal latency & memory governor)",
                    env!("CARGO_PKG_VERSION")
                );
                return 0;
            }
            "--help" | "-h" => {
                print_help();
                return 0;
            }
            "status" | "watch" | "check" | "doctor" | "latency" | "history" | "explain" | "why"
            | "config" | "completions" | "report" | "ui" | "export-html" | "bench" | "net"
            | "clean" | "daemon" | "help" => {
                if command.is_some() {
                    if matches!(
                        command.as_deref(),
                        Some(
                            "explain" | "config" | "completions" | "export-html" | "net" | "daemon"
                        )
                    ) && extra_arg.is_none()
                    {
                        extra_arg = Some(arg);
                    } else {
                        eprintln!("syszen: multiple commands given");
                        return 2;
                    }
                } else {
                    command = Some(arg);
                }
            }
            other => {
                if matches!(
                    command.as_deref(),
                    Some("explain" | "config" | "completions" | "export-html" | "net" | "daemon")
                ) && !other.starts_with('-')
                    && extra_arg.is_none()
                {
                    extra_arg = Some(arg);
                } else {
                    eprintln!("syszen: unknown argument '{other}'");
                    print_help();
                    return 2;
                }
            }
        }
    }
    let command = command.unwrap_or_else(|| "status".to_string());
    if dry_run_flag && command != "clean" {
        eprintln!("syszen: --dry-run is only supported by clean");
        if command == "daemon" {
            eprintln!("syszen daemon: set dry_run = true in the config");
        }
        return 2;
    }
    if command == "help" {
        print_help();
        return 0;
    }
    let strict_config =
        (command == "daemon" && extra_arg.is_none()) || (command == "clean" && apply);
    let (cfg, warnings) = if strict_config {
        match Config::load_strict() {
            Ok(config) => config,
            Err(errors) => {
                for error in errors {
                    eprintln!("syszen config error: {error}");
                }
                eprintln!("syszen {command}: refusing to run with an invalid config");
                return 2;
            }
        }
    } else {
        Config::load()
    };
    let config_action = extra_arg.as_deref().unwrap_or("check");
    if !matches!(command.as_str(), "doctor" | "check")
        && (command != "config" || config_action != "check")
    {
        for w in &warnings {
            eprintln!("syszen config: {w}");
        }
    }
    match command.as_str() {
        "status" => cli::cmd_status(&cfg, json),
        "watch" => cli::cmd_watch(&cfg),
        "check" => cli::cmd_check(&cfg, &warnings, json),
        "doctor" => cli::cmd_doctor_with_warnings(&cfg, &warnings, json),
        "latency" => cli::cmd_latency(&cfg, json),
        "history" => cli::cmd_history(json),
        "explain" => cli::cmd_explain(extra_arg.as_deref(), json),
        "why" => cli::cmd_explain(Some("live"), json),
        "config" => cli::cmd_config_with_warnings(&cfg, &warnings, config_action, apply),
        "completions" => cli::cmd_completions(extra_arg.as_deref().unwrap_or("bash")),
        "report" => cli::cmd_report_with_warnings(&cfg, &warnings),
        "ui" => cli::cmd_ui(port),
        "export-html" => cli::cmd_export_html(extra_arg.as_deref().unwrap_or("syszen-flight.html")),
        "bench" => cli::cmd_bench(json),
        "net" => {
            // Network Guard is Linux-only. On another platform `net` must
            // fail with a visible explanation instead of a silent exit 2
            // that looks like a crash to a user or a script.
            #[cfg(target_os = "linux")]
            {
                cli::cmd_net(&cfg, extra_arg.as_deref().unwrap_or("status"), json)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = json;
                eprintln!(
                    "syszen: 'net' is Linux-only; Network Guard and its helper are not available on this platform"
                );
                2
            }
        }
        "clean" => cli::cmd_clean(&cfg, dry_run_flag || !apply),
        "daemon" => {
            #[cfg(target_os = "windows")]
            {
                match extra_arg.as_deref() {
                    None => daemon::run_daemon(cfg, foreground),
                    Some("stop") => daemon::stop_daemon(),
                    Some(other) => {
                        eprintln!("syszen daemon: unknown argument '{other}' (expected stop)");
                        2
                    }
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                if extra_arg.is_some() {
                    eprintln!("syszen daemon: unexpected argument");
                    2
                } else {
                    daemon::run_daemon(cfg, foreground)
                }
            }
        }
        _ => 2,
    }
}

#[cfg(unix)]
fn reset_sigpipe() {
    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }
    // SIGPIPE = 13, SIG_DFL = 0: avoid panicking when piped into `head` or `grep -q`
    unsafe {
        signal(13, 0);
    }
}

fn main() {
    #[cfg(unix)]
    reset_sigpipe();
    std::process::exit(run());
}
