use std::env;
use syszen::config::Config;
#[cfg(target_os = "linux")]
use syszen::{cli, daemon};
#[cfg(target_os = "windows")]
use syszen::windows::{cli, daemon};

fn print_help() {
    println!("syszen {} - system zen daemon and diagnostics", env!("CARGO_PKG_VERSION"));
    println!("usage: syszen [command] [args] [flags]");
    println!("commands:");
    println!("  status    one-shot system + live daemon status (default)");
    println!("  watch     live top-like view (r/w/c sort, q quit)");
    println!("  doctor    system & invariant health checks");
    println!("  latency   1ms nanosleep overshoot percentiles");
    println!("  history      recent PSI & mode transition incidents");
    println!("  explain      diagnose an incident (explain [last|<ts>|<match>])");
    println!("  config       config management (config check|show|init)");
    println!("  completions  generate shell completions (bash|zsh|fish)");
    println!("  report       print anonymized Markdown diagnostic report");
    println!("  ui           launch localhost-only web telemetry cockpit (127.0.0.1:7878)");
    println!("  export-html  export standalone Flight Recorder HTML bundle");
    println!("  bench        reproducible ABBA scheduler contention benchmark");
    println!("  clean        clean /tmp top and thumbnails (dry-run unless --apply)");
    println!("  daemon       run the policy daemon");
    println!("  help         this help");
    println!("flags: --json --dry-run --apply --foreground --port=<N> --version --help");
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
                println!("syszen {}", env!("CARGO_PKG_VERSION"));
                return 0;
            }
            "--help" | "-h" => { print_help(); return 0; }
            "status" | "watch" | "doctor" | "latency" | "history" | "explain" | "config"
            | "completions" | "report" | "ui" | "export-html" | "bench" | "clean"
            | "daemon" | "help" => {
                if command.is_some() {
                    if matches!(command.as_deref(), Some("explain" | "config" | "completions" | "export-html"))
                        && extra_arg.is_none()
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
                if matches!(command.as_deref(), Some("explain" | "config" | "completions" | "export-html"))
                    && !other.starts_with('-')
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
    if command == "help" {
        print_help();
        return 0;
    }
    let (cfg, warnings) = Config::load();
    for w in &warnings {
        eprintln!("syszen config: {w}");
    }
    match command.as_str() {
        "status" => cli::cmd_status(&cfg, json),
        "watch" => cli::cmd_watch(&cfg),
        "doctor" => cli::cmd_doctor(&cfg, json),
        "latency" => cli::cmd_latency(&cfg, json),
        "history" => cli::cmd_history(json),
        "explain" => cli::cmd_explain(extra_arg.as_deref(), json),
        "config" => cli::cmd_config(&cfg, extra_arg.as_deref().unwrap_or("check"), apply),
        "completions" => cli::cmd_completions(extra_arg.as_deref().unwrap_or("bash")),
        "report" => cli::cmd_report(&cfg),
        "ui" => cli::cmd_ui(port),
        "export-html" => cli::cmd_export_html(extra_arg.as_deref().unwrap_or("syszen-flight.html")),
        "bench" => cli::cmd_bench(json),
        "clean" => cli::cmd_clean(&cfg, dry_run_flag || !apply),
        "daemon" => daemon::run_daemon(cfg, foreground),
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
