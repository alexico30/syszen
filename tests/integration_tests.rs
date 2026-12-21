#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use syszen::cgroup::{CgroupManager, ScopeRole};
use syszen::clean::{clean_dir_max_bytes, clean_dir_safe, dir_usage_bytes};
use syszen::config::Config;
use syszen::metrics::SystemMetrics;
use syszen::policy::{Mode, PolicyEngine};
use syszen::procfs::ProcEntry;
use syszen::proto::{
    GpuProfile, HelperCmd, HelperRequest, HelperResponse, HW_FLAG_ACTIVE, HW_FLAG_DMA_LATENCY,
    HW_FLAG_EPP_PERF, HW_FLAG_GPU_BOOST, HW_FLAG_WATERMARK,
};
use syszen::state::StateSnapshot;

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("syszen-it-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn make_proc(pid: i32, comm: &str, cgroup: &str, rss_kb: u64, utime: u64) -> ProcEntry {
    ProcEntry {
        pid,
        ppid: 1,
        uid: 1000,
        starttime: 1000 + pid as u64,
        comm: comm.to_string(),
        exe: format!("/usr/bin/{comm}"),
        cmdline: comm.to_string(),
        cgroup: cgroup.to_string(),
        state: 'S',
        rss_kb,
        pss_kb: rss_kb,
        pss_anon_kb: rss_kb,
        pss_file_kb: 0,
        pss_shmem_kb: 0,
        swap_pss_kb: 0,
        read_bytes: 0,
        write_bytes: 0,
        utime_ticks: utime,
        stime_ticks: 0,
        ctxt_switches: 0,
        majflt: 0,
        num_threads: 1,
        oom_score_adj: 0,
        enriched: true,
    }
}

#[test]
fn end_to_end_mode_lifecycle_and_drop_restore() {
    let cfg = Config {
        dry_run: true,
        enable_notify: false,
        ..Config::default()
    };
    let mut engine = PolicyEngine::new(cfg);

    let mut m = SystemMetrics::default();
    m.mem.total_kb = 16 * 1024 * 1024;
    m.mem.avail_kb = 10 * 1024 * 1024;

    let browser = make_proc(10, "helium", "app.slice/app-helium.scope", 900_000, 10);
    let game = make_proc(
        11,
        "sober",
        "app.slice/app-flatpak-org.vinegarhq.Sober-1.scope",
        2_000_000,
        50,
    );

    // Desktop -> Gaming (2 ticks)
    assert_eq!(
        engine.tick_at(1_000, &m, &[browser.clone(), game.clone()]),
        Mode::Desktop
    );
    assert_eq!(
        engine.tick_at(2_000, &m, &[browser.clone(), game.clone()]),
        Mode::Gaming
    );
    assert_eq!(engine.poll_interval_ms(), 1000);

    // Exits Gaming after 8s absence (absent_since set at 5_000 -> exits at 13_000)
    assert_eq!(
        engine.tick_at(5_000, &m, std::slice::from_ref(&browser)),
        Mode::Gaming
    );
    assert_eq!(
        engine.tick_at(12_999, &m, std::slice::from_ref(&browser)),
        Mode::Gaming
    );
    assert_eq!(engine.tick_at(13_000, &m, &[browser]), Mode::Desktop);

    // Build mode when 2+ build tools active
    let c1 = make_proc(20, "cargo", "app.slice/term.scope", 200_000, 10);
    let c2 = make_proc(21, "rustc", "app.slice/term.scope", 800_000, 20);
    assert_eq!(engine.tick_at(14_000, &m, &[c1, c2]), Mode::Build);

    engine.shutdown();
}

#[test]
fn cgroup_raii_drop_unfreezes_and_restores_uclamp() {
    let root = temp_dir("cg");
    let idx_dir = root.join("app.slice/indexer.scope");
    let game_dir = root.join("app.slice/game.scope");
    fs::create_dir_all(&idx_dir).unwrap();
    fs::create_dir_all(&game_dir).unwrap();
    for dir in [&idx_dir, &game_dir] {
        fs::write(dir.join("cpu.weight"), "100\n").unwrap();
        fs::write(dir.join("io.weight"), "100\n").unwrap();
        fs::write(dir.join("cpu.idle"), "0\n").unwrap();
        fs::write(dir.join("cpu.uclamp.min"), "0.00\n").unwrap();
        fs::write(dir.join("cpu.uclamp.max"), "max\n").unwrap();
        fs::write(dir.join("memory.low"), "0\n").unwrap();
        fs::write(dir.join("memory.high"), "max\n").unwrap();
        fs::write(dir.join("cgroup.freeze"), "0\n").unwrap();
    }

    {
        let mut mgr = CgroupManager::with_root_and_ram(root.clone(), 16 * 1024 * 1024 * 1024);
        mgr.apply_role("app.slice/indexer.scope", ScopeRole::Indexer, true, true, 0)
            .unwrap();
        mgr.apply_role("app.slice/game.scope", ScopeRole::Game, true, true, 0)
            .unwrap();
        assert_eq!(
            fs::read_to_string(idx_dir.join("cgroup.freeze"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(idx_dir.join("cpu.idle")).unwrap().trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(game_dir.join("cpu.uclamp.min"))
                .unwrap()
                .trim(),
            "25.00"
        );
        assert_eq!(
            fs::read_to_string(game_dir.join("cpu.weight"))
                .unwrap()
                .trim(),
            "600"
        );
    }
    // Dropped! Must automatically thaw and restore uclamp/weights.
    assert_eq!(
        fs::read_to_string(idx_dir.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(idx_dir.join("cpu.idle")).unwrap().trim(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(game_dir.join("cpu.uclamp.min"))
            .unwrap()
            .trim(),
        "0.00"
    );
    assert_eq!(
        fs::read_to_string(game_dir.join("cpu.weight"))
            .unwrap()
            .trim(),
        "100"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn clean_safe_and_max_bytes_integration() {
    let dir = temp_dir("clean");
    fs::write(dir.join("f1.dat"), vec![1u8; 400]).unwrap();
    fs::write(dir.join("f2.dat"), vec![2u8; 400]).unwrap();
    fs::write(dir.join("f3.dat"), vec![3u8; 400]).unwrap();
    assert_eq!(dir_usage_bytes(&dir), 1200);

    let st = clean_dir_max_bytes(&dir, 500, 0, false).unwrap();
    assert_eq!(st.files_removed, 2);
    assert!(dir_usage_bytes(&dir) <= 500);

    let st2 = clean_dir_safe(&dir, 0, false).unwrap();
    assert_eq!(st2.files_removed, 1);
    assert_eq!(dir_usage_bytes(&dir), 0);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn helper_protocol_gaming_hw_flags_and_profile() {
    let mut req = HelperRequest::new(HelperCmd::SetGamingHw);
    req.flags = HW_FLAG_ACTIVE
        | HW_FLAG_EPP_PERF
        | HW_FLAG_GPU_BOOST
        | HW_FLAG_DMA_LATENCY
        | HW_FLAG_WATERMARK;
    req.arg0 = GpuProfile::FullScreen3D as u64;
    req.dma_latency_us = 18;
    req.watermark_scale = 50;

    let raw = req.as_bytes();
    let dec = HelperRequest::from_bytes(raw).unwrap();
    assert_eq!(GpuProfile::from_u64(dec.arg0), GpuProfile::FullScreen3D);
    assert_eq!(dec.dma_latency_us, 18);
    assert_eq!(dec.watermark_scale, 50);

    let resp = HelperResponse::ok(HelperCmd::SetGamingHw);
    let dec_resp = HelperResponse::from_bytes(resp.as_bytes()).unwrap();
    assert_eq!(dec_resp.status, 0);
}

#[test]
fn release_metadata_is_consistent() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let version = env!("CARGO_PKG_VERSION");
    let read = |rel: &str| {
        fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
    };
    assert!(read("Cargo.toml").contains(&format!("version = \"{version}\"")));
    assert!(read("CHANGELOG.md").contains(&format!("v{version}")));
    let notes = read(&format!(".github/release-notes/v{version}.md"));
    for artifact in [
        format!("syszen-v{version}-x86_64-unknown-linux-gnu.tar.gz"),
        format!("syszen-v{version}-my-pc-znver4-unknown-linux-gnu.tar.gz"),
        format!("syszen-v{version}-x86_64-pc-windows-msvc.zip"),
    ] {
        assert!(notes.contains(&artifact), "release notes miss {artifact}");
    }
    assert!(read("README.md").contains(&format!("syszen {version}")));
    assert!(read("assets/cockpit.html").contains(&format!("v{version}")));
}

// RULE explicit-file-mode / audit-2026-12-20 P2-8: both privileged helper
// sockets must be 0660 in a dedicated group, never world-writable, and both
// groups must be provisioned. A regression here silently re-opens global
// hardware/network mutation to any local account.
#[test]
fn privileged_sockets_are_group_scoped_and_never_world_writable() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let read = |rel: &str| fs::read_to_string(root.join(rel)).unwrap_or_default();

    for (unit, group) in [
        ("systemd/syszen-helper.socket", "syszen-hw"),
        ("systemd/syszen-net-helper.socket", "syszen-net"),
    ] {
        let text = read(unit);
        assert!(
            text.contains("SocketMode=0660"),
            "{unit} must be 0660, not world-accessible"
        );
        assert!(
            !text.contains("SocketMode=0666"),
            "{unit} must never be world-writable"
        );
        assert!(
            text.contains(&format!("SocketGroup={group}")),
            "{unit} must be scoped to group {group}"
        );
    }
    let sysusers = read("systemd/syszen-net.sysusers");
    for group in ["syszen-net", "syszen-hw"] {
        assert!(
            sysusers.contains(&format!("g {group} ")),
            "systemd-sysusers must provision {group}"
        );
    }
}

#[test]
fn malformed_external_inputs_do_not_panic() {
    for len in 0..64 {
        let bytes = vec![0xff; len];
        if let Some(req) = HelperRequest::from_bytes(&bytes) {
            assert!(!req.validate(false));
            assert!(!req.validate(true));
        }
        if let Some(resp) = HelperResponse::from_bytes(&bytes) {
            assert!(!resp.validate_for(HelperCmd::Ping));
        }
    }
    // Deterministic printable garbage through the config and state parsers:
    // they may reject or ignore it, but must never panic on hostile input.
    let mut seed = 0x1234_5678u32;
    let mut text = String::new();
    for _ in 0..4096 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        text.push(char::from_u32(32 + (seed >> 24) % 95).unwrap());
        if seed & 0x0f == 0 {
            text.push('\n');
        }
    }
    let mut cfg = Config::default();
    let mut warnings = Vec::new();
    cfg.apply_str(&text, "malformed-input-test", &mut warnings);
    let _ = cfg.validate();
    let _ = StateSnapshot::from_json(&text);
}

// The CLI is the least-covered surface by unit tests: these cases run the real
// binary the way a user does, so argument parsing, rendering and exit codes
// are pinned end to end.
fn run_cli_in(config_home: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    // Isolate the state directory too: the CLI reads incidents/profiles from
    // XDG_STATE_HOME, and a developer's real ~/.local/state/syszen may contain a
    // torn record after a crash. Without this the check depends on the host.
    let state_home = config_home.join("state");
    let _ = std::fs::create_dir_all(&state_home);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_syszen"))
        .args(args)
        .env("XDG_CONFIG_HOME", config_home)
        .env("XDG_STATE_HOME", &state_home)
        .output()
        .expect("run syszen binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn cli_help_exposes_commands_and_refuses_unknown_ones() {
    let dir = temp_dir("cli-help");
    let (rc, stdout, _) = run_cli_in(&dir, &["help"]);
    assert_eq!(rc, 0);
    for needle in [
        "Usage:",
        "status",
        "doctor",
        "config <action>",
        "completions <sh>",
    ] {
        assert!(stdout.contains(needle), "help must mention {needle:?}");
    }
    // Linux builds advertise the network subcommand; it is cfg-gated, so only
    // assert it where the test binary itself is Linux.
    #[cfg(target_os = "linux")]
    assert!(stdout.contains("net <action>"), "linux help lists net");

    let (rc, _stdout, stderr) = run_cli_in(&dir, &["definitely-not-a-command"]);
    assert_eq!(rc, 2, "unknown command exits 2");
    assert!(
        stderr.contains("unknown argument") || stderr.contains("unknown command"),
        "unknown command must be named: {stderr:?}"
    );
    assert!(!stderr.contains("panic"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_check_accepts_good_values_and_names_bad_ones() {
    let dir = temp_dir("cli-cfg");
    let syszen_dir = dir.join("syszen");
    fs::create_dir_all(&syszen_dir).unwrap();
    let cfg_path = syszen_dir.join("config");

    fs::write(&cfg_path, "aggressiveness = balanced\n").unwrap();
    let (rc, stdout, stderr) = run_cli_in(&dir, &["config", "check"]);
    assert_eq!(rc, 0, "valid config must pass: {stdout}{stderr}");
    assert!(
        stdout.contains("OK") || stdout.contains("ok"),
        "reports OK: {stdout:?}"
    );

    fs::write(&cfg_path, "aggressiveness = turbo-mode\n").unwrap();
    let (rc, stdout, stderr) = run_cli_in(&dir, &["config", "check"]);
    let combined = format!("{stdout}{stderr}").to_lowercase();
    assert_ne!(rc, 0, "invalid value must be refused: {combined}");
    assert!(
        combined.contains("aggressiveness"),
        "refusal must name the offending key: {combined}"
    );
    assert!(!combined.contains("panic"));
    let _ = fs::remove_dir_all(&dir);
}

/// Runs the real binary with an isolated config *and* state home, so that
/// incident-history commands never touch the developer's own logs.
fn run_cli_state(
    config_home: &std::path::Path,
    state_home: &std::path::Path,
    args: &[&str],
) -> (i32, String, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_syszen"))
        .args(args)
        .env("XDG_CONFIG_HOME", config_home)
        .env("XDG_STATE_HOME", state_home)
        .output()
        .expect("run syszen binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn write_incident_log(state_home: &std::path::Path, lines: &[&str]) {
    let dir = state_home.join("syszen");
    fs::create_dir_all(&dir).expect("create state dir");
    let mut body = String::new();
    for line in lines {
        body.push_str(line);
        body.push('\n');
    }
    fs::write(dir.join("incidents.jsonl"), body).expect("write incidents");
}

#[test]
fn cli_completions_emit_a_script_per_supported_shell() {
    let dir = temp_dir("cli-completions");
    let (rc, stdout, stderr) = run_cli_in(&dir, &["completions", "bash"]);
    assert_eq!(rc, 0, "bash completions: {stderr}");
    assert!(stdout.contains("_syszen()"), "bash function: {stdout:?}");
    assert!(
        stdout.contains("complete -F _syszen syszen"),
        "bash registration"
    );
    let (rc, stdout, stderr) = run_cli_in(&dir, &["completions", "zsh"]);
    assert_eq!(rc, 0, "zsh completions: {stderr}");
    assert!(stdout.starts_with("#compdef syszen"), "zsh header");
    assert!(stdout.contains("_describe 'command'"));
    let (rc, stdout, stderr) = run_cli_in(&dir, &["completions", "fish"]);
    assert_eq!(rc, 0, "fish completions: {stderr}");
    assert!(
        stdout.contains("complete -c syszen -n '__fish_use_subcommand' -a 'status'"),
        "fish status completion: {stdout:?}"
    );
    let (rc, _stdout, stderr) = run_cli_in(&dir, &["completions", "tcsh"]);
    assert_eq!(rc, 2, "unsupported shell is an error");
    assert!(
        stderr.contains("unsupported shell 'tcsh'"),
        "names the rejected shell: {stderr:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_init_writes_once_and_overwrites_only_with_apply() {
    let dir = temp_dir("cli-config-init");
    let path = dir.join("syszen/config");
    let (rc, stdout, stderr) = run_cli_in(&dir, &["config", "init"]);
    assert_eq!(rc, 0, "first init: {stderr}");
    assert!(stdout.contains("wrote default config"), "reports the write");
    let body = fs::read_to_string(&path).expect("config file exists");
    assert!(
        body.contains("aggressiveness"),
        "default config documents aggressiveness"
    );
    let before = body.clone();
    let (rc, stdout, _stderr) = run_cli_in(&dir, &["config", "init"]);
    assert_eq!(rc, 0, "second init is a no-op, not an error");
    assert!(
        stdout.contains("already exists"),
        "second init explains why nothing happened: {stdout:?}"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), before, "file untouched");
    fs::write(&path, "aggressiveness = balanced\n").unwrap();
    let (rc, stdout, stderr) = run_cli_in(&dir, &["config", "init", "--apply"]);
    assert_eq!(rc, 0, "init --apply: {stderr}");
    assert!(stdout.contains("wrote default config"));
    let body = fs::read_to_string(&path).unwrap();
    assert!(
        body.contains("aggressiveness") && body != "aggressiveness = balanced\n",
        "apply replaces the file with the rendered default"
    );
    let (rc, _stdout, stderr) = run_cli_in(&dir, &["config", "bogus"]);
    assert_eq!(rc, 2, "unknown config action is rejected");
    assert!(stderr.contains("unknown subcommand 'bogus'"), "{stderr:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_history_and_explain_are_honest_about_missing_and_present_logs() {
    let dir = temp_dir("cli-history");
    let state = dir.join("state");
    let (rc, stdout, stderr) = run_cli_state(&dir, &state, &["history"]);
    assert_eq!(rc, 0, "history without a log is not an error: {stderr}");
    assert!(
        stdout.contains("no incidents recorded"),
        "history says so plainly: {stdout:?}"
    );
    let (rc, stdout, _stderr) = run_cli_state(&dir, &state, &["history", "--json"]);
    assert_eq!(rc, 0);
    assert_eq!(stdout.trim(), r#"{"incidents":[]}"#);
    let (rc, stdout, _stderr) = run_cli_state(&dir, &state, &["explain", "last"]);
    assert_eq!(rc, 0, "explain without a log is not an error");
    assert!(stdout.contains("no incidents recorded"), "{stdout:?}");

    write_incident_log(
        &state,
        &[
            r#"{"ts":100,"mode":"build","reason":"mode_enter_build","psi_mem_full_total_us":860,"psi_io_full_total_us":5791967,"psi_mem_some10":0.9,"psi_io_some10":0.4,"mem_avail_kb":10230224,"zram_used_kb":67384,"swap_disk_kb":300000,"refault_anon":577,"gpu_busy":51,"gpu_vram_mb":1192,"procs":[{"pid":6389,"comm":"worker","rss_kb":916408}]}"#,
            r#"{"ts":200,"mode":"gaming","reason":"mode_enter_gaming","psi_mem_full_total_us":10,"psi_io_full_total_us":20,"mem_avail_kb":2097152,"zram_used_kb":1024,"swap_disk_kb":0,"refault_anon":1,"gpu_busy":77,"gpu_vram_mb":4096,"procs":[]}"#,
        ],
    );
    let (rc, stdout, stderr) = run_cli_state(&dir, &state, &["history", "--json"]);
    assert_eq!(rc, 0, "{stderr}");
    assert!(
        stdout.contains(r#""total":2"#),
        "counts both rows: {stdout:?}"
    );
    assert!(stdout.contains(r#""mode":"gaming""#));

    let (rc, stdout, stderr) = run_cli_state(&dir, &state, &["explain", "last"]);
    assert_eq!(rc, 0, "{stderr}");
    assert!(
        stdout.contains("syszen incident explain [ts=200]"),
        "explain renders the newest row: {stdout:?}"
    );
    assert!(stdout.contains("Mode      : gaming"));
    assert!(
        stdout.contains("Available RAM tight") || stdout.contains("healthy headroom"),
        "diagnosis paragraph is chosen from the row: {stdout:?}"
    );

    let (rc, stdout, _stderr) = run_cli_state(&dir, &state, &["explain", "last", "--json"]);
    assert_eq!(rc, 0);
    assert!(
        stdout.trim_start().starts_with(r#"{"ts":200"#),
        "json explain echoes the raw record: {stdout:?}"
    );

    let (rc, stdout, stderr) = run_cli_state(&dir, &state, &["explain", "build"]);
    assert_eq!(rc, 0, "substring filter finds the older row: {stderr}");
    assert!(stdout.contains("[ts=100]"), "{stdout:?}");

    let (rc, _stdout, stderr) = run_cli_state(&dir, &state, &["explain", "no-such-hit"]);
    assert_eq!(rc, 1, "a filter that matches nothing fails loudly");
    assert!(stderr.contains("no incident matching"), "{stderr:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_clean_refuses_an_invalid_home_and_reports_dry_run() {
    let dir = temp_dir("cli-clean");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_syszen"))
        .args(["clean"])
        .env("XDG_CONFIG_HOME", &dir)
        .env("HOME", "relative/path")
        .output()
        .expect("run syszen clean");
    assert_eq!(out.status.code(), Some(2), "invalid HOME is refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("HOME is empty, relative"), "{stderr:?}");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_syszen"))
        .args(["clean"])
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_STATE_HOME", &dir)
        .output()
        .expect("run syszen clean with an isolated home");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "dry-run clean on an isolated HOME: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("syszen clean (dry-run; pass --apply to delete)"),
        "dry-run is announced: {stdout:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_status_renders_a_report_and_json_is_stable() {
    let dir = temp_dir("cli-status");
    let (rc, stdout, stderr) = run_cli_in(&dir, &["status"]);
    assert_eq!(rc, 0, "status is a one-shot read: {stderr}");
    assert!(
        stdout.contains("syszen"),
        "status prints a banner: {stdout:?}"
    );
    assert!(
        stdout.contains("Mem:") || stdout.contains("Daemon:"),
        "status prints live sections: {stdout:?}"
    );
    let (rc, stdout, stderr) = run_cli_in(&dir, &["status", "--json"]);
    assert_eq!(rc, 0, "json status succeeds: {stderr}");
    assert!(
        stdout.trim_start().starts_with('{'),
        "json starts with an object"
    );
    assert!(stdout.contains('}'), "json is closed");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_doctor_and_report_keep_their_documented_shape() {
    let dir = temp_dir("cli-doctor");
    let (rc, stdout, stderr) = run_cli_in(&dir, &["doctor", "--json"]);
    assert_eq!(rc, 0, "doctor --json succeeds: {stderr}");
    for needle in [
        r#""schema_version":3"#,
        r#""ok":"#,
        r#""checks":["#,
        r#""name":"#,
        r#""status":"#,
    ] {
        assert!(
            stdout.contains(needle),
            "doctor json has {needle}: {stdout}"
        );
    }
    let (rc, stdout, stderr) = run_cli_in(&dir, &["doctor"]);
    assert_eq!(rc, 0, "doctor text succeeds: {stderr}");
    // The live host decides whether any check warns, and the tag is padded
    // ("[OK  ]" vs "[OK]"), so match the tag prefix only.
    assert!(
        stdout.contains("[OK") || stdout.contains("[WARN") || stdout.contains("[FAIL"),
        "doctor text tags each check: {stdout}"
    );
    assert!(
        stdout.contains("config_valid") && stdout.contains("daemon"),
        "doctor text names its checks: {stdout}"
    );
    let (rc, stdout, stderr) = run_cli_in(&dir, &["report"]);
    assert_eq!(rc, 0, "report succeeds: {stderr}");
    assert!(
        stdout.contains("## syszen Diagnostic Report"),
        "report has its header: {stdout}"
    );
    assert!(stdout.contains("syszen"), "report names the product");
    let _ = fs::remove_dir_all(&dir);
}

// The daemon loop is the last big surface no unit test reaches: it opens
// epoll/signalfd/timerfd, ticks once, writes the runtime JSON and only then
// proves it shuts down cleanly. Run the real binary in a private runtime dir
// so the lock, the state files and the exit path are exercised end to end.
#[test]
fn daemon_starts_writes_runtime_state_and_stops_on_sigterm() {
    let dir = temp_dir("daemon-live");
    let runtime = dir.join("run");
    let state = dir.join("state");
    let config = dir.join("cfg");
    for d in [&runtime, &state, &config.join("syszen")] {
        fs::create_dir_all(d).unwrap();
    }
    // Dry run keeps the daemon from mutating any real cgroup on the machine
    // while still exercising the whole tick and shutdown path.
    fs::write(
        config.join("syszen/config"),
        "dry_run = true\nenable_notify = false\n",
    )
    .unwrap();

    let spawn = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_syszen"))
            .arg("daemon")
            .arg("--foreground")
            .args(extra)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("XDG_STATE_HOME", &state)
            .env("XDG_CONFIG_HOME", &config)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn daemon")
    };

    let child = spawn(&[]);
    let state_file = runtime.join("syszen-state.json");
    let mut wrote_state = false;
    for _ in 0..100 {
        if state_file.exists() {
            wrote_state = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        wrote_state,
        "the first tick must publish the runtime state snapshot"
    );
    let snap = fs::read_to_string(&state_file).unwrap();
    assert!(snap.starts_with('{'), "state snapshot is JSON: {snap}");

    // A second daemon on the same runtime dir must refuse instead of racing.
    let second = spawn(&[]);
    let second_out = second.wait_with_output().unwrap();
    assert_eq!(second_out.status.code(), Some(1), "lock contention exits 1");
    let stderr = String::from_utf8_lossy(&second_out.stderr);
    assert!(
        stderr.contains("another daemon holds"),
        "second daemon explains the lock: {stderr}"
    );

    // SIGTERM is the normal stop path: clean exit and no stale state files.
    let pid = child.id().to_string();
    let killed = std::process::Command::new("/usr/bin/kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(killed.success(), "SIGTERM delivered");
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "clean shutdown exit code");
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(
        log.contains("syszen daemon started"),
        "startup banner: {log}"
    );
    assert!(
        !state_file.exists(),
        "a clean shutdown removes the runtime state file"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_export_html_writes_a_self_contained_bundle() {
    let dir = temp_dir("cli-export");
    let out = dir.join("flight.html");

    let (rc, stdout, stderr) = run_cli_state(&dir, &dir, &["export-html", out.to_str().unwrap()]);
    assert_eq!(rc, 0, "export-html must succeed: {stdout}{stderr}");
    assert!(stdout.contains("exported Flight Recorder HTML"), "{stdout}");

    let html = fs::read_to_string(&out).expect("exported file exists");
    assert!(html.starts_with("<!DOCTYPE html>"), "real HTML document");
    assert!(
        html.contains("Telemetry & Stutter DNA Cockpit"),
        "cockpit shell"
    );
    assert!(
        !html.contains("/*__SYSZEN_EXPORT_JSON__*/null"),
        "the JSON placeholder must be replaced with a real bundle"
    );
    assert!(html.contains("\"version\""), "bundle carries the version");

    // A second run must overwrite rather than append.
    fs::write(&out, "stale").unwrap();
    let (rc, _, _) = run_cli_state(&dir, &dir, &["export-html", out.to_str().unwrap()]);
    assert_eq!(rc, 0);
    let html = fs::read_to_string(&out).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));

    // An unwritable destination must fail loudly instead of pretending.
    let bad = dir.join("missing-dir/flight.html");
    let (rc, _, stderr) = run_cli_state(&dir, &dir, &["export-html", bad.to_str().unwrap()]);
    assert_ne!(rc, 0, "an unwritable path must fail");
    assert!(stderr.contains("export-html"), "{stderr}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_net_bench_reports_unavailable_for_a_dead_target() {
    let dir = temp_dir("cli-bench");
    let syszen_dir = dir.join("syszen");
    fs::create_dir_all(&syszen_dir).unwrap();
    // A closed local port: the probe must fail to sample without lying.
    fs::write(
        syszen_dir.join("config"),
        "net_probe_target = 127.0.0.1:1\n",
    )
    .unwrap();

    let (rc, stdout, stderr) = run_cli_state(&dir, &dir, &["net", "bench", "--json"]);
    assert_eq!(
        rc, 1,
        "unavailable bench is an error exit: {stdout}{stderr}"
    );
    assert!(stdout.contains("\"available\":false"), "{stdout}");
    assert!(
        stdout.contains("\"idle_p50_ms\":null"),
        "failed probes must not look like a 0.0 ms measurement: {stdout}"
    );
    assert!(stdout.contains("\"proves_bufferbloat\":false"), "{stdout}");

    let (rc, stdout, stderr) = run_cli_state(&dir, &dir, &["net", "bench"]);
    assert_eq!(rc, 1);
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("unavailable: probe returned no samples"),
        "text mode explains the absence: {combined}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_latency_reports_overshoot_percentiles() {
    let dir = temp_dir("cli-latency");
    let (rc, stdout, stderr) = run_cli_state(&dir, &dir, &["latency", "--json"]);
    assert_eq!(rc, 0, "latency must run: {stdout}{stderr}");
    for needle in [
        "\"schema_version\":2",
        "\"iters\":5000",
        "\"p50_us\":",
        "\"p99_us\":",
        "\"p99_9_us\":",
        "\"over_1000us\":",
        "\"sched_ext_state\":\"",
    ] {
        assert!(
            stdout.contains(needle),
            "latency json needs {needle:?}: {stdout}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_net_commands_stay_honest_when_the_helper_is_absent() {
    let dir = temp_dir("cli-net");
    let (rc, stdout, stderr) = run_cli_in(&dir, &["net", "status"]);
    assert_eq!(rc, 0, "net status is passive and always succeeds: {stderr}");
    assert!(
        stdout.contains("Net:") || stdout.contains("Network Guard"),
        "net status explains the link or the guard: {stdout}"
    );
    let (rc, stdout, stderr) = run_cli_in(&dir, &["net", "status", "--json"]);
    assert_eq!(rc, 0, "net status json succeeds: {stderr}");
    assert!(
        stdout.trim_start().starts_with('{'),
        "json object: {stdout}"
    );
    assert!(
        stdout.contains(r#""guard""#),
        "guard block is present: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}
