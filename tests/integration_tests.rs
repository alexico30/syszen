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
