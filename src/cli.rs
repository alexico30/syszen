use crate::clean::{
    clean_dir_max_bytes_budgeted, clean_dir_safe_budgeted, clean_user_tmp_top_budgeted,
    dir_usage_bytes_budgeted, CleanBudget,
};
use crate::config::parse_probe_target;
use crate::config::{user_config_path, Config};
use crate::daemon;
use crate::metrics::{
    collect_metrics, has_mount_opt, iocost_enabled, memory_low_cap, read_cpu_totals, PsiStats,
    SystemMetrics,
};
use crate::net::{percentile_f64, send_net_guard, NetGuardCommand, NetInfo};
use crate::procfs::{collect_procs_light, enrich_proc_with_scratch, ProcEntry, ProcfsScratch};
use crate::profile::{profiles_path, ProfileStore};
use crate::proto::{HelperCmd, HelperRequest, HelperResponse, HELPER_SOCKET_PATH};
use crate::render;
use crate::state::{
    find_array, find_f64, find_i64, find_str, find_u64, parse_shares_7, split_objects, state_path,
    NetSnapshot, StateSnapshot,
};
use crate::sys::{
    clock_nanosleep_abstime, current_uid, disk_free_bytes, is_flock_held, now_monotonic_ms,
    now_monotonic_ns, poll_stdin_key, seqpacket_connect, seqpacket_recv_fd, seqpacket_send_fd,
    set_timerslack_ns, use_color, RawTermGuard,
};
use crate::webui::{export_cockpit_html, serve_cockpit, stutter_state_path, telemetry_state_path};
use std::cmp::{Ordering, Reverse};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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

fn gib_kb(kb: u64) -> f64 {
    kb as f64 / 1_048_576.0
}
fn opt_f(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.1}"))
        .unwrap_or_else(|| "-".to_string())
}
fn psi_line(name: &str, p: &PsiStats) -> String {
    if p.present {
        format!(
            "{name}: some10={:.2} some60={:.2} full10={:.2} full_total={}us",
            p.some10, p.some60, p.full10, p.full_total_us
        )
    } else {
        format!("{name}: n/a")
    }
}
type PrevMap = HashMap<crate::procfs::ProcKey, (u64, u64, u64)>;
fn prev_map(procs: &[ProcEntry]) -> PrevMap {
    procs
        .iter()
        .filter(|p| p.enriched)
        .map(|p| (p.key(), (p.read_bytes, p.write_bytes, p.ctxt_switches)))
        .collect()
}
fn rates(p: &ProcEntry, prev: &PrevMap, dt: f64) -> (f64, f64, f64) {
    match prev.get(&p.key()) {
        Some(&(r, w, c)) if dt > 0.0 => (
            p.read_bytes.saturating_sub(r) as f64 / dt / 1_048_576.0,
            p.write_bytes.saturating_sub(w) as f64 / dt / 1_048_576.0,
            p.ctxt_switches.saturating_sub(c) as f64 / dt,
        ),
        _ => (0.0, 0.0, 0.0),
    }
}

fn net_json(
    info: &NetInfo,
    cfg: &Config,
    guard: Option<&NetSnapshot>,
    snapshot_fresh: bool,
) -> String {
    let dns = info
        .dns_servers
        .iter()
        .map(|server| format!("\"{}\"", esc(server)))
        .collect::<Vec<_>>()
        .join(",");
    let diagnoses = info
        .diagnoses()
        .iter()
        .map(|diagnosis| format!("\"{diagnosis}\""))
        .collect::<Vec<_>>()
        .join(",");
    let connected = guard.is_some_and(|g| g.connected);
    let applied = guard.is_some_and(|g| g.applied);
    let degraded = guard.is_some_and(|g| g.degraded);
    let guard_interface = guard.map_or("", |g| g.interface.as_str());
    let applied_priority = guard.is_some_and(|g| g.priority);
    let applied_wifi_latency = guard.is_some_and(|g| g.wifi_latency);
    let rps_mask = guard.map_or("0", |g| g.rps_mask.as_str());
    let applied_bufferbloat_guard = guard.is_some_and(|g| g.bufferbloat_guard);
    let bulk_scopes = guard.map_or(0, |g| g.scopes);
    let calls_ok = guard.map_or(0, |g| g.calls_ok);
    let calls_err = guard.map_or(0, |g| g.calls_err);
    let last_error = guard.map_or("", |g| g.last_error.as_str());
    format!(
        r#"{{"present":{},"interface":"{}","ifindex":{},"driver":"{}","operstate":"{}","carrier":{},"speed_mbps":{},"mtu":{},"duplex":"{}","wireless":{},"gateway":"{}","dns_servers":[{}],"rx_bytes":{},"tx_bytes":{},"rx_packets":{},"tx_packets":{},"rx_errors":{},"tx_errors":{},"rx_dropped":{},"tx_dropped":{},"carrier_changes":{},"rx_queues":{},"tx_queues":{},"rps_cpus":"{}","xps_cpus":"{}","irq":{},"irq_affinity":"{}","softnet_processed":{},"softnet_dropped":{},"softnet_time_squeezed":{},"tcp_out_segs":{},"tcp_retrans_segs":{},"tcp_retrans_ratio":{:.8},"tcp_timeouts":{},"tcp_lost_retransmit":{},"udp_in_errors":{},"udp_rcvbuf_errors":{},"congestion_control":"{}","default_qdisc":"{}","ecn":{},"diagnoses":[{}],"guard":{{"enabled":{},"priority":{},"wifi_latency":{},"rps_steering":{},"bufferbloat_guard":{},"up_mbps":{},"down_mbps":{},"snapshot_fresh":{},"connected":{},"applied":{},"degraded":{},"guard_interface":"{}","applied_priority":{},"applied_wifi_latency":{},"rps_mask":"{}","applied_bufferbloat_guard":{},"bulk_scopes":{},"calls_ok":{},"calls_err":{},"last_error":"{}"}}}}"#,
        info.present,
        esc(&info.interface),
        info.ifindex,
        esc(&info.driver),
        esc(&info.operstate),
        info.carrier,
        info.speed_mbps,
        info.mtu,
        esc(&info.duplex),
        info.wireless,
        esc(&info.gateway),
        dns,
        info.rx_bytes,
        info.tx_bytes,
        info.rx_packets,
        info.tx_packets,
        info.rx_errors,
        info.tx_errors,
        info.rx_dropped,
        info.tx_dropped,
        info.carrier_changes,
        info.rx_queues,
        info.tx_queues,
        esc(&info.rps_cpus),
        esc(&info.xps_cpus),
        info.irq,
        esc(&info.irq_affinity),
        info.softnet_processed,
        info.softnet_dropped,
        info.softnet_time_squeezed,
        info.tcp_out_segs,
        info.tcp_retrans_segs,
        info.tcp_retrans_ratio(),
        info.tcp_timeouts,
        info.tcp_lost_retransmit,
        info.udp_in_errors,
        info.udp_rcvbuf_errors,
        esc(&info.congestion_control),
        esc(&info.default_qdisc),
        info.ecn
            .map(|value| value.to_string())
            .unwrap_or_else(|| "null".to_string()),
        diagnoses,
        cfg.enable_network_guard,
        cfg.net_priority,
        cfg.net_wifi_latency,
        cfg.net_rps_steering,
        cfg.net_bufferbloat_guard,
        cfg.net_up_mbps,
        cfg.net_down_mbps,
        snapshot_fresh,
        connected,
        applied,
        degraded,
        esc(guard_interface),
        applied_priority,
        applied_wifi_latency,
        esc(rps_mask),
        applied_bufferbloat_guard,
        bulk_scopes,
        calls_ok,
        calls_err,
        esc(last_error),
    )
}

fn net_line(info: &NetInfo) -> String {
    if !info.present {
        return "Net: unavailable (no default interface)".to_string();
    }
    format!(
        "Net: {} {} {}Mbps mtu={} driver={} queues=rx{}/tx{} rps={} irq={} affinity={} cc={} qdisc={} ecn={:?} retrans={:.4}% diagnoses={}",
        info.interface,
        info.operstate,
        info.speed_mbps,
        info.mtu,
        if info.driver.is_empty() { "-" } else { &info.driver },
        info.rx_queues,
        info.tx_queues,
        if info.rps_cpus.is_empty() { "-" } else { &info.rps_cpus },
        info.irq,
        if info.irq_affinity.is_empty() {
            "-"
        } else {
            &info.irq_affinity
        },
        if info.congestion_control.is_empty() {
            "-"
        } else {
            &info.congestion_control
        },
        if info.default_qdisc.is_empty() {
            "-"
        } else {
            &info.default_qdisc
        },
        info.ecn,
        info.tcp_retrans_ratio() * 100.0,
        if info.diagnoses().is_empty() {
            "none".to_string()
        } else {
            info.diagnoses().join(",")
        },
    )
}

fn probe_samples(addr: std::net::SocketAddr, count: usize) -> (Vec<f64>, usize) {
    let mut samples = Vec::with_capacity(count);
    let mut failures = 0usize;
    for _ in 0..count {
        let started = Instant::now();
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(stream) => {
                samples.push(started.elapsed().as_secs_f64() * 1000.0);
                drop(stream);
            }
            Err(_) => failures += 1,
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    (samples, failures)
}

pub fn cmd_net(cfg: &Config, action: &str, json: bool) -> i32 {
    match action {
        "status" => {
            let metrics = collect_metrics();
            let snap = StateSnapshot::read_from(&state_path());
            let snap_fresh = snap
                .as_ref()
                .is_some_and(|s| !s.is_stale(now_monotonic_ms()));
            if json {
                println!(
                    "{{\"schema_version\":1,\"net\":{}}}",
                    net_json(&metrics.net, cfg, snap.as_ref().map(|s| &s.net), snap_fresh,)
                );
            } else {
                println!("{}", net_line(&metrics.net));
                println!(
                    "Gateway: {} DNS: {}",
                    if metrics.net.gateway.is_empty() {
                        "-"
                    } else {
                        &metrics.net.gateway
                    },
                    if metrics.net.dns_servers.is_empty() {
                        "-".to_string()
                    } else {
                        metrics.net.dns_servers.join(",")
                    }
                );
                println!(
                    "Counters: rx={}B/{}p tx={}B/{}p errors={}/{} dropped={}/{} carrier_changes={}",
                    metrics.net.rx_bytes,
                    metrics.net.rx_packets,
                    metrics.net.tx_bytes,
                    metrics.net.tx_packets,
                    metrics.net.rx_errors,
                    metrics.net.tx_errors,
                    metrics.net.rx_dropped,
                    metrics.net.tx_dropped,
                    metrics.net.carrier_changes
                );
                println!(
                    "TCP: out={} retrans={} timeouts={} lost_retransmit={} UDP errors={} rcvbuf_errors={}",
                    metrics.net.tcp_out_segs,
                    metrics.net.tcp_retrans_segs,
                    metrics.net.tcp_timeouts,
                    metrics.net.tcp_lost_retransmit,
                    metrics.net.udp_in_errors,
                    metrics.net.udp_rcvbuf_errors
                );
                println!(
                    "Network Guard: enabled={} priority={} wifi_latency={} rps_steering={} bufferbloat_guard={} up_mbps={} down_mbps={}",
                    cfg.enable_network_guard,
                    cfg.net_priority,
                    cfg.net_wifi_latency,
                    cfg.net_rps_steering,
                    cfg.net_bufferbloat_guard,
                    cfg.net_up_mbps,
                    cfg.net_down_mbps
                );
            }
            0
        }
        "bench" => {
            let Some((host, port)) = parse_probe_target(&cfg.net_probe_target) else {
                if json {
                    println!("{{\"schema_version\":1,\"available\":false,\"reason\":\"net_probe_target_empty_or_invalid\"}}");
                } else {
                    eprintln!("syszen net bench: net_probe_target is empty or invalid");
                }
                return 1;
            };
            let lookup = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let Some(addr) = lookup
                .to_socket_addrs()
                .ok()
                .and_then(|mut addrs| addrs.next())
            else {
                if json {
                    println!("{{\"schema_version\":1,\"available\":false,\"reason\":\"probe_target_unresolvable\"}}");
                } else {
                    eprintln!("syszen net bench: probe target is unresolvable");
                }
                return 1;
            };
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::Arc;
            let mut idle = Vec::new();
            let mut loaded = Vec::new();
            let mut failures = 0usize;
            for contention in [false, true, true, false] {
                let stop = Arc::new(AtomicBool::new(false));
                let mut handles = Vec::new();
                if contention {
                    for _ in 0..4 {
                        let stop = Arc::clone(&stop);
                        handles.push(std::thread::spawn(move || {
                            while !stop.load(Ordering::Relaxed) {
                                let _ =
                                    TcpStream::connect_timeout(&addr, Duration::from_millis(500));
                                std::thread::sleep(Duration::from_millis(5));
                            }
                        }));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                let (samples, failed) = probe_samples(addr, 15);
                failures += failed;
                if contention {
                    loaded.extend(samples);
                } else {
                    idle.extend(samples);
                }
                stop.store(true, Ordering::Relaxed);
                for handle in handles {
                    let _ = handle.join();
                }
            }
            let pct = |samples: &[f64], percentile: f64| {
                percentile_f64(samples, percentile).unwrap_or(0.0)
            };
            let idle_p50 = pct(&idle, 50.0);
            let idle_p95 = pct(&idle, 95.0);
            let idle_p99 = pct(&idle, 99.0);
            let loaded_p50 = pct(&loaded, 50.0);
            let loaded_p95 = pct(&loaded, 95.0);
            let loaded_p99 = pct(&loaded, 99.0);
            if json {
                // Unavailable runs must not look like a measured 0.0 ms delta:
                // percentiles become null so a consumer cannot mistake "we
                // failed to probe" for "the network is perfect".
                let available = !idle.is_empty() && !loaded.is_empty();
                let num = |value: f64| {
                    if available {
                        format!("{value:.3}")
                    } else {
                        "null".to_string()
                    }
                };
                println!(
                    "{{\"schema_version\":1,\"available\":{},\"target\":\"{}\",\"mechanism\":\"tcp_connect_abba_contention\",\"proves_bufferbloat\":false,\"idle_samples\":{},\"loaded_samples\":{},\"failures\":{},\"idle_p50_ms\":{},\"idle_p95_ms\":{},\"idle_p99_ms\":{},\"loaded_p50_ms\":{},\"loaded_p95_ms\":{},\"loaded_p99_ms\":{},\"loaded_p95_delta_ms\":{}}}",
                    available,
                    esc(&cfg.net_probe_target),
                    idle.len(),
                    loaded.len(),
                    failures,
                    num(idle_p50),
                    num(idle_p95),
                    num(idle_p99),
                    num(loaded_p50),
                    num(loaded_p95),
                    num(loaded_p99),
                    num(loaded_p95 - idle_p95)
                );
            } else {
                println!(
                    "syszen net bench: TCP connect ABBA to {}",
                    cfg.net_probe_target
                );
                if idle.is_empty() || loaded.is_empty() {
                    println!(
                        "unavailable: probe returned no samples (idle={} loaded={} failures={failures}); the target is not reachable or the port is filtered",
                        idle.len(),
                        loaded.len()
                    );
                    return 1;
                }
                println!(
                    "idle   p50={idle_p50:.2}ms p95={idle_p95:.2}ms p99={idle_p99:.2}ms samples={}",
                    idle.len()
                );
                println!("loaded p50={loaded_p50:.2}ms p95={loaded_p95:.2}ms p99={loaded_p99:.2}ms samples={} failures={failures}", loaded.len());
                println!("loaded p95 delta={:+.2}ms; this measures connection contention, not router bufferbloat", loaded_p95 - idle_p95);
            }
            if idle.is_empty() || loaded.is_empty() {
                1
            } else {
                0
            }
        }
        other => {
            eprintln!("syszen net: unknown action '{other}' (expected status|bench)");
            2
        }
    }
}

pub fn cmd_status(cfg: &Config, json: bool) -> i32 {
    let uid = current_uid();
    let cpu1 = read_cpu_totals();
    let nvme_sample_at = Instant::now();
    let m1 = collect_metrics();
    let mut p1 = collect_procs_light(Some(uid));
    p1.sort_by_key(|p| Reverse(p.rss_kb));
    let mut scratch = ProcfsScratch::default();
    let proc_sample_at = Instant::now();
    for p in p1.iter_mut().take(25) {
        enrich_proc_with_scratch(p, &mut scratch);
    }
    std::thread::sleep(Duration::from_millis(250));
    let cpu2 = read_cpu_totals();
    let nvme_dt_ms = nvme_sample_at.elapsed().as_secs_f64() * 1_000.0;
    let m = collect_metrics();
    let mut procs = collect_procs_light(Some(uid));
    let cpu_pct = match (cpu1, cpu2) {
        (Some((t1, i1)), Some((t2, i2))) if t2 > t1 => {
            let total = (t2 - t1) as f64;
            let idle = i2.saturating_sub(i1) as f64;
            (100.0 * (1.0 - idle / total)).clamp(0.0, 100.0)
        }
        _ => 0.0,
    };
    let prev = prev_map(&p1);
    procs.sort_by_key(|p| Reverse(p.rss_kb));
    let dt = proc_sample_at.elapsed().as_secs_f64();
    for p in procs.iter_mut().take(15) {
        enrich_proc_with_scratch(p, &mut scratch);
    }
    let nvme_busy: Vec<(String, f64)> = m
        .nvmes
        .iter()
        .map(|n| {
            let busy = m1
                .nvmes
                .iter()
                .find(|o| o.name == n.name)
                .filter(|_| nvme_dt_ms > 0.0)
                .map(|o| {
                    (n.io_ticks_ms.saturating_sub(o.io_ticks_ms) as f64 / nvme_dt_ms * 100.0)
                        .min(100.0)
                })
                .unwrap_or(0.0);
            (n.name.clone(), busy)
        })
        .collect();
    let now_ms = now_monotonic_ms();
    let daemon_running = is_flock_held(&daemon::lock_path());
    let snap = StateSnapshot::read_from(&state_path());
    let snap_fresh = snap.as_ref().is_some_and(|s| !s.is_stale(now_ms));

    if json {
        let mut out = format!(
            r#"{{"schema_version":3,"daemon_running":{},"snapshot_fresh":{},"cpu_model":"{}","cpu_pct":{:.2},"k10temp_c":{},"psi":{{"cpu_some10":{:.2},"mem_some10":{:.2},"mem_full10":{:.2},"io_some10":{:.2},"irq_some10":{:.2}}},"mem":{{"total_kb":{},"avail_kb":{},"cached_kb":{},"dirty_kb":{},"swap_total_kb":{},"swap_free_kb":{}}},"zram":{{"present":{},"orig_data_size":{},"compr_data_size":{},"mem_used_total":{},"comp_algorithm":"{}","recomp_algorithm":"{}"}},"sched_ext_state":"{}","sched_ext_ops":"{}","net":{},"snapshot":{},"procs":["#,
            daemon_running,
            snap_fresh,
            esc(&m.cpu_model),
            cpu_pct,
            m.k10temp_c
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "null".to_string()),
            m.psi_cpu.some10,
            m.psi_mem.some10,
            m.psi_mem.full10,
            m.psi_io.some10,
            m.psi_irq.some10,
            m.mem.total_kb,
            m.mem.avail_kb,
            m.mem.cached_kb,
            m.mem.dirty_kb,
            m.mem.swap_total_kb,
            m.mem.swap_free_kb,
            m.zram.present,
            m.zram.orig_data_size,
            m.zram.compr_data_size,
            m.zram.mem_used_total,
            esc(&m.zram.comp_algorithm),
            esc(&m.zram.recomp_algorithm),
            esc(&m.sched.sched_ext_state),
            esc(&m.sched.sched_ext_ops),
            net_json(&m.net, cfg, snap.as_ref().map(|s| &s.net), snap_fresh),
            snap.as_ref()
                .map(|s| s.to_json().trim_end().to_string())
                .unwrap_or_else(|| "null".to_string())
        );
        for (i, p) in procs.iter().take(15).enumerate() {
            let (r, w, wake) = rates(p, &prev, dt);
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"pid":{},"comm":"{}","rss_kb":{},"pss_kb":{},"swap_pss_kb":{},"read_mb_s":{:.3},"write_mb_s":{:.3},"wakeups_s":{:.1},"threads":{},"state":"{}"}}"#,
                p.pid, esc(&p.comm), p.rss_kb, p.pss_kb, p.swap_pss_kb, r, w, wake,
                p.num_threads, p.state
            ));
        }
        out.push_str("]}");
        println!("{out}");
        return 0;
    }
    let ui = render::UiStyle::detect();
    let color = ui.color;
    let mark = if ui.unicode { "◈" } else { "*" };
    println!(
        "{} {}{} {} {}",
        paint(color, "1;36", mark),
        paint(color, "1;37", "sys"),
        paint(color, "1;36", "zen"),
        paint(color, "1", env!("CARGO_PKG_VERSION")),
        paint(color, "2", "— pure-std causal governor")
    );
    if let Some(ref s) = snap {
        let dwell_s = now_ms.saturating_sub(s.mode_since_mono_ms) / 1000;
        let age_ms = now_ms.saturating_sub(s.ts_mono_ms);
        let mode_colored = match s.mode.as_str() {
            "gaming" => paint(color, "1;35", &s.mode),
            "gaming_thermal_backoff" => paint(color, "1;33", &s.mode),
            "build" => paint(color, "1;34", &s.mode),
            _ => paint(color, "1;32", &s.mode),
        };
        println!(
            "Daemon: {} mode={} dwell={}s tick={}ms age={}ms ({}) profiles={}",
            if daemon_running {
                paint(color, "32", "running")
            } else {
                paint(color, "31", "stopped")
            },
            mode_colored,
            dwell_s,
            s.tick_ms,
            age_ms,
            if snap_fresh { "live" } else { "stale/fallback" },
            s.learned_profiles,
        );
        println!(
            "Advised: cold={:.1} MiB pageout={:.1} MiB 5m_net={:+.1} MiB refault_health={} ({:.3}/GiB, factor={:.2}x)",
            s.advised.cold_bytes_total as f64 / 1_048_576.0,
            s.advised.pageout_bytes_total as f64 / 1_048_576.0,
            s.advised.est_net_saved_kb_5m as f64 / 1024.0,
            s.refault.health,
            s.refault.per_gib_advised_x1000 as f64 / 1000.0,
            s.refault.calibrated_factor_x1000 as f64 / 1000.0,
        );
        println!(
            "Helper: connected={} hw_boost={} ok={} err={} watermark={} dma_lat={}us profile={}",
            s.helper.connected,
            s.helper.hw_boost,
            s.helper.calls_ok,
            s.helper.calls_err,
            s.helper.watermark_scale_factor,
            s.helper.dma_latency_us,
            if s.helper.pp_profile.is_empty() {
                "-"
            } else {
                &s.helper.pp_profile
            },
        );
        println!(
            "Network Guard: enabled={} connected={} applied={} degraded={} interface={} priority={} wifi_latency={} rps_mask={} bufferbloat_guard={} bulk_scopes={} ok={} err={} last_error={}",
            s.net.enabled,
            s.net.connected,
            s.net.applied,
            s.net.degraded,
            if s.net.interface.is_empty() {
                "-"
            } else {
                &s.net.interface
            },
            s.net.priority,
            s.net.wifi_latency,
            s.net.rps_mask,
            s.net.bufferbloat_guard,
            s.net.scopes,
            s.net.calls_ok,
            s.net.calls_err,
            if s.net.last_error.is_empty() {
                "-"
            } else {
                &s.net.last_error
            },
        );
        let pstore = ProfileStore::load_default();
        let (p_cells, p_sup, p_trust) = pstore.policy_stats(crate::sys::now_unix_secs());
        let tel_raw = fs::read_to_string(telemetry_state_path()).unwrap_or_default();
        let risk = find_u64(&tel_raw, "risk").unwrap_or(0);
        let dom_sig = find_str(&tel_raw, "dominant").unwrap_or_else(|| "clean".into());
        let fsrc = find_str(&tel_raw, "frame_source").unwrap_or_else(|| "unavailable".into());
        let fps = find_f64(&tel_raw, "fps_avg").unwrap_or(0.0);
        let fps1 = find_f64(&tel_raw, "fps_1pct_low").unwrap_or(0.0);
        let phase = find_str(&tel_raw, "phase").unwrap_or_else(|| s.mode.clone());
        let pred_psi = find_f64(&tel_raw, "pred_psi").unwrap_or(0.0);
        let refault_halt = find_str(&tel_raw, "refault_halt").unwrap_or_else(|| "false".into());
        let thermal_tier = find_u64(&tel_raw, "thermal_tier").unwrap_or(0);
        let bg_cpuset = find_str(&tel_raw, "bg_cpuset").unwrap_or_else(|| "auto".into());
        let frame_txt = if fsrc == "mangohud" {
            format!("mangohud avg={fps:.0}fps 1%low={fps1:.0}fps")
        } else {
            "unavailable (MangoHud log inactive)".to_string()
        };
        println!(
            "Telemetry: risk={risk}/100 ({dom_sig}) | phase={phase} | FrameTime: {frame_txt} | PolicyMemory: {p_cells} cells ({p_trust} trusted, {p_sup} suppressed)"
        );
        println!(
            "Governors: pred_psi={pred_psi:.1}ms/s refault_halt={refault_halt} thermal_tier={thermal_tier} bg_cpuset={bg_cpuset}"
        );
        if let Some(ref la) = s.last_action {
            println!(
                "LastAction: {} target={} bytes={} result={} ({}s ago)",
                la.kind,
                la.target,
                la.bytes,
                la.result,
                now_ms.saturating_sub(la.ts_mono_ms) / 1000
            );
        }
        if !s.scopes.is_empty() {
            println!("Active Cgroups (top {}):", s.scopes.len().min(5));
            for sc in s.scopes.iter().take(5) {
                let high = if sc.memory_high_kb == u64::MAX {
                    "max".to_string()
                } else {
                    format!("{:.0}M", sc.memory_high_kb as f64 / 1024.0)
                };
                println!(
                    "  {:<36.36} kind={:<10} cur={:>6.0}M low={:>5.0}M high={:>6} w={} uclamp={:.1}%{}",
                    esc(&sc.unit),
                    sc.kind,
                    sc.memory_current_kb as f64 / 1024.0,
                    sc.memory_low_kb as f64 / 1024.0,
                    high,
                    sc.cpu_weight,
                    sc.uclamp_min_x1000 as f64 / 1000.0,
                    if sc.clamped { " [CLAMPED]" } else if sc.boosted { " [BOOST]" } else { "" },
                );
            }
        }
    } else {
        println!(
            "Daemon: {} (snapshot={} unavailable, source=fallback)",
            if daemon_running { "running" } else { "stopped" },
            state_path().display()
        );
    }
    println!(
        "CPU: {}  {:.1}%  temp {} C",
        m.cpu_model,
        cpu_pct,
        opt_f(m.k10temp_c)
    );
    println!("PSI {}", psi_line("cpu", &m.psi_cpu));
    println!("PSI {}", psi_line("mem", &m.psi_mem));
    println!("PSI {}", psi_line("io ", &m.psi_io));
    println!("PSI {}", psi_line("irq", &m.psi_irq));
    let used_kb = m.mem.total_kb.saturating_sub(m.mem.avail_kb);
    println!(
        "Mem: {:.1}/{:.1} GiB avail {} cached {:.1} GiB, dirty {} KiB, writeback {} KiB",
        gib_kb(m.mem.avail_kb),
        gib_kb(m.mem.total_kb),
        meter_bar(used_kb, m.mem.total_kb, 14),
        gib_kb(m.mem.cached_kb),
        m.mem.dirty_kb,
        m.mem.writeback_kb
    );
    if m.power.has_battery {
        println!(
            "Power: {} ({}%)",
            if m.power.on_battery { "Battery" } else { "AC" },
            m.power
                .battery_pct
                .map_or_else(|| "?".into(), |p| p.to_string())
        );
    }
    println!(
        "Swap: {:.1}/{:.1} GiB free; zram present={} orig={} compr={} used={} algo={} recomp={}",
        gib_kb(m.mem.swap_free_kb),
        gib_kb(m.mem.swap_total_kb),
        m.zram.present,
        m.zram.orig_data_size,
        m.zram.compr_data_size,
        m.zram.mem_used_total,
        m.zram.comp_algorithm,
        m.zram.recomp_algorithm
    );
    for s in &m.swaps {
        println!(
            "  swap {} kind={} used={:.0}/{:.0} MiB prio={}",
            s.path,
            s.kind,
            s.used_bytes as f64 / 1_048_576.0,
            s.size_bytes as f64 / 1_048_576.0,
            s.priority
        );
    }
    println!("VM: pgmajfault={} pswpin={} pswpout={} refault_anon={} refault_file={} scan_direct={} steal_direct={} oom_kill={}",
        m.vmstat.pgmajfault, m.vmstat.pswpin, m.vmstat.pswpout,
        m.vmstat.workingset_refault_anon, m.vmstat.workingset_refault_file,
        m.vmstat.pgscan_direct, m.vmstat.pgsteal_direct, m.vmstat.oom_kill);
    for g in &m.gpus {
        println!("GPU {} {} busy={:.0}% sclk={}MHz mclk={}MHz vram={:.1}/{:.1}GiB edge={:.0}C junc={:.0}C fan={}rpm power={:.0}/{:.0}W dpm={} profile={}",
            g.card, g.model, g.gpu_busy_pct, g.sclk_mhz, g.mclk_mhz,
            g.vram_used_b as f64 / 1_073_741_824.0, g.vram_total_b as f64 / 1_073_741_824.0,
            g.temp_edge_c, g.temp_junc_c, g.fan_rpm, g.power_w, g.power_cap_w,
            g.dpm_level, g.power_profile);
    }
    for n in &m.nvmes {
        let busy = nvme_busy
            .iter()
            .find(|(name, _)| *name == n.name)
            .map(|(_, b)| *b)
            .unwrap_or(0.0);
        println!(
            "NVMe {} {} sched={} busy={:.1}% read={:.1}GiB write={:.1}GiB temp={}C",
            n.name,
            n.model,
            n.scheduler,
            busy,
            n.read_bytes as f64 / 1_073_741_824.0,
            n.write_bytes as f64 / 1_073_741_824.0,
            opt_f(n.temp_c)
        );
    }
    println!(
        "Sched: ext={} ops={} cpufreq={}/{} epp={} mglru={:?} thp={} watermark={:?} c3_us={:?}",
        m.sched.sched_ext_state,
        m.sched.sched_ext_ops,
        m.sched.cpufreq_driver,
        m.sched.cpufreq_governor,
        m.sched.epp,
        m.sched.mglru_enabled,
        m.sched.thp_enabled,
        m.sched.watermark_scale_factor,
        m.sched.c3_latency_us
    );
    println!("{}", net_line(&m.net));
    let eff = cfg.effective_thresholds((m.mem.total_kb / 1024).max(512));
    println!("Config: mem_psi_threshold={:.2} cold={}M pageout={}M pregame={}M gpu_profile={} dma_latency_us={} gaming_watermark_scale={}",
        cfg.psi_memory_some10_threshold, eff.low_mem_cold_mb, eff.low_mem_pageout_mb,
        eff.pregame_flush_avail_mb, cfg.gpu_profile, cfg.dma_latency_us, cfg.gaming_watermark_scale);
    println!(
        "{:>7} {:<18} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "PID", "COMM", "RSS MiB", "PSS MiB", "SWAP MiB", "RD MB/s", "WR MB/s", "WAKE/s"
    );
    for p in procs.iter().take(15) {
        let (r, w, wake) = rates(p, &prev, dt);
        println!(
            "{:>7} {:<18.18} {:>9.1} {:>9.1} {:>9.1} {:>9.2} {:>9.2} {:>9.0}",
            p.pid,
            esc(&p.comm),
            p.rss_kb as f64 / 1024.0,
            p.pss_kb as f64 / 1024.0,
            p.swap_pss_kb as f64 / 1024.0,
            r,
            w,
            wake
        );
    }
    0
}

struct AltScreenGuard;
impl Drop for AltScreenGuard {
    fn drop(&mut self) {
        print!("\x1b[?1049l\x1b[?25h");
        let _ = io::stdout().flush();
    }
}

#[derive(Clone, Copy)]
enum SortMode {
    Rss,
    Write,
    Wake,
}

pub fn cmd_watch(cfg: &Config) -> i32 {
    let uid = current_uid();
    let _raw = RawTermGuard::enter();
    let _alt = AltScreenGuard;
    print!("\x1b[?1049h\x1b[?25l");
    let _ = io::stdout().flush();
    let mut sort = SortMode::Rss;
    let mut prev: PrevMap = HashMap::new();
    let mut prev_ms = now_monotonic_ms();
    let mut psi_hist: Vec<f64> = Vec::with_capacity(32);
    let mut stall_hist: Vec<f64> = Vec::with_capacity(32);
    let style = render::UiStyle::detect();
    let mut scratch = ProcfsScratch::default();
    loop {
        let m = collect_metrics();
        let mut procs = collect_procs_light(Some(uid));
        let now_ms = now_monotonic_ms();
        let dt = (now_ms.saturating_sub(prev_ms) as f64 / 1000.0).max(0.001);
        procs.sort_by_key(|p| Reverse(p.rss_kb));
        for p in procs.iter_mut().take(30) {
            enrich_proc_with_scratch(p, &mut scratch);
        }
        let mut rows: Vec<(usize, f64, f64, f64)> = procs
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let (r, w, wake) = rates(p, &prev, dt);
                (i, r, w, wake)
            })
            .collect();
        match sort {
            SortMode::Rss => {
                rows.sort_by_key(|row| Reverse(procs[row.0].pss_kb.max(procs[row.0].rss_kb)))
            }
            SortMode::Write => {
                rows.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(Ordering::Equal))
            }
            SortMode::Wake => rows.sort_by(|a, b| b.3.partial_cmp(&a.3).unwrap_or(Ordering::Equal)),
        }
        let sort_name = match sort {
            SortMode::Rss => "pss/rss",
            SortMode::Write => "write",
            SortMode::Wake => "wakeups",
        };
        let snap = StateSnapshot::read_from(&state_path());
        let (mode_str, hw_str, factor_str, advised_mb) = match snap {
            Some(ref s) if !s.is_stale(now_ms) => (
                s.mode.clone(),
                if s.helper.hw_boost { "BOOST" } else { "idle" }.to_string(),
                format!("{:.2}x", s.refault.calibrated_factor_x1000 as f64 / 1000.0),
                (s.advised.cold_bytes_total + s.advised.pageout_bytes_total) as f64 / 1_048_576.0,
            ),
            _ => (
                "offline".to_string(),
                "-".to_string(),
                "1.00x".to_string(),
                0.0,
            ),
        };
        let stutter_json = fs::read_to_string(stutter_state_path()).unwrap_or_default();
        let cur_stall = find_f64(&stutter_json, "stall_ms").unwrap_or(0.0);
        let cur_cause = find_str(&stutter_json, "dominant").unwrap_or_else(|| "clean".into());
        let cur_shares = parse_shares_7(&stutter_json);
        let cur_unknown = find_f64(&stutter_json, "unknown").unwrap_or(1.0);
        psi_hist.push(m.psi_mem.some10);
        if psi_hist.len() > 24 {
            psi_hist.remove(0);
        }
        stall_hist.push(cur_stall);
        if stall_hist.len() > 24 {
            stall_hist.remove(0);
        }

        let used_ratio = if m.mem.total_kb > 0 {
            1.0 - (m.mem.avail_kb as f64 / m.mem.total_kb as f64)
        } else {
            0.0
        };
        let zram_mb = m.zram.compr_data_size as f64 / 1_048_576.0;
        let zram_orig_mb = m.zram.orig_data_size as f64 / 1_048_576.0;
        let gpu_line = m.gpus.iter().max_by_key(|g| g.vram_total_b).map_or_else(
            || "none".to_string(),
            |g| {
                format!(
                    "{}% VRAM {:.1}/{:.1}G {:.0}C",
                    g.gpu_busy_pct,
                    g.vram_used_b as f64 / 1_073_741_824.0,
                    g.vram_total_b as f64 / 1_073_741_824.0,
                    g.temp_edge_c
                )
            },
        );
        let box_w = style.width.clamp(72, 104);
        let hdr_lines = vec![
            format!(
                "Mode: {:<12} HW: {:<6} Factor: {:<6} Advised: {:>5.0}M  Sort: {}",
                mode_str, hw_str, factor_str, advised_mb, sort_name
            ),
            format!(
                "RAM : {} ({:.1}/{:.1}G avail)  ZRAM: {:.0}/{:.0}M {}",
                render::bar(used_ratio, 14, style.color, style.unicode),
                gib_kb(m.mem.avail_kb),
                gib_kb(m.mem.total_kb),
                zram_mb,
                zram_orig_mb,
                m.zram.comp_algorithm
            ),
            format!(
                "PSI : {} mem={:.2}%  GPU: {}",
                render::sparkline(&psi_hist, 15.0, 16, style.unicode),
                m.psi_mem.some10,
                gpu_line
            ),
            format!(
                "DNA : {} stall={:.1}ms cause={} thr={:.2}{}",
                render::sparkline(&stall_hist, 25.0, 16, style.unicode),
                cur_stall,
                cur_cause,
                cfg.psi_memory_some10_threshold,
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
            "syszen watch",
            &hdr_lines,
            box_w,
            style.color,
            style.unicode,
        ) {
            frame.push_str(&row);
            frame.push_str("\x1b[K\n");
        }
        frame.push_str(&format!(
            "{:>7} {:<18} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}\x1b[K\n",
            "PID", "COMM", "RSS MiB", "PSS MiB", "SWAP MiB", "RD MB/s", "WR MB/s", "WAKE/s"
        ));
        for row in rows.iter().take(16) {
            let p = &procs[row.0];
            frame.push_str(&format!(
                "{:>7} {:<18.18} {:>9.1} {:>9.1} {:>9.1} {:>9.2} {:>9.2} {:>9.0}\x1b[K\n",
                p.pid,
                esc(&p.comm),
                p.rss_kb as f64 / 1024.0,
                p.pss_kb as f64 / 1024.0,
                p.swap_pss_kb as f64 / 1024.0,
                row.1,
                row.2,
                row.3
            ));
        }
        frame.push_str("[r] PSS/RSS  [w] write MB/s  [c] wakeups/s  [q] quit\x1b[K\n");
        print!("\x1b[H{frame}\x1b[J");
        let _ = io::stdout().flush();
        prev = prev_map(&procs);
        prev_ms = now_ms;
        match poll_stdin_key(500) {
            Some(b'q') | Some(3) => break,
            Some(b'r') => sort = SortMode::Rss,
            Some(b'w') => sort = SortMode::Write,
            Some(b'c') => sort = SortMode::Wake,
            _ => {}
        }
    }
    0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckStatus {
    Ok,
    Warn,
    Skip,
    Fail,
}

impl CheckStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Skip => "SKIP",
            Self::Fail => "FAIL",
        }
    }

    fn json_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Skip => "skip",
            Self::Fail => "fail",
        }
    }
}

struct Check {
    name: &'static str,
    status: CheckStatus,
    detail: String,
}

fn read_cgroup_bytes(path: &Path) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    if text == "max" {
        Some(u64::MAX)
    } else {
        text.parse().ok()
    }
}

fn memory_low_ancestor_cap(uid: u32) -> Option<(u64, String, u64, bool)> {
    let user_slice = format!("user.slice/user-{uid}.slice");
    let user_service = format!("{user_slice}/user@{uid}.service");
    let rels = [
        "user.slice".to_string(),
        user_slice,
        user_service.clone(),
        format!("{user_service}/app.slice"),
    ];
    let mut low_ancestors = Vec::with_capacity(rels.len());
    let mut min_cap = u64::MAX;
    for rel in rels {
        let dir = Path::new("/sys/fs/cgroup").join(&rel);
        let low = read_cgroup_bytes(&dir.join("memory.low"))?;
        let min = read_cgroup_bytes(&dir.join("memory.min")).unwrap_or(0);
        min_cap = min_cap.min(min);
        low_ancestors.push((rel, low));
    }
    let (low_cap, ancestor) = memory_low_cap(&low_ancestors)?;
    Some((
        low_cap,
        ancestor,
        min_cap,
        has_mount_opt("/sys/fs/cgroup", "memory_recursiveprot"),
    ))
}

fn bfq_scheduler_present() -> bool {
    fs::read_dir("/sys/block").is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            fs::read_to_string(entry.path().join("queue/scheduler"))
                .is_ok_and(|scheduler| scheduler.contains("[bfq]"))
        })
    })
}

fn io_fallback_interfaces_in(root: &Path, uid: u32) -> (bool, bool) {
    // The cgroup root has no io.max/io.latency files. The executable
    // fallback is proven by the io controller being delegated through
    // app.slice to the scopes syszen manages, plus the interface files
    // on app.slice itself.
    let app_slice = root.join(format!(
        "user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    ));
    let io_delegated =
        fs::read_to_string(app_slice.join("cgroup.subtree_control")).is_ok_and(|controllers| {
            controllers
                .split_whitespace()
                .any(|controller| controller == "io")
        });
    if !io_delegated {
        return (false, false);
    }
    (
        app_slice.join("io.max").is_file(),
        app_slice.join("io.latency").is_file(),
    )
}

fn io_fallback_interfaces(uid: u32) -> (bool, bool) {
    io_fallback_interfaces_in(Path::new("/sys/fs/cgroup"), uid)
}

fn doctor_psi_io(psi: &PsiStats) -> (CheckStatus, String) {
    let detail = psi_line("io", psi);
    if !psi.present {
        (CheckStatus::Warn, detail)
    } else if psi.some10 >= 10.0 {
        (
            CheckStatus::Warn,
            format!("{detail} (elevated system-wide I/O pressure)"),
        )
    } else {
        (
            CheckStatus::Ok,
            format!("{detail} (system-wide PSI available)"),
        )
    }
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

fn run_checks(cfg: &Config, warnings: &[String], json: bool, quick: bool) -> i32 {
    let m: SystemMetrics = collect_metrics();
    let mut checks: Vec<Check> = Vec::new();
    let is_req = |name: &str| cfg.doctor_require.iter().any(|r| r == name);
    let mut add = |name: &'static str, mut status: CheckStatus, detail: String| {
        // For psi_io, doctor_require checks availability.
        if matches!(status, CheckStatus::Skip | CheckStatus::Warn)
            && is_req(name)
            && (name != "psi_io" || !m.psi_io.present)
        {
            status = CheckStatus::Fail;
        }
        checks.push(Check {
            name,
            status,
            detail,
        });
    };

    let daemon_held = is_flock_held(&daemon::lock_path());
    add(
        "daemon",
        if daemon_held {
            CheckStatus::Ok
        } else if quick || is_req("daemon") {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        },
        format!("lock {} held={daemon_held}", daemon::lock_path().display()),
    );
    let now_ms = now_monotonic_ms();
    let snap = StateSnapshot::read_from(&state_path());
    match snap {
        Some(ref s) => {
            let fresh = !s.is_stale(now_ms);
            add(
                "daemon_snapshot",
                if fresh || !daemon_held {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Fail
                },
                format!(
                    "mode={} seq={} age={}ms fresh={} helper_ok={} helper_err={}",
                    s.mode,
                    s.seq,
                    now_ms.saturating_sub(s.ts_mono_ms),
                    fresh,
                    s.helper.calls_ok,
                    s.helper.calls_err,
                ),
            );
            let sum_low_kb: u64 = s.scopes.iter().map(|sc| sc.memory_low_kb).sum();
            let max_safe_low_kb = m.mem.total_kb.saturating_sub(2 * 1024 * 1024);
            add(
                "memory_low_budget",
                if sum_low_kb <= max_safe_low_kb {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Fail
                },
                format!(
                    "sum_protected_low={:.0} MiB <= limit={:.0} MiB",
                    sum_low_kb as f64 / 1024.0,
                    max_safe_low_kb as f64 / 1024.0,
                ),
            );
        }
        None => add(
            "daemon_snapshot",
            if !daemon_held {
                CheckStatus::Skip
            } else {
                CheckStatus::Fail
            },
            format!("missing {}", state_path().display()),
        ),
    }
    let format_cgroup_bytes = |bytes: u64| {
        if bytes == u64::MAX {
            "unlimited".to_string()
        } else {
            format!("{:.0} MiB", bytes as f64 / 1_048_576.0)
        }
    };
    match memory_low_ancestor_cap(current_uid()) {
        Some((0, ancestor, min_cap, recursive_prot)) => add(
            "memory_low_hierarchy",
            CheckStatus::Warn,
            format!(
                "ancestor {ancestor} memory.low=0 caps leaf memory.low at 0; ancestor memory.min cap={}{}; systemd/admin MemoryLow on ancestors is required for leaf protection",
                format_cgroup_bytes(min_cap),
                if recursive_prot {
                    "; memory_recursiveprot shares ancestor protection across the subtree"
                } else {
                    ""
                }
            ),
        ),
        Some((cap, ancestor, min_cap, recursive_prot)) => add(
            "memory_low_hierarchy",
            CheckStatus::Ok,
            format!(
                "ancestor memory.low budget={} at {ancestor} is shared by the subtree{}; ancestor memory.min cap={}",
                format_cgroup_bytes(cap),
                if recursive_prot {
                    " with memory_recursiveprot"
                } else {
                    ""
                },
                format_cgroup_bytes(min_cap)
            ),
        ),
        None => add(
            "memory_low_hierarchy",
            CheckStatus::Skip,
            "systemd user cgroup hierarchy unavailable".into(),
        ),
    }
    match cfg.validate_with_warnings(warnings) {
        Ok(()) => add("config_valid", CheckStatus::Ok, "invariants OK".into()),
        Err((warnings, errors)) => {
            let detail = warnings
                .iter()
                .chain(&errors)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("; ");
            add("config_valid", CheckStatus::Fail, detail);
        }
    }
    let ping_ok = match seqpacket_connect(
        HELPER_SOCKET_PATH,
        Duration::from_millis(cfg.helper_timeout_ms),
    ) {
        Ok(fd) => {
            let req = HelperRequest::new(HelperCmd::Ping);
            seqpacket_send_fd(fd.as_raw_fd(), req.as_bytes(), None).is_ok() && {
                let mut buf = [0u8; 128];
                seqpacket_recv_fd(fd.as_raw_fd(), &mut buf)
                    .ok()
                    .and_then(|(n, _)| HelperResponse::from_bytes(&buf[..n]))
                    .is_some_and(|r| r.validate_for(HelperCmd::Ping) && r.status == 0)
            }
        }
        Err(_) => false,
    };
    add(
        "helper_ping",
        if ping_ok {
            CheckStatus::Ok
        } else if daemon_held {
            CheckStatus::Warn
        } else {
            CheckStatus::Skip
        },
        format!(
            "HELPER_CMD_PING via {HELPER_SOCKET_PATH}: {}",
            if ping_ok { "reachable" } else { "unreachable" }
        ),
    );
    let ext_status = if m.sched.sched_ext_state == "enabled" {
        CheckStatus::Ok
    } else if std::path::Path::new("/sys/kernel/sched_ext").exists() {
        CheckStatus::Warn
    } else {
        CheckStatus::Skip
    };
    add(
        "sched_ext",
        ext_status,
        if m.sched.sched_ext_state == "enabled" {
            format!(
                "state={} ops={}; a BPF scheduler may not implement cgroup CPU callbacks, so the effect of cpu.weight/cpu.idle/uclamp is unproven here and syszen does not write them as doses; cpuset, freeze, memory and io.max/io.latency carry the policy instead",
                m.sched.sched_ext_state, m.sched.sched_ext_ops
            )
        } else {
            format!(
                "state={} ops={}",
                m.sched.sched_ext_state, m.sched.sched_ext_ops
            )
        },
    );
    let all = collect_procs_light(None);
    let ananicy = all
        .iter()
        .any(|p| p.comm == "ananicy-cpp" || p.comm == "ananicy");
    add(
        "ananicy_cpp",
        if !ananicy {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        if ananicy {
            "running (conflict)".into()
        } else {
            "not running".into()
        },
    );
    let mglru_status = match m.sched.mglru_enabled {
        Some(v) if v > 0 => CheckStatus::Ok,
        Some(_) => CheckStatus::Warn,
        None => CheckStatus::Skip,
    };
    add(
        "mglru",
        mglru_status,
        format!("mglru_enabled={:?}", m.sched.mglru_enabled),
    );
    add(
        "zram",
        if m.zram.present {
            CheckStatus::Ok
        } else {
            CheckStatus::Skip
        },
        format!(
            "present={} algo={} recomp_algorithm={} orig={} compr={}",
            m.zram.present,
            m.zram.comp_algorithm,
            m.zram.recomp_algorithm,
            m.zram.orig_data_size,
            m.zram.compr_data_size
        ),
    );
    let non_zram_used: u64 = m
        .swaps
        .iter()
        .filter(|s| s.kind != "zram" && !s.path.contains("zram"))
        .map(|s| s.used_bytes)
        .sum();
    add(
        "swaps",
        if non_zram_used <= 256 * 1024 * 1024 {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        format!(
            "{} tiers, non-zram used {:.0} MiB",
            m.swaps.len(),
            non_zram_used as f64 / 1_048_576.0
        ),
    );
    add(
        "psi_cpu",
        if m.psi_cpu.present {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        psi_line("cpu", &m.psi_cpu),
    );
    let psi_mem_st = if !m.psi_mem.present {
        CheckStatus::Warn
    } else if m.psi_mem.some10 < cfg.psi_memory_some10_threshold.max(0.01) {
        CheckStatus::Ok
    } else {
        CheckStatus::Warn
    };
    add(
        "psi_mem",
        psi_mem_st,
        format!(
            "{} threshold={:.2}",
            psi_line("mem", &m.psi_mem),
            cfg.psi_memory_some10_threshold
        ),
    );
    let (psi_io_status, psi_io_detail) = doctor_psi_io(&m.psi_io);
    add("psi_io", psi_io_status, psi_io_detail);
    let psi_irq_st = if !m.psi_irq.present {
        CheckStatus::Skip
    } else if m.psi_irq.some10 < 5.0 {
        CheckStatus::Ok
    } else {
        CheckStatus::Warn
    };
    add("psi_irq", psi_irq_st, psi_line("irq", &m.psi_irq));
    add(
        "c3_dma_latency",
        if m.sched.c3_latency_us.is_some() {
            CheckStatus::Ok
        } else {
            CheckStatus::Skip
        },
        format!(
            "hw C3={:?}us, gaming DMA cap<={}us",
            m.sched.c3_latency_us, cfg.dma_latency_us
        ),
    );
    if m.gpus.is_empty() {
        add("gpu", CheckStatus::Skip, "no DRM GPU found".into());
    } else {
        for g in &m.gpus {
            let label = if g.power_profile.is_empty() {
                "generic"
            } else {
                &g.power_profile
            };
            add(
                "gpu",
                CheckStatus::Ok,
                format!(
                    "{} ({}) profile={} gaming_target={} temp_edge={:.0}C",
                    g.card, g.model, label, cfg.gpu_profile, g.temp_edge_c
                ),
            );
        }
    }
    if m.nvmes.is_empty() {
        add("nvme", CheckStatus::Skip, "no NVMe found".into());
    } else {
        for n in &m.nvmes {
            let sched_ok = matches!(
                n.scheduler.as_str(),
                "none" | "mq-deadline" | "kyber" | "adios" | "bfq"
            );
            let temp_ok = n.temp_c.map(|t| t <= 72.0).unwrap_or(true);
            add(
                "nvme",
                if sched_ok && temp_ok {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                },
                format!(
                    "{} {} scheduler={} temp={}C",
                    n.name,
                    n.model,
                    n.scheduler,
                    opt_f(n.temp_c)
                ),
            );
        }
    }
    let iocost = fs::read_to_string("/sys/fs/cgroup/io.cost.qos")
        .map(|text| iocost_enabled(&text))
        .unwrap_or(false);
    let bfq = bfq_scheduler_present();
    let (io_max, io_latency) = io_fallback_interfaces(current_uid());
    add(
        "io_weight_control",
        if iocost || io_max || io_latency {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        if iocost {
            format!(
                "iocost_enabled={iocost} bfq_scheduler={bfq}; io.weight proportional control has an executor"
            )
        } else {
            format!(
                "iocost_enabled={iocost} bfq_scheduler={bfq} io_max={io_max} io_latency={io_latency}; io.weight requires iocost (BFQ uses io.bfq.weight), so syszen does not write it; {}",
                match (io_max, io_latency) {
                    (true, true) =>
                        "bounded io.max caps and io.latency targets carry the fallback",
                    (true, false) => "bounded io.max caps carry the fallback",
                    (false, true) => "io.latency targets carry the fallback",
                    (false, false) =>
                        "no delegated io.max/io.latency fallback is available in app.slice"
                }
            )
        },
    );
    match disk_free_bytes("/") {
        Ok((total, free)) => add(
            "root_free",
            if free >= 1_932_735_283 {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            format!(
                "{:.2} GiB free of {:.2} GiB",
                free as f64 / 1_073_741_824.0,
                total as f64 / 1_073_741_824.0
            ),
        ),
        Err(e) => add("root_free", CheckStatus::Fail, format!("statvfs /: {e}")),
    }
    let noatime = has_mount_opt("/", "noatime");
    let relatime = has_mount_opt("/", "relatime");
    add(
        "root_atime",
        if noatime || relatime {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        format!("noatime={noatime} relatime={relatime}"),
    );
    // The doctor must not chase a bogus HOME into relative or weird paths.
    let home = crate::clean::validated_home_dir(std::env::var_os("HOME"))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let df_native = PathBuf::from(&home).join(".config/discord-flags.conf");
    let df_flatpak =
        PathBuf::from(&home).join(".var/app/com.discordapp.Discord/config/discord-flags.conf");
    let discord_installed = PathBuf::from(&home).join(".config/discord").is_dir()
        || PathBuf::from(&home)
            .join(".var/app/com.discordapp.Discord")
            .is_dir();
    let df_ok = df_native.exists() || df_flatpak.exists();
    let df_shown = if df_flatpak.exists() {
        df_flatpak
    } else {
        df_native
    };
    let df_status = if df_ok {
        CheckStatus::Ok
    } else if discord_installed {
        CheckStatus::Warn
    } else {
        CheckStatus::Skip
    };
    add(
        "discord_flags",
        df_status,
        if df_ok {
            format!("{}", df_shown.display())
        } else if discord_installed {
            format!("missing {}", df_shown.display())
        } else {
            "discord not installed".into()
        },
    );
    let inc_path = daemon::incidents_path();
    let (inc_total, inc_bad) = match fs::read_to_string(&inc_path) {
        Ok(txt) => {
            let mut total = 0usize;
            let mut bad = 0usize;
            for line in txt.lines().filter(|l| !l.trim().is_empty()) {
                total += 1;
                if !crate::json::valid_object(line)
                    || find_u64(line, "ts").is_none()
                    || (find_str(line, "reason").is_none() && find_str(line, "mode").is_none())
                {
                    bad += 1;
                }
            }
            (total, bad)
        }
        Err(_) => (0, 0),
    };
    add(
        "incidents_log",
        if inc_bad == 0 {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        format!(
            "entries={inc_total} parse_errors={inc_bad} ({})",
            inc_path.display()
        ),
    );
    let prof_count = ProfileStore::load_from(&profiles_path()).len();
    add(
        "app_profiles",
        CheckStatus::Ok,
        format!("learned={prof_count} ({})", profiles_path().display()),
    );
    let net = &m.net;
    add(
        "net_link",
        if !net.present {
            CheckStatus::Skip
        } else if net.carrier {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        format!(
            "interface={} operstate={} carrier={} speed_mbps={} mtu={} driver={} wireless={}",
            net.interface,
            net.operstate,
            net.carrier,
            net.speed_mbps,
            net.mtu,
            net.driver,
            net.wireless
        ),
    );
    add(
        "net_qdisc",
        if !net.present {
            CheckStatus::Skip
        } else if matches!(net.default_qdisc.as_str(), "fq" | "fq_codel" | "cake") {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        format!(
            "default_qdisc={} congestion_control={} ecn={:?}",
            net.default_qdisc, net.congestion_control, net.ecn
        ),
    );
    add(
        "net_retrans",
        if !net.present {
            CheckStatus::Skip
        } else if net.tcp_retrans_ratio() < 0.01 && net.udp_rcvbuf_errors == 0 {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        format!(
            "tcp_out={} tcp_retrans={} ratio={:.4}% timeouts={} lost_retransmit={} udp_errors={} udp_rcvbuf_errors={}",
            net.tcp_out_segs,
            net.tcp_retrans_segs,
            net.tcp_retrans_ratio() * 100.0,
            net.tcp_timeouts,
            net.tcp_lost_retransmit,
            net.udp_in_errors,
            net.udp_rcvbuf_errors
        ),
    );
    add(
        "net_dns",
        if !net.present {
            CheckStatus::Skip
        } else if net.dns_servers.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        format!("gateway={} dns={}", net.gateway, net.dns_servers.join(",")),
    );
    add(
        "net_irq",
        if !net.present || net.irq == 0 {
            CheckStatus::Skip
        } else if net.rx_queues == 1
            && net.rps_cpus.chars().all(|c| c == '0' || c == ',')
        {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        format!(
            "irq={} affinity={} rx_queues={} tx_queues={} rps_cpus={} xps_cpus={} softnet_dropped={} softnet_time_squeezed={}",
            net.irq,
            net.irq_affinity,
            net.rx_queues,
            net.tx_queues,
            net.rps_cpus,
            net.xps_cpus,
            net.softnet_dropped,
            net.softnet_time_squeezed
        ),
    );
    let net_snapshot_fresh = snap.as_ref().is_some_and(|s| !s.is_stale(now_ms));
    let net_snapshot = snap.as_ref().map(|s| &s.net);
    let net_helper = if cfg.enable_network_guard {
        send_net_guard(
            &NetGuardCommand::Ping,
            Duration::from_millis(cfg.helper_timeout_ms),
        )
        .ok()
    } else {
        None
    };
    let net_helper_reachable = net_helper.as_ref().is_some_and(|response| response.ok);
    let net_helper_applied = net_helper.as_ref().is_some_and(|response| response.applied);
    let net_helper_degraded = net_helper
        .as_ref()
        .is_some_and(|response| response.degraded);
    let net_guard_status = if !cfg.enable_network_guard {
        CheckStatus::Skip
    } else if !net_helper_reachable
        || net_helper_degraded
        || (daemon_held && !net_snapshot_fresh)
        || (net_snapshot_fresh
            && net_snapshot.is_some_and(|net| {
                net.degraded || !net.last_error.is_empty() || net.applied != net_helper_applied
            }))
    {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    add(
        "net_guard",
        net_guard_status,
        format!(
            "enabled={} helper_reachable={} helper_applied={} helper_degraded={} helper_key_id={} helper_message={} snapshot_fresh={} connected={} applied={} degraded={} interface={} priority={} wifi_latency={} rps_steering={} rps_mask={} bufferbloat_guard={} bulk_scopes={} calls_ok={} calls_err={} last_error={} up_mbps={} down_mbps={}",
            cfg.enable_network_guard,
            net_helper_reachable,
            net_helper_applied,
            net_helper_degraded,
            net_helper.as_ref().map_or("-", |response| {
                if response.key_id.is_empty() {
                    "-"
                } else {
                    &response.key_id
                }
            }),
            net_helper.as_ref().map_or("-", |response| {
                if response.message.is_empty() {
                    "-"
                } else {
                    &response.message
                }
            }),
            net_snapshot_fresh,
            net_snapshot.is_some_and(|net| net.connected),
            net_snapshot.is_some_and(|net| net.applied),
            net_snapshot.is_some_and(|net| net.degraded),
            net_snapshot.map_or("-", |net| {
                if net.interface.is_empty() {
                    "-"
                } else {
                    &net.interface
                }
            }),
            cfg.net_priority,
            cfg.net_wifi_latency,
            cfg.net_rps_steering,
            net_snapshot.map_or("0", |net| net.rps_mask.as_str()),
            cfg.net_bufferbloat_guard,
            net_snapshot.map_or(0, |net| net.scopes),
            net_snapshot.map_or(0, |net| net.calls_ok),
            net_snapshot.map_or(0, |net| net.calls_err),
            net_snapshot.map_or("-", |net| {
                if net.last_error.is_empty() {
                    "-"
                } else {
                    &net.last_error
                }
            }),
            cfg.net_up_mbps,
            cfg.net_down_mbps
        ),
    );
    let all_ok = checks.iter().all(|c| c.status != CheckStatus::Fail);
    if json {
        let mut out = format!(r#"{{"schema_version":3,"ok":{},"checks":["#, all_ok);
        for (i, c) in checks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"name":"{}","status":"{}","ok":{},"detail":"{}"}}"#,
                c.name,
                c.status.json_str(),
                c.status != CheckStatus::Fail,
                esc(&c.detail)
            ));
        }
        out.push_str("]}");
        println!("{out}");
    } else if quick {
        let warnings = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        if !all_ok {
            println!("FAIL — syszen не прошёл проверку.");
            for check in checks.iter().filter(|c| c.status == CheckStatus::Fail) {
                match check.name {
                    "daemon" => println!(
                        "Демон не запущен. Выполните systemctl --user start syszen.service"
                    ),
                    "daemon_snapshot" => println!(
                        "Нет свежих данных. Подождите несколько секунд и повторите проверку."
                    ),
                    "config_valid" => println!("Ошибка настроек. Выполните syszen config check"),
                    _ => println!("{} — {}", check.name, check.detail),
                }
            }
        } else if warnings != 0 || cfg.dry_run {
            println!("WARN — демон работает, данные обновляются. Подробности в syszen doctor");
        } else {
            println!("OK — демон работает, данные обновляются.");
        }
        if daemon_held && !ping_ok {
            println!("Аппаратный помощник недоступен. Проверьте syszen-helper.socket и членство в syszen-hw.");
        }
        if cfg.dry_run {
            println!("В настройках включён dry_run. Это режим наблюдения.");
        }
    } else {
        let color = use_color();
        println!("{}", paint(color, "1;36", "syszen doctor"));
        for c in &checks {
            let tag = format!("{:<4}", c.status.tag());
            let styled = match c.status {
                CheckStatus::Ok => paint(color, "1;32", &tag),
                CheckStatus::Warn => paint(color, "1;33", &tag),
                CheckStatus::Skip => paint(color, "36", &tag),
                CheckStatus::Fail => paint(color, "1;31", &tag),
            };
            println!("[{styled}] {:<18} {}", c.name, c.detail);
        }
    }
    if all_ok {
        0
    } else {
        1
    }
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

fn sleep_iters(n: usize, record: bool, samples: &mut Vec<u64>) {
    let mut target = now_monotonic_ns() + 1_000_000;
    for _ in 0..n {
        let _ = clock_nanosleep_abstime(target);
        let wake = now_monotonic_ns();
        if record {
            samples.push(wake.saturating_sub(target) / 1000);
        }
        target += 1_000_000;
        if target <= wake {
            target = wake + 1_000_000;
        }
    }
}

pub fn cmd_latency(cfg: &Config, json: bool) -> i32 {
    let before = collect_metrics();
    let _ = set_timerslack_ns(1);
    let mut samples: Vec<u64> = Vec::with_capacity(5000);
    sleep_iters(200, false, &mut samples);
    sleep_iters(5000, true, &mut samples);
    let after = collect_metrics();
    samples.sort_unstable();
    let min = samples.first().copied().unwrap_or(0);
    let max = samples.last().copied().unwrap_or(0);
    let p50 = percentile(&samples, 50.0);
    let p95 = percentile(&samples, 95.0);
    let p99 = percentile(&samples, 99.0);
    let p999 = percentile(&samples, 99.9);
    let over100 = samples.iter().filter(|&&v| v > 100).count();
    let over500 = samples.iter().filter(|&&v| v > 500).count();
    let over1000 = samples.iter().filter(|&&v| v > 1000).count();
    let irq_delta = after
        .psi_irq
        .some_total_us
        .saturating_sub(before.psi_irq.some_total_us);
    if json {
        println!(
            r#"{{"schema_version":2,"iters":5000,"period_us":1000,"min_us":{},"p50_us":{},"p95_us":{},"p99_us":{},"p99_9_us":{},"max_us":{},"over_100us":{},"over_500us":{},"over_1000us":{},"irq_psi_delta_us":{},"sched_ext_state":"{}","sched_ext_ops":"{}","dma_latency_us":{}}}"#,
            min,
            p50,
            p95,
            p99,
            p999,
            max,
            over100,
            over500,
            over1000,
            irq_delta,
            esc(&after.sched.sched_ext_state),
            esc(&after.sched.sched_ext_ops),
            cfg.dma_latency_us
        );
    } else {
        println!("syszen latency: 5000 x 1ms clock_nanosleep (timerslack=1ns, 200 warmup)");
        println!("overshoot us: min={min} p50={p50} p95={p95} p99={p99} p99.9={p999} max={max}");
        println!(">100us={over100} >500us={over500} >1000us={over1000}");
        println!(
            "irq PSI delta={irq_delta}us sched_ext={} ops={} dma_latency_us={}",
            after.sched.sched_ext_state, after.sched.sched_ext_ops, cfg.dma_latency_us
        );
    }
    0
}

struct IncidentRecord {
    ts: u64,
    mode: String,
    reason: String,
    mem_full_us: u64,
    io_full_us: u64,
    mem_avail_kb: u64,
    zram_used_kb: u64,
    swap_disk_kb: u64,
    refault_anon: u64,
    gpu_busy: i64,
    gpu_vram_mb: u64,
    top_procs: Vec<(i32, String, u64)>,
}

fn parse_incident_line(line: &str) -> Option<IncidentRecord> {
    let ts = find_u64(line, "ts")?;
    let mode = find_str(line, "mode").unwrap_or_else(|| "unknown".to_string());
    let reason = find_str(line, "reason").unwrap_or_else(|| format!("legacy_{mode}"));
    let mem_full_us = find_u64(line, "psi_mem_full_total_us").unwrap_or(0);
    let io_full_us = find_u64(line, "psi_io_full_total_us").unwrap_or(0);
    let mem_avail_kb = find_u64(line, "mem_avail_kb").unwrap_or(0);
    let zram_used_kb = find_u64(line, "zram_used_kb")
        .or_else(|| find_u64(line, "zram_mem_used_bytes").map(|b| b / 1024))
        .unwrap_or(0);
    let swap_disk_kb = find_u64(line, "swap_disk_kb").unwrap_or(0);
    let refault_anon = find_u64(line, "refault_anon").unwrap_or(0);
    let gpu_busy = find_i64(line, "gpu_busy").unwrap_or(-1);
    let gpu_vram_mb = find_u64(line, "gpu_vram_mb").unwrap_or(0);
    let mut top_procs = Vec::new();
    if let Some(arr) = find_array(line, "procs").or_else(|| find_array(line, "top")) {
        for obj in split_objects(arr) {
            let pid = find_i64(obj, "pid").unwrap_or(0) as i32;
            let comm = find_str(obj, "comm").unwrap_or_default();
            let rss = find_u64(obj, "rss_kb").unwrap_or(0);
            if pid > 0 {
                top_procs.push((pid, comm, rss));
            }
        }
    }
    Some(IncidentRecord {
        ts,
        mode,
        reason,
        mem_full_us,
        io_full_us,
        mem_avail_kb,
        zram_used_kb,
        swap_disk_kb,
        refault_anon,
        gpu_busy,
        gpu_vram_mb,
        top_procs,
    })
}

pub fn cmd_history(json: bool) -> i32 {
    let path = daemon::incidents_path();
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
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
    if lines.is_empty() {
        if json {
            println!(r#"{{"incidents":[]}}"#);
        } else {
            println!("no incidents recorded ({})", path.display());
        }
        return 0;
    }
    if json {
        print!("{{\"total\":{},\"incidents\":[", lines.len());
        let recent: Vec<&&str> = lines
            .iter()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        for (i, line) in recent.iter().enumerate() {
            if i > 0 {
                print!(",");
            }
            print!("{}", line.trim());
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
        if let Some(rec) = parse_incident_line(line) {
            let procs_summary: Vec<String> = rec
                .top_procs
                .iter()
                .take(3)
                .map(|(pid, c, rss)| format!("{c}({pid}):{:.0}M", *rss as f64 / 1024.0))
                .collect();
            println!(
                "#{:<2} [{}] mode={} reason={} mem_full={}us io_full={}us avail={:.0}M zram={:.0}M disk_swap={:.0}M gpu={}%/{}M",
                idx + 1,
                rec.ts,
                rec.mode,
                rec.reason,
                rec.mem_full_us,
                rec.io_full_us,
                rec.mem_avail_kb as f64 / 1024.0,
                rec.zram_used_kb as f64 / 1024.0,
                rec.swap_disk_kb as f64 / 1024.0,
                rec.gpu_busy,
                rec.gpu_vram_mb,
            );
            if !procs_summary.is_empty() {
                println!("     top: {}", procs_summary.join(", "));
            }
        } else {
            println!(
                "  [unparsed] {}",
                line.chars().take(120).collect::<String>()
            );
        }
    }
    0
}

pub fn cmd_explain(target: Option<&str>, json: bool) -> i32 {
    if target == Some("policy") || target.is_some_and(|t| t.starts_with("policy:")) {
        let filter = target.and_then(|t| t.strip_prefix("policy:")).unwrap_or("");
        let now_u = crate::sys::now_unix_secs();
        let store = ProfileStore::load_default();
        return render::print_policy_memory_panel(
            &store,
            filter,
            json,
            now_u,
            "Learned Causal Policy Memory",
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
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            eprintln!("syszen: read {}: {e}", path.display());
            return 1;
        }
    };
    let lines = crate::json::incident_lines(&text);
    if lines.is_empty() {
        if json {
            println!("null");
        } else {
            println!("no incidents recorded ({})", path.display());
        }
        return 0;
    }
    let chosen_line = match target {
        None | Some("last") | Some("summary") => lines.last().copied(),
        Some(q) => {
            let recent = || lines.iter().rev().copied();
            q.parse::<u64>()
                .ok()
                .and_then(|ts| recent().find(|line| find_u64(line, "ts") == Some(ts)))
                .or_else(|| recent().find(|line| line.contains(q)))
        }
    };
    let Some(raw) = chosen_line else {
        eprintln!(
            "syszen explain: no incident matching {:?}",
            target.unwrap_or("")
        );
        return 1;
    };
    if json {
        println!("{}", raw.trim());
        return 0;
    }
    let style = render::UiStyle::detect();
    if !render::try_print_stutter_dna_incident(raw, style) {
        let Some(rec) = parse_incident_line(raw) else {
            println!("raw: {raw}");
            return 1;
        };
        println!("syszen incident explain [ts={}]", rec.ts);
        println!("  Mode      : {}", rec.mode);
        println!("  Trigger   : {}", rec.reason);
        println!(
            "  PSI Stall : mem_full_total={}us  io_full_total={}us",
            rec.mem_full_us, rec.io_full_us
        );
        println!(
            "  Memory    : avail={:.1} MiB  zram_used={:.1} MiB  disk_swap={:.1} MiB  refault_anon={}",
            rec.mem_avail_kb as f64 / 1024.0,
            rec.zram_used_kb as f64 / 1024.0,
            rec.swap_disk_kb as f64 / 1024.0,
            rec.refault_anon,
        );
        println!(
            "  GPU       : busy={}%  vram={} MiB",
            rec.gpu_busy, rec.gpu_vram_mb
        );
        println!("  Diagnosis :");
        if rec.swap_disk_kb > 256 * 1024 {
            println!("    - Heavy disk swap spill detected; consider closing idle browsers or raising zram capacity.");
        } else if rec.mem_avail_kb < 2048 * 1024 {
            println!("    - Available RAM tight (<2 GiB); syszen sheds background scopes via MADV_COLD/PAGEOUT.");
        } else {
            println!("    - Event recorded under healthy headroom (likely transition or transient PSI burst).");
        }
        if !rec.top_procs.is_empty() {
            println!("  Top Processes:");
            for (pid, comm, rss) in &rec.top_procs {
                println!(
                    "    - {:<18} pid={:<7} rss={:.1} MiB",
                    esc(comm),
                    pid,
                    *rss as f64 / 1024.0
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
                    "syszen config: OK (user_path={})",
                    user_config_path().map_or_else(|| "-".to_string(), |p| p.display().to_string())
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
            let eff = cfg.effective_thresholds((m.mem.total_kb / 1024).max(512));
            print!("{}", cfg.dump());
            println!(
                "\n# effective thresholds for {:.1} GiB RAM:",
                m.mem.total_kb as f64 / 1_048_576.0
            );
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
                eprintln!("syszen config init: cannot determine XDG_CONFIG_HOME/HOME");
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
                if let Err(e) = fs::create_dir_all(parent) {
                    eprintln!("syszen config init: {e}");
                    return 1;
                }
            }
            let tmp = path.with_file_name(format!("config.tmp.{}", crate::sys::current_pid()));
            let body = Config::render_default_conf();
            let res = (|| -> io::Result<()> {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o644)
                    .open(&tmp)?;
                f.write_all(body.as_bytes())?;
                fs::rename(&tmp, &path)
            })();
            match res {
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
            eprintln!("syszen config: unknown subcommand '{other}' (expected check|show|init)");
            2
        }
    }
}

pub fn cmd_clean(cfg: &Config, dry_run: bool) -> i32 {
    let effective_dry = dry_run || cfg.dry_run;
    let Some(home) = crate::clean::validated_home_dir(std::env::var_os("HOME")) else {
        eprintln!("syszen clean: HOME is empty, relative, missing, or invalid; nothing cleaned");
        return 2;
    };
    println!(
        "syszen clean ({})",
        if effective_dry {
            "dry-run; pass --apply to delete"
        } else {
            "apply"
        }
    );
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut errors = 0u64;
    let mut truncated = false;
    let mut budget = CleanBudget::new(1_000_000, 200_000);
    let mut slice = budget.slice(100_000, 20_000);
    let tmp = clean_user_tmp_top_budgeted(current_uid(), 86_400, effective_dry, &mut slice);
    budget.merge_slice(slice);
    println!(
        "/tmp top (uid {}): {} files, {} bytes, {} errors, truncated={}",
        current_uid(),
        tmp.files_removed,
        tmp.bytes_freed,
        tmp.errors,
        tmp.truncated
    );
    files += tmp.files_removed;
    bytes += tmp.bytes_freed;
    errors += tmp.errors;
    truncated |= tmp.truncated;
    let thumbs = PathBuf::from(&home).join(".cache/thumbnails");
    let mut usage_budget = budget.slice(100_000, 0);
    let (thumbs_used, thumbs_usage_truncated) =
        dir_usage_bytes_budgeted(&thumbs, &mut usage_budget);
    budget.merge_slice(usage_budget);
    truncated |= thumbs_usage_truncated;
    let thumbs_prefix = if thumbs_usage_truncated { ">=" } else { "" };
    let mut slice = budget.slice(100_000, 20_000);
    let thumbs_result = clean_dir_max_bytes_budgeted(
        &thumbs,
        128 * 1024 * 1024,
        3 * 86_400,
        effective_dry,
        &mut slice,
    );
    budget.merge_slice(slice);
    match thumbs_result {
        Ok(s) => {
            println!(
                "thumbnails {} (used {}{:.1} MiB, cap 128 MiB): {} files, {} bytes, {} errors, truncated={}",
                thumbs.display(),
                thumbs_prefix,
                thumbs_used as f64 / 1_048_576.0,
                s.files_removed,
                s.bytes_freed,
                s.errors,
                s.truncated
            );
            files += s.files_removed;
            bytes += s.bytes_freed;
            errors += s.errors;
            truncated |= s.truncated;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("thumbnails {}: missing, skipped", thumbs.display());
        }
        Err(e) => {
            eprintln!("thumbnails {}: {e}", thumbs.display());
            errors += 1;
        }
    }
    let max_age = cfg
        .effective_clean_max_age_days()
        .saturating_mul(86_400)
        .max(86_400);
    for (label, rel) in [
        ("yay", ".cache/yay"),
        ("paru", ".cache/paru"),
        ("trash", ".local/share/Trash/files"),
        (
            "discord_logs",
            ".var/app/com.discordapp.Discord/config/discord/logs",
        ),
    ] {
        let p = PathBuf::from(&home).join(rel);
        let mut usage_budget = budget.slice(100_000, 0);
        let (used, usage_truncated) = dir_usage_bytes_budgeted(&p, &mut usage_budget);
        budget.merge_slice(usage_budget);
        truncated |= usage_truncated;
        let used_prefix = if usage_truncated { ">=" } else { "" };
        let mut slice = budget.slice(100_000, 20_000);
        let result = clean_dir_safe_budgeted(&p, max_age, effective_dry, &mut slice);
        budget.merge_slice(slice);
        match result {
            Ok(s) => {
                println!(
                    "{label} {} (used {}{:.1} MiB): {} files, {} bytes, {} errors, truncated={}",
                    p.display(),
                    used_prefix,
                    used as f64 / 1_048_576.0,
                    s.files_removed,
                    s.bytes_freed,
                    s.errors,
                    s.truncated
                );
                files += s.files_removed;
                bytes += s.bytes_freed;
                errors += s.errors;
                truncated |= s.truncated;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("{label} {}: {e}", p.display());
                errors += 1;
            }
        }
    }
    for rel in [
        ".cache/mozilla",
        ".cache/chromium",
        ".cache/google-chrome",
        ".cache/BraveSoftware",
        ".cache/mesa_shader_cache",
        ".cache/radv_builtin_shaders",
    ] {
        let p = PathBuf::from(&home).join(rel);
        if fs::symlink_metadata(&p).is_ok_and(|meta| !meta.file_type().is_symlink()) {
            let mut usage_budget = budget.slice(50_000, 0);
            let (used, usage_truncated) = dir_usage_bytes_budgeted(&p, &mut usage_budget);
            budget.merge_slice(usage_budget);
            truncated |= usage_truncated;
            println!(
                "protected cache ({}{:.1} MiB), skipped: {}",
                if usage_truncated { ">=" } else { "" },
                used as f64 / 1_048_576.0,
                p.display()
            );
        }
    }
    println!(
        "total: {files} files, {bytes} bytes, {errors} errors{}{}",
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
    let cmds = "status watch ui export-html check doctor latency history explain why bench net config clean completions report daemon help";
    match shell {
        "bash" => {
            println!(
                r#"_syszen() {{
    local cur prev
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    if [[ $COMP_CWORD -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "{cmds}" -- "$cur") )
        return 0
    fi
    case "$prev" in
        config) COMPREPLY=( $(compgen -W "check show init" -- "$cur") ) ;;
        completions) COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") ) ;;
        explain) COMPREPLY=( $(compgen -W "last live policy" -- "$cur") ) ;;
        net) COMPREPLY=( $(compgen -W "status bench" -- "$cur") ) ;;
        *) COMPREPLY=( $(compgen -W "--json --dry-run --apply --foreground --port=7878 --version --help" -- "$cur") ) ;;
    esac
}}
complete -F _syszen syszen"#
            );
            0
        }
        "zsh" => {
            println!(
                r#"#compdef syszen
_syszen() {{
  local -a subcmds
  subcmds=(
    'status:One-shot system + daemon status'
    'watch:Live TUI telemetry dashboard'
    'ui:Launch localhost Web Cockpit'
    'export-html:Export offline Flight Recorder HTML bundle'
    'check:Quick daemon health check'
    'doctor:System and invariant health checks'
    'latency:1ms timer overshoot percentiles'
    'history:Recent PSI and mode incidents'
    'explain:Diagnose an incident, live state, or policy memory'
    'why:Explain the latest freeze from the black box'
    'bench:Reproducible ABBA contention benchmark'
    'net:Network status and TCP contention benchmark'
    'config:Check, show, or init config'
    'clean:Safe cache cleanup (dry-run default)'
    'completions:Generate shell completions'
    'report:Anonymized Markdown report for issues'
    'daemon:Run policy daemon'
  )
  if (( CURRENT == 2 )); then
    _describe 'command' subcmds
  elif [[ "${{words[2]}}" == "config" ]]; then
    _values 'action' check show init
  elif [[ "${{words[2]}}" == "completions" ]]; then
    _values 'shell' bash zsh fish
  elif [[ "${{words[2]}}" == "explain" ]]; then
    _values 'target' last live policy
  elif [[ "${{words[2]}}" == "net" ]]; then
    _values 'action' status bench
  fi
}}
_syszen "$@""#
            );
            0
        }
        "fish" => {
            for (sub, desc) in [
                ("status", "One-shot system + daemon status"),
                ("watch", "Live TUI telemetry dashboard"),
                ("ui", "Launch localhost Web Cockpit"),
                ("export-html", "Export offline Flight Recorder HTML bundle"),
                ("check", "Quick daemon health check"),
                ("doctor", "System and invariant health checks"),
                ("latency", "1ms timer overshoot percentiles"),
                ("history", "Recent PSI and mode incidents"),
                ("explain", "Diagnose incident, live state, or policy memory"),
                ("why", "Explain the latest freeze from the black box"),
                ("bench", "Reproducible ABBA contention benchmark"),
                ("net", "Network status and TCP contention benchmark"),
                ("config", "Check, show, or init config"),
                ("clean", "Safe cache cleanup"),
                ("completions", "Generate shell completions"),
                ("report", "Anonymized Markdown report"),
                ("daemon", "Run policy daemon"),
            ] {
                println!("complete -c syszen -n '__fish_use_subcommand' -a '{sub}' -d '{desc}'");
            }
            println!(
                "complete -c syszen -n '__fish_seen_subcommand_from config' -a 'check show init'"
            );
            println!("complete -c syszen -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish'");
            println!(
                "complete -c syszen -n '__fish_seen_subcommand_from explain' -a 'last live policy'"
            );
            println!("complete -c syszen -n '__fish_seen_subcommand_from net' -a 'status bench'");
            0
        }
        other => {
            eprintln!("syszen completions: unsupported shell '{other}' (expected bash|zsh|fish)");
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
    let eff = cfg.effective_thresholds((m.mem.total_kb / 1024).max(512));
    let distro = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.starts_with("PRETTY_NAME=")).map(|l| {
                l.trim_start_matches("PRETTY_NAME=")
                    .trim_matches('"')
                    .to_string()
            })
        })
        .unwrap_or_else(|| "Linux".to_string());
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    println!("## syszen Diagnostic Report");
    println!("- **syszen:** `{}`", env!("CARGO_PKG_VERSION"));
    println!("- **OS / Kernel:** `{distro}` / `{kernel}`");
    println!("- **CPU:** `{}`", m.cpu_model);
    println!(
        "- **Memory:** `{:.1} GiB` total (`{:.1} GiB` avail) | effective thresholds: cold=`{}M`, pageout=`{}M`, pregame=`{}M`",
        gib_kb(m.mem.total_kb),
        gib_kb(m.mem.avail_kb),
        eff.low_mem_cold_mb,
        eff.low_mem_pageout_mb,
        eff.pregame_flush_avail_mb
    );
    println!(
        "- **ZRAM:** present=`{}` algo=`{}` recomp=`{}`",
        m.zram.present, m.zram.comp_algorithm, m.zram.recomp_algorithm
    );
    println!(
        "- **Scheduler:** `sched_ext={}` (`{}`), MGLRU=`{:?}`, THP=`{}`",
        m.sched.sched_ext_state, m.sched.sched_ext_ops, m.sched.mglru_enabled, m.sched.thp_enabled
    );
    println!(
        "- **Power:** on_battery=`{}` battery_pct=`{:?}` battery_guard=`{}`",
        m.power.on_battery, m.power.battery_pct, cfg.enable_battery_guard
    );
    for g in &m.gpus {
        println!(
            "- **GPU `{}`:** `{}` vram=`{:.1} GiB`",
            g.card,
            g.model,
            g.vram_total_b as f64 / 1_073_741_824.0
        );
    }
    let daemon_running = is_flock_held(&daemon::lock_path());
    println!("- **Daemon running:** `{daemon_running}`");
    println!(
        "- **Network:** interface=`{}` driver=`{}` speed=`{} Mbps` queues=`rx{}/tx{}` rps=`{}` irq=`{}` cc=`{}` default_qdisc=`{}` ecn=`{:?}` retrans_ratio=`{:.4}%` diagnoses=`{}` guard_enabled=`{}`",
        m.net.interface,
        m.net.driver,
        m.net.speed_mbps,
        m.net.rx_queues,
        m.net.tx_queues,
        m.net.rps_cpus,
        m.net.irq,
        m.net.congestion_control,
        m.net.default_qdisc,
        m.net.ecn,
        m.net.tcp_retrans_ratio() * 100.0,
        m.net.diagnoses().join(","),
        cfg.enable_network_guard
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

fn measure_sleep_5ms(iters: usize) -> Vec<u64> {
    let _ = set_timerslack_ns(1);
    let mut out = Vec::with_capacity(iters);
    let mut target = now_monotonic_ns() + 5_000_000;
    for i in 0..(iters + 20) {
        let _ = clock_nanosleep_abstime(target);
        let wake = now_monotonic_ns();
        if i >= 20 {
            out.push(wake.saturating_sub(target) / 1000);
        }
        target = wake + 5_000_000;
    }
    out.sort_unstable();
    out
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
    use std::sync::atomic::{AtomicBool, Ordering as AtoOrd};
    use std::sync::Arc;

    let m = collect_metrics();
    let base = measure_sleep_5ms(200);
    let base_p50 = percentile(&base, 50.0);
    let base_p99 = percentile(&base, 99.0);

    // Spawn 4 synthetic background CPU hogs and measure ABBA contention:
    // normal priority vs nice=19/yield. This probes whether the running
    // scheduler honours nice at all; it does not measure the cpuset or
    // freeze isolation syszen applies when sched_ext ignores nice.
    let stop = Arc::new(AtomicBool::new(false));
    let low_prio = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for tid_idx in 0..4u64 {
        let s = Arc::clone(&stop);
        let lp = Arc::clone(&low_prio);
        handles.push(std::thread::spawn(move || {
            extern "C" {
                fn setpriority(which: i32, who: u32, prio: i32) -> i32;
            }
            let mut acc = 0x535a_424eu64 ^ tid_idx;
            let mut last_low = false;
            while !s.load(AtoOrd::Relaxed) {
                let want_low = lp.load(AtoOrd::Relaxed);
                if want_low != last_low {
                    // PRIO_PROCESS = 0, who = 0 (current thread TID on Linux)
                    unsafe { setpriority(0, 0, if want_low { 19 } else { 0 }) };
                    last_low = want_low;
                }
                for _ in 0..50_000 {
                    acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                    std::hint::black_box(acc);
                }
                if want_low {
                    std::thread::yield_now();
                }
            }
        }));
    }

    // ABBA protocol: A (unclamped), B (deprioritized), B, A
    let mut unclamped = Vec::new();
    let mut clamped = Vec::new();
    for phase in [false, true, true, false] {
        low_prio.store(phase, AtoOrd::SeqCst);
        std::thread::sleep(Duration::from_millis(80));
        let mut s = measure_sleep_5ms(120);
        if phase {
            clamped.append(&mut s);
        } else {
            unclamped.append(&mut s);
        }
    }
    stop.store(true, AtoOrd::SeqCst);
    for h in handles {
        let _ = h.join();
    }

    unclamped.sort_unstable();
    clamped.sort_unstable();
    let unc_p50 = percentile(&unclamped, 50.0);
    let unc_p99 = percentile(&unclamped, 99.0);
    let clm_p50 = percentile(&clamped, 50.0);
    let clm_p99 = percentile(&clamped, 99.0);
    let pooled_mad = ((mad(&unclamped, unc_p50) + mad(&clamped, clm_p50)) / 2.0).max(1.0);
    let effect_size = (unc_p50 as f64 - clm_p50 as f64) / pooled_mad;

    if json {
        println!(
            r#"{{"schema_version":2,"cpu":"{}","sched_ext":"{}","sched_ext_state":"{}","mechanism":"nice19_yield","proves_isolation":false,"base_p50_us":{},"base_p99_us":{},"unclamped_p50_us":{},"unclamped_p99_us":{},"clamped_p50_us":{},"clamped_p99_us":{},"effect_size_mad":{:.3}}}"#,
            esc(&m.cpu_model),
            esc(&m.sched.sched_ext_ops),
            esc(&m.sched.sched_ext_state),
            base_p50,
            base_p99,
            unc_p50,
            unc_p99,
            clm_p50,
            clm_p99,
            effect_size
        );
    } else {
        let style = render::UiStyle::detect();
        let mut lines = vec![
            format!("CPU: {}", m.cpu_model),
            format!("Scheduler: {} (seed=0x535a424e)", m.sched.sched_ext_ops),
            format!(
                "Baseline (idle, 5ms)     : p50={}us   p99={}us",
                base_p50, base_p99
            ),
            format!(
                "Unclamped 4x CPU hogs    : p50={}us   p99={}us",
                unc_p50, unc_p99
            ),
            format!(
                "Deprioritized nice/yield : p50={}us   p99={}us",
                clm_p50, clm_p99
            ),
            format!(
                "Contention reduction     : p50 {:+}us | effect size {:.2} MAD",
                clm_p50 as i64 - unc_p50 as i64,
                effect_size
            ),
        ];
        if m.sched.sched_ext_state == "enabled" {
            lines.push(
                "sched_ext is enabled: nice/yield may be ignored, so this probe does not prove isolation; syszen uses cpuset and freeze there"
                    .to_string(),
            );
        }
        for row in render::panel(
            "syszen bench (ABBA)",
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
    let p = std::path::Path::new(path);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prev_map_excludes_unenriched_processes() {
        let head = ProcEntry {
            pid: 1,
            enriched: true,
            ..Default::default()
        };
        let tail = ProcEntry {
            pid: 2,
            ..Default::default()
        };
        let promoted = ProcEntry {
            read_bytes: 8 * 1_048_576,
            write_bytes: 4 * 1_048_576,
            ctxt_switches: 120,
            enriched: true,
            ..tail.clone()
        };
        let prev = prev_map(&[head.clone(), tail]);
        assert_eq!(rates(&promoted, &prev, 1.0), (0.0, 0.0, 0.0));
        assert_eq!(prev.get(&head.key()), Some(&(0, 0, 0)));
        assert!(!prev.contains_key(&promoted.key()));
    }

    #[test]
    fn io_fallback_interfaces_require_delegated_app_slice() {
        let root =
            std::env::temp_dir().join(format!("syszen-cli-io-fallback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let app_slice = root.join("user.slice/user-1000.slice/user@1000.service/app.slice");
        fs::create_dir_all(&app_slice).unwrap();
        // Files in the cgroup root do not prove that the scopes syszen
        // manages can use the fallback.
        fs::write(root.join("io.max"), "").unwrap();
        fs::write(root.join("io.latency"), "").unwrap();
        fs::write(app_slice.join("io.max"), "").unwrap();
        fs::write(app_slice.join("io.latency"), "").unwrap();
        fs::write(
            app_slice.join("cgroup.subtree_control"),
            "cpuset cpu memory pids",
        )
        .unwrap();
        assert_eq!(io_fallback_interfaces_in(&root, 1000), (false, false));
        fs::write(
            app_slice.join("cgroup.subtree_control"),
            "cpuset cpu io memory pids",
        )
        .unwrap();
        assert_eq!(io_fallback_interfaces_in(&root, 1000), (true, true));
        fs::remove_file(app_slice.join("io.latency")).unwrap();
        assert_eq!(io_fallback_interfaces_in(&root, 1000), (true, false));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn esc_sanitises_control_characters_for_json_lines() {
        assert_eq!(esc("plain"), "plain");
        assert_eq!(esc("a\"b"), "a\\\"b");
        assert_eq!(esc("back\\slash"), "back\\\\slash");
        assert_eq!(esc("new\nline\rtab\there"), "new line tab here");
        // C0 control bytes (below 0x20) are dropped; DEL (0x7f) and
        // everything above stays, matching the documented filter.
        assert_eq!(esc("a\u{1}b\u{7f}c"), "ab\u{7f}c");
        assert_eq!(esc("keep ünïcode ✓"), "keep ünïcode ✓");
    }

    #[test]
    fn meter_bar_clamps_and_rejects_degenerate_inputs() {
        assert_eq!(meter_bar(0, 100, 10), "[----------] 0%");
        assert_eq!(meter_bar(100, 100, 10), "[##########] 100%");
        assert_eq!(meter_bar(50, 100, 10), "[#####-----] 50%");
        // used above total clamps to a full bar, never an over-long one.
        assert_eq!(meter_bar(500, 100, 10), "[##########] 100%");
        assert_eq!(meter_bar(1, 0, 10), "");
        assert_eq!(meter_bar(1, 100, 0), "");
    }

    #[test]
    fn psi_line_reports_absence_and_formats_present_values() {
        let absent = crate::metrics::PsiStats::default();
        assert_eq!(psi_line("cpu", &absent), "cpu: n/a");
        let present = crate::metrics::PsiStats {
            some10: 1.234,
            some60: 5.0,
            full10: 0.5,
            full_total_us: 1234,
            present: true,
            ..Default::default()
        };
        assert_eq!(
            psi_line("mem", &present),
            "mem: some10=1.23 some60=5.00 full10=0.50 full_total=1234us"
        );
    }

    #[test]
    fn doctor_psi_io_warns_at_threshold_and_explains_availability() {
        let mut psi = PsiStats {
            present: true,
            some10: 10.0,
            ..Default::default()
        };
        let (status, detail) = doctor_psi_io(&psi);
        assert_eq!(status.tag(), "WARN");
        assert!(
            detail.contains("some10=10.00") && detail.contains("system-wide"),
            "{detail}"
        );

        psi.some10 = 9.99;
        let (status, detail) = doctor_psi_io(&psi);
        assert_eq!(status.tag(), "OK");
        assert!(detail.contains("available"), "{detail}");

        let (status, detail) = doctor_psi_io(&PsiStats::default());
        assert_eq!(status.tag(), "WARN");
        assert_eq!(detail, "io: n/a");
    }

    #[test]
    fn rates_needs_a_previous_sample_and_positive_dt() {
        let p = crate::procfs::ProcEntry {
            pid: 42,
            comm: "proc".to_string(),
            read_bytes: 100,
            write_bytes: 50,
            ctxt_switches: 10,
            ..Default::default()
        };
        let empty: PrevMap = HashMap::new();
        // No previous sample -> zero rates, not a huge first-interval spike.
        assert_eq!(rates(&p, &empty, 1.0), (0.0, 0.0, 0.0));
        let mut prev: PrevMap = HashMap::new();
        prev.insert(p.key(), (0, 0, 0));
        let (r, w, c) = rates(&p, &prev, 2.0);
        assert!((r - 100.0 / 2.0 / 1_048_576.0).abs() < 1e-12);
        assert!((w - 50.0 / 2.0 / 1_048_576.0).abs() < 1e-12);
        assert!((c - 5.0).abs() < 1e-12);
        // dt == 0 must not divide by zero even with a previous sample.
        assert_eq!(rates(&p, &prev, 0.0), (0.0, 0.0, 0.0));
        // A shrinking counter (process restart) saturates at zero.
        prev.insert(p.key(), (200, 100, 20));
        assert_eq!(rates(&p, &prev, 2.0), (0.0, 0.0, 0.0));
    }

    #[test]
    fn percentile_is_clamped_and_handles_edges() {
        let sorted = [10u64, 20, 30, 40];
        assert_eq!(percentile(&sorted, 0.0), 10);
        assert_eq!(percentile(&sorted, 50.0), 20);
        assert_eq!(percentile(&sorted, 100.0), 40);
        assert_eq!(percentile(&sorted, 250.0), 40);
        assert_eq!(percentile(&[], 50.0), 0);
        assert_eq!(percentile(&[7u64], 99.9), 7);
    }

    #[test]
    fn mad_has_a_floor_and_matches_the_definition() {
        assert_eq!(mad(&[], 10), 1.0);
        let sorted = [10u64, 10, 10, 16];
        // deviations 0,0,0,6 -> median deviation 0 -> floored to 1.0
        assert_eq!(mad(&sorted, 10), 1.0);
        let spread = [0u64, 10, 20, 30, 40];
        // deviations 10,0,10,20,30 -> sorted 0,10,10,20,30 -> middle 10
        assert_eq!(mad(&spread, 10), 10.0);
    }

    #[test]
    fn incident_parser_reads_all_documented_fields_and_rejects_garbage() {
        assert!(parse_incident_line("").is_none());
        assert!(parse_incident_line("not json").is_none());
        let line = r#"{"ts":1700000000,"mode":"gaming","reason":"stutter","psi_mem_full_total_us":11,"psi_io_full_total_us":22,"mem_avail_kb":33,"zram_used_kb":44,"swap_disk_kb":55,"refault_anon":66,"gpu_busy":80,"gpu_vram_mb":512,"procs":[{"pid":7,"comm":"game","rss_kb":900000},{"pid":0,"comm":"skip-zero","rss_kb":1},{"pid":-3,"comm":"skip-negative","rss_kb":1}]}"#;
        let inc = parse_incident_line(line).unwrap();
        assert_eq!(inc.ts, 1700000000);
        assert_eq!(inc.mode, "gaming");
        assert_eq!(inc.reason, "stutter");
        assert_eq!(inc.mem_full_us, 11);
        assert_eq!(inc.io_full_us, 22);
        assert_eq!(inc.mem_avail_kb, 33);
        assert_eq!(inc.zram_used_kb, 44);
        assert_eq!(inc.swap_disk_kb, 55);
        assert_eq!(inc.refault_anon, 66);
        assert_eq!(inc.gpu_busy, 80);
        assert_eq!(inc.gpu_vram_mb, 512);
        assert_eq!(inc.top_procs, vec![(7, "game".to_string(), 900_000)]);
        // Legacy line without a reason falls back to legacy_<mode>.
        let legacy = r#"{"ts":1,"mode":"desktop"}"#;
        let inc = parse_incident_line(legacy).unwrap();
        assert_eq!(inc.reason, "legacy_desktop");
        // A missing ts makes the whole line unusable.
        assert!(parse_incident_line(r#"{"mode":"gaming"}"#).is_none());
        // Legacy zram byte field is converted to KiB.
        let old = parse_incident_line(r#"{"ts":2,"zram_mem_used_bytes":2048}"#).unwrap();
        assert_eq!(old.zram_used_kb, 2);
    }

    fn sample_net() -> NetInfo {
        NetInfo {
            present: true,
            interface: "enp9s0".to_string(),
            ifindex: 2,
            driver: "r8169".to_string(),
            operstate: "up".to_string(),
            carrier: true,
            speed_mbps: 1000,
            mtu: 1500,
            duplex: "full".to_string(),
            wireless: false,
            gateway: "192.168.0.1".to_string(),
            dns_servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            rx_bytes: 10,
            tx_bytes: 20,
            rx_packets: 1,
            tx_packets: 2,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            carrier_changes: 1,
            rx_queues: 1,
            tx_queues: 1,
            rps_cpus: "00".to_string(),
            xps_cpus: "00".to_string(),
            irq: 96,
            irq_affinity: "0-15".to_string(),
            softnet_processed: 5,
            softnet_dropped: 0,
            softnet_time_squeezed: 0,
            tcp_out_segs: 1_000_000,
            tcp_retrans_segs: 2_500,
            tcp_timeouts: 3,
            tcp_lost_retransmit: 4,
            udp_in_errors: 0,
            udp_rcvbuf_errors: 0,
            congestion_control: "bbr".to_string(),
            default_qdisc: "fq".to_string(),
            ecn: Some(2),
        }
    }

    fn sample_guard() -> NetSnapshot {
        NetSnapshot {
            enabled: true,
            connected: true,
            applied: true,
            degraded: false,
            interface: "enp9s0".to_string(),
            priority: true,
            wifi_latency: false,
            rps_mask: "00ff".to_string(),
            bufferbloat_guard: false,
            scopes: 2,
            calls_ok: 7,
            calls_err: 1,
            last_error: "none".to_string(),
        }
    }

    #[test]
    fn net_json_is_a_flat_object_with_null_ecn_and_no_guard() {
        let cfg = Config::default();
        let mut info = sample_net();
        info.ecn = None;
        let json = net_json(&info, &cfg, None, true);
        assert!(json.starts_with('{') && json.ends_with('}'));
        // No guard snapshot must not invent applied/connected state.
        assert!(json.contains("\"connected\":false"));
        assert!(json.contains("\"applied\":false"));
        assert!(json.contains("\"degraded\":false"));
        assert!(json.contains("\"guard_interface\":\"\""));
        assert!(json.contains("\"rps_mask\":\"0\""));
        assert!(json.contains("\"bulk_scopes\":0"));
        assert!(json.contains("\"calls_ok\":0"));
        // Absent ECN stays null instead of a fake zero.
        assert!(json.contains("\"ecn\":null"));
        assert!(json.contains("\"dns_servers\":[\"1.1.1.1\",\"8.8.8.8\"]"));
        // No NaN/inf can leak into a document parsed by the cockpit.
        assert!(!json.contains("NaN") && !json.contains("inf"));
    }

    #[test]
    fn net_json_reports_the_live_guard_and_escapes_hostile_strings() {
        let cfg = Config {
            enable_network_guard: true,
            net_priority: true,
            net_wifi_latency: true,
            net_rps_steering: true,
            net_bufferbloat_guard: true,
            net_up_mbps: 100,
            net_down_mbps: 200,
            ..Config::default()
        };
        let mut info = sample_net();
        info.interface = "enp9s0\"injected".to_string();
        let guard = sample_guard();
        let json = net_json(&info, &cfg, Some(&guard), false);
        assert!(json.contains("\"connected\":true"));
        assert!(json.contains("\"applied\":true"));
        assert!(json.contains("\"guard_interface\":\"enp9s0\""));
        assert!(json.contains("\"applied_priority\":true"));
        assert!(json.contains("\"rps_mask\":\"00ff\""));
        assert!(json.contains("\"bulk_scopes\":2"));
        assert!(json.contains("\"calls_ok\":7"));
        assert!(json.contains("\"calls_err\":1"));
        assert!(json.contains("\"snapshot_fresh\":false"));
        assert!(json.contains("\"enabled\":true"));
        assert!(json.contains("\"bufferbloat_guard\":true"));
        // A quote inside a kernel-supplied name must be escaped, never break the object.
        assert!(json.contains("enp9s0\\\"injected"));
    }

    #[test]
    fn net_line_is_readable_and_says_unavailable_without_an_interface() {
        let mut info = sample_net();
        let line = net_line(&info);
        assert!(line.starts_with("Net: enp9s0 up 1000Mbps mtu=1500 driver=r8169"));
        assert!(line.contains("queues=rx1/tx1"));
        assert!(line.contains("rps=00"));
        assert!(line.contains("cc=bbr"));
        assert!(line.contains("qdisc=fq"));
        assert!(line.contains("diagnoses=single_rx_queue_without_rps"));
        // An emptied RPS mask must not produce a false single-queue diagnosis.
        info.rps_cpus = String::new();
        let empty_rps = net_line(&info);
        // An absent mask degrades to a dash, never an empty slot, and must
        // not be mistaken for a single-queue host without RPS.
        assert!(empty_rps.contains("rps=-"));
        assert!(!empty_rps.contains("single_rx_queue_without_rps"));
        info.present = false;
        assert_eq!(
            net_line(&info),
            "Net: unavailable (no default interface)".to_string()
        );
    }

    #[test]
    fn byte_and_float_formatters_stay_honest_about_absence() {
        assert_eq!(opt_f(None), "-");
        assert_eq!(opt_f(Some(1.25)), "1.2");
        assert_eq!(gib_kb(1_048_576), 1.0);
        assert_eq!(gib_kb(0), 0.0);
        assert_eq!(gib_kb(524_288), 0.5);
    }

    #[test]
    fn cgroup_byte_reader_accepts_max_and_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!("syszen-cli-cgroup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let max = dir.join("max");
        fs::write(&max, "max\n").unwrap();
        assert_eq!(read_cgroup_bytes(&max), Some(u64::MAX));
        let sized = dir.join("sized");
        fs::write(&sized, " 4096 \n").unwrap();
        assert_eq!(read_cgroup_bytes(&sized), Some(4096));
        let junk = dir.join("junk");
        fs::write(&junk, "not a number").unwrap();
        assert_eq!(read_cgroup_bytes(&junk), None);
        assert_eq!(read_cgroup_bytes(&dir.join("missing")), None);
        let _ = fs::remove_dir_all(&dir);
    }
}
