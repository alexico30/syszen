use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn os_pid() -> i32 {
    std::process::id() as i32
}

fn os_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(target_os = "linux")]
fn os_monotonic_ms() -> u64 {
    crate::sys::now_monotonic_ms()
}

#[cfg(not(target_os = "linux"))]
fn os_monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZramSnapshot {
    pub present: bool,
    pub orig_kb: u64,
    pub compr_kb: u64,
    pub mem_used_kb: u64,
    pub ratio_x1000: u64,
    pub huge_pages: u64,
    pub huge_pages_since: u64,
    pub comp_alg: String,
    pub recomp_alg: String,
    pub recompressed_saved_kb_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefaultSnapshot {
    pub total_anon: u64,
    pub per_gib_advised_x1000: u64,
    pub calibrated_factor_x1000: u64,
    pub health: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisedSnapshot {
    pub cold_bytes_total: u64,
    pub pageout_bytes_total: u64,
    pub cold_bytes_5m: u64,
    pub pageout_bytes_5m: u64,
    pub est_net_saved_kb_5m: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSnapshot {
    pub unit: String,
    pub kind: String,
    pub memory_current_kb: u64,
    pub memory_low_kb: u64,
    pub memory_high_kb: u64,
    pub cpu_weight: u32,
    pub uclamp_min_x1000: u32,
    pub io_weight: u32,
    pub boosted: bool,
    pub clamped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSnapshot {
    pub connected: bool,
    pub hw_boost: bool,
    pub pp_profile: String,
    pub watermark_scale_factor: u32,
    pub dma_latency_us: i32,
    pub calls_ok: u64,
    pub calls_err: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThermalSnapshot {
    pub gpu_edge_c_x10: i32,
    pub gpu_junc_c_x10: i32,
    pub cpu_temp_c_x10: i32,
    pub throttled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastActionSnapshot {
    pub ts_mono_ms: u64,
    pub kind: String,
    pub target: String,
    pub bytes: u64,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetSnapshot {
    pub enabled: bool,
    pub connected: bool,
    pub applied: bool,
    pub degraded: bool,
    pub interface: String,
    pub priority: bool,
    pub wifi_latency: bool,
    pub rps_mask: String,
    pub bufferbloat_guard: bool,
    pub scopes: usize,
    pub calls_ok: u64,
    pub calls_err: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    pub v: u32,
    pub seq: u64,
    pub pid: i32,
    pub ts_mono_ms: u64,
    pub ts_wall_s: u64,
    pub mode: String,
    pub mode_since_mono_ms: u64,
    pub tick_ms: u64,
    pub psi_mem_some_avg10_x1000: u64,
    pub psi_mem_full_avg10_x1000: u64,
    pub psi_mem_full_stall_ms_s: u64,
    pub psi_cpu_some_avg10_x1000: u64,
    pub psi_io_some_avg10_x1000: u64,
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub swap_disk_used_kb: u64,
    pub zram: ZramSnapshot,
    pub refault: RefaultSnapshot,
    pub advised: AdvisedSnapshot,
    pub helper: HelperSnapshot,
    pub thermal: ThermalSnapshot,
    pub net: NetSnapshot,
    pub learned_profiles: usize,
    pub scopes: Vec<ScopeSnapshot>,
    pub last_action: Option<LastActionSnapshot>,
}

impl Default for StateSnapshot {
    fn default() -> Self {
        Self {
            v: 1,
            seq: 0,
            pid: os_pid(),
            ts_mono_ms: os_monotonic_ms(),
            ts_wall_s: os_unix_secs(),
            mode: "desktop".to_string(),
            mode_since_mono_ms: 0,
            tick_ms: 15_000,
            psi_mem_some_avg10_x1000: 0,
            psi_mem_full_avg10_x1000: 0,
            psi_mem_full_stall_ms_s: 0,
            psi_cpu_some_avg10_x1000: 0,
            psi_io_some_avg10_x1000: 0,
            mem_total_kb: 0,
            mem_available_kb: 0,
            swap_disk_used_kb: 0,
            zram: ZramSnapshot {
                present: false,
                orig_kb: 0,
                compr_kb: 0,
                mem_used_kb: 0,
                ratio_x1000: 1000,
                huge_pages: 0,
                huge_pages_since: 0,
                comp_alg: String::new(),
                recomp_alg: String::new(),
                recompressed_saved_kb_total: 0,
            },
            refault: RefaultSnapshot {
                total_anon: 0,
                per_gib_advised_x1000: 0,
                calibrated_factor_x1000: 1000,
                health: "good".to_string(),
            },
            advised: AdvisedSnapshot {
                cold_bytes_total: 0,
                pageout_bytes_total: 0,
                cold_bytes_5m: 0,
                pageout_bytes_5m: 0,
                est_net_saved_kb_5m: 0,
            },
            helper: HelperSnapshot {
                connected: false,
                hw_boost: false,
                pp_profile: String::new(),
                watermark_scale_factor: 0,
                dma_latency_us: -1,
                calls_ok: 0,
                calls_err: 0,
                last_error: String::new(),
            },
            thermal: ThermalSnapshot {
                gpu_edge_c_x10: 0,
                gpu_junc_c_x10: 0,
                cpu_temp_c_x10: 0,
                throttled: false,
            },
            net: NetSnapshot {
                enabled: false,
                connected: false,
                applied: false,
                degraded: false,
                interface: String::new(),
                priority: false,
                wifi_latency: false,
                rps_mask: "0".to_string(),
                bufferbloat_guard: false,
                scopes: 0,
                calls_ok: 0,
                calls_err: 0,
                last_error: String::new(),
            },
            learned_profiles: 0,
            scopes: Vec::new(),
            last_action: None,
        }
    }
}

pub fn state_path() -> PathBuf {
    if let Some(dir) = crate::config::env_dir("XDG_RUNTIME_DIR") {
        return dir.join("syszen-state.json");
    }
    #[cfg(target_os = "linux")]
    {
        let uid = crate::sys::current_uid();
        let run_dir = PathBuf::from(format!("/run/user/{uid}"));
        if run_dir.is_dir() {
            return run_dir.join("syszen-state.json");
        }
        std::env::temp_dir().join(format!("syszen-{uid}-state.json"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(local) = crate::config::env_dir("LOCALAPPDATA") {
            return local.join("syszen").join("syszen-state.json");
        }
        std::env::temp_dir().join("syszen-state.json")
    }
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

impl StateSnapshot {
    pub fn is_stale(&self, now_mono_ms: u64) -> bool {
        let age = now_mono_ms.saturating_sub(self.ts_mono_ms);
        let budget = self.tick_ms.saturating_mul(5) / 2 + 2_500;
        age > budget.max(5_000)
    }

    pub fn to_json(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(2048);
        let _ = write!(
            out,
            concat!(
                "{{\"v\":{},\"seq\":{},\"pid\":{},\"ts_mono_ms\":{},\"ts_wall_s\":{},",
                "\"mode\":\"{}\",\"mode_since_mono_ms\":{},\"tick_ms\":{},",
                "\"psi_mem_some_avg10_x1000\":{},\"psi_mem_full_avg10_x1000\":{},",
                "\"psi_mem_full_stall_ms_s\":{},\"psi_cpu_some_avg10_x1000\":{},\"psi_io_some_avg10_x1000\":{},",
                "\"mem_total_kb\":{},\"mem_available_kb\":{},\"swap_disk_used_kb\":{},",
                "\"learned_profiles\":{},",
                "\"zram\":{{\"present\":{},\"orig_kb\":{},\"compr_kb\":{},\"mem_used_kb\":{},",
                "\"ratio_x1000\":{},\"huge_pages\":{},\"huge_pages_since\":{},",
                "\"comp_alg\":\"{}\",\"recomp_alg\":\"{}\",\"recompressed_saved_kb_total\":{}}},",
                "\"refault\":{{\"total_anon\":{},\"per_gib_advised_x1000\":{},\"calibrated_factor_x1000\":{},\"health\":\"{}\"}},",
                "\"advised\":{{\"cold_bytes_total\":{},\"pageout_bytes_total\":{},\"cold_bytes_5m\":{},\"pageout_bytes_5m\":{},\"est_net_saved_kb_5m\":{}}},",
                "\"helper\":{{\"connected\":{},\"hw_boost\":{},\"pp_profile\":\"{}\",\"watermark_scale_factor\":{},\"dma_latency_us\":{},\"calls_ok\":{},\"calls_err\":{},\"last_error\":\"{}\"}},",
                "\"thermal\":{{\"gpu_edge_c_x10\":{},\"gpu_junc_c_x10\":{},\"cpu_temp_c_x10\":{},\"throttled\":{}}},",
                "\"net\":{{\"enabled\":{},\"connected\":{},\"applied\":{},\"degraded\":{},\"interface\":\"{}\",\"priority\":{},\"wifi_latency\":{},\"rps_mask\":\"{}\",\"bufferbloat_guard\":{},\"bulk_scopes\":{},\"calls_ok\":{},\"calls_err\":{},\"last_error\":\"{}\"}},",
            ),
            self.v,
            self.seq,
            self.pid,
            self.ts_mono_ms,
            self.ts_wall_s,
            json_esc(&self.mode),
            self.mode_since_mono_ms,
            self.tick_ms,
            self.psi_mem_some_avg10_x1000,
            self.psi_mem_full_avg10_x1000,
            self.psi_mem_full_stall_ms_s,
            self.psi_cpu_some_avg10_x1000,
            self.psi_io_some_avg10_x1000,
            self.mem_total_kb,
            self.mem_available_kb,
            self.swap_disk_used_kb,
            self.learned_profiles,
            self.zram.present,
            self.zram.orig_kb,
            self.zram.compr_kb,
            self.zram.mem_used_kb,
            self.zram.ratio_x1000,
            self.zram.huge_pages,
            self.zram.huge_pages_since,
            json_esc(&self.zram.comp_alg),
            json_esc(&self.zram.recomp_alg),
            self.zram.recompressed_saved_kb_total,
            self.refault.total_anon,
            self.refault.per_gib_advised_x1000,
            self.refault.calibrated_factor_x1000,
            json_esc(&self.refault.health),
            self.advised.cold_bytes_total,
            self.advised.pageout_bytes_total,
            self.advised.cold_bytes_5m,
            self.advised.pageout_bytes_5m,
            self.advised.est_net_saved_kb_5m,
            self.helper.connected,
            self.helper.hw_boost,
            json_esc(&self.helper.pp_profile),
            self.helper.watermark_scale_factor,
            self.helper.dma_latency_us,
            self.helper.calls_ok,
            self.helper.calls_err,
            json_esc(&self.helper.last_error),
            self.thermal.gpu_edge_c_x10,
            self.thermal.gpu_junc_c_x10,
            self.thermal.cpu_temp_c_x10,
            self.thermal.throttled,
            self.net.enabled,
            self.net.connected,
            self.net.applied,
            self.net.degraded,
            json_esc(&self.net.interface),
            self.net.priority,
            self.net.wifi_latency,
            json_esc(&self.net.rps_mask),
            self.net.bufferbloat_guard,
            self.net.scopes,
            self.net.calls_ok,
            self.net.calls_err,
            json_esc(&self.net.last_error),
        );
        if let Some(ref la) = self.last_action {
            let _ = write!(
                out,
                "\"last_action\":{{\"ts_mono_ms\":{},\"kind\":\"{}\",\"target\":\"{}\",\"bytes\":{},\"result\":\"{}\"}},",
                la.ts_mono_ms,
                json_esc(&la.kind),
                json_esc(&la.target),
                la.bytes,
                json_esc(&la.result),
            );
        } else {
            out.push_str("\"last_action\":null,");
        }
        out.push_str("\"scopes\":[");
        for (idx, sc) in self.scopes.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"unit\":\"{}\",\"kind\":\"{}\",\"memory_current_kb\":{},\"memory_low_kb\":{},\"memory_high_kb\":{},\"cpu_weight\":{},\"uclamp_min_x1000\":{},\"io_weight\":{},\"boosted\":{},\"clamped\":{}}}",
                json_esc(&sc.unit),
                json_esc(&sc.kind),
                sc.memory_current_kb,
                sc.memory_low_kb,
                sc.memory_high_kb,
                sc.cpu_weight,
                sc.uclamp_min_x1000,
                sc.io_weight,
                sc.boosted,
                sc.clamped,
            );
        }
        out.push_str("]}\n");
        out
    }

    pub fn write_atomic(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_file_name(format!(
            "{}.tmp.{}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("state"),
            os_pid()
        ));
        let payload = self.to_json();
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut file = opts.open(&tmp)?;
            file.write_all(payload.as_bytes())?;
        }
        fs::rename(&tmp, path)
    }

    pub fn read_from(path: &Path) -> Option<Self> {
        let text = fs::read_to_string(path).ok()?;
        Self::from_json(&text)
    }

    pub fn from_json(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return None;
        }
        let v = find_u64(trimmed, "v")? as u32;
        if v == 0 {
            return None;
        }
        let mut s = StateSnapshot {
            v,
            ..StateSnapshot::default()
        };
        if let Some(x) = find_u64(trimmed, "seq") {
            s.seq = x;
        }
        if let Some(x) = find_i64(trimmed, "pid") {
            s.pid = x as i32;
        }
        if let Some(x) = find_u64(trimmed, "ts_mono_ms") {
            s.ts_mono_ms = x;
        }
        if let Some(x) = find_u64(trimmed, "ts_wall_s") {
            s.ts_wall_s = x;
        }
        if let Some(x) = find_str(trimmed, "mode") {
            s.mode = x;
        }
        if let Some(x) = find_u64(trimmed, "mode_since_mono_ms") {
            s.mode_since_mono_ms = x;
        }
        if let Some(x) = find_u64(trimmed, "tick_ms") {
            s.tick_ms = x;
        }
        if let Some(x) = find_u64(trimmed, "psi_mem_some_avg10_x1000") {
            s.psi_mem_some_avg10_x1000 = x;
        }
        if let Some(x) = find_u64(trimmed, "psi_mem_full_avg10_x1000") {
            s.psi_mem_full_avg10_x1000 = x;
        }
        if let Some(x) = find_u64(trimmed, "psi_mem_full_stall_ms_s") {
            s.psi_mem_full_stall_ms_s = x;
        }
        if let Some(x) = find_u64(trimmed, "psi_cpu_some_avg10_x1000") {
            s.psi_cpu_some_avg10_x1000 = x;
        }
        if let Some(x) = find_u64(trimmed, "psi_io_some_avg10_x1000") {
            s.psi_io_some_avg10_x1000 = x;
        }
        if let Some(x) = find_u64(trimmed, "mem_total_kb") {
            s.mem_total_kb = x;
        }
        if let Some(x) = find_u64(trimmed, "mem_available_kb") {
            s.mem_available_kb = x;
        }
        if let Some(x) = find_u64(trimmed, "swap_disk_used_kb") {
            s.swap_disk_used_kb = x;
        }
        if let Some(x) = find_u64(trimmed, "learned_profiles") {
            s.learned_profiles = x as usize;
        }

        if let Some(obj) = find_object(trimmed, "zram") {
            if let Some(b) = find_bool(obj, "present") {
                s.zram.present = b;
            }
            if let Some(x) = find_u64(obj, "orig_kb") {
                s.zram.orig_kb = x;
            }
            if let Some(x) = find_u64(obj, "compr_kb") {
                s.zram.compr_kb = x;
            }
            if let Some(x) = find_u64(obj, "mem_used_kb") {
                s.zram.mem_used_kb = x;
            }
            if let Some(x) = find_u64(obj, "ratio_x1000") {
                s.zram.ratio_x1000 = x;
            }
            if let Some(x) = find_u64(obj, "huge_pages") {
                s.zram.huge_pages = x;
            }
            if let Some(x) = find_u64(obj, "huge_pages_since") {
                s.zram.huge_pages_since = x;
            }
            if let Some(x) = find_str(obj, "comp_alg") {
                s.zram.comp_alg = x;
            }
            if let Some(x) = find_str(obj, "recomp_alg") {
                s.zram.recomp_alg = x;
            }
            if let Some(x) = find_u64(obj, "recompressed_saved_kb_total") {
                s.zram.recompressed_saved_kb_total = x;
            }
        }
        if let Some(obj) = find_object(trimmed, "refault") {
            if let Some(x) = find_u64(obj, "total_anon") {
                s.refault.total_anon = x;
            }
            if let Some(x) = find_u64(obj, "per_gib_advised_x1000") {
                s.refault.per_gib_advised_x1000 = x;
            }
            if let Some(x) = find_u64(obj, "calibrated_factor_x1000") {
                s.refault.calibrated_factor_x1000 = x;
            }
            if let Some(x) = find_str(obj, "health") {
                s.refault.health = x;
            }
        }
        if let Some(obj) = find_object(trimmed, "advised") {
            if let Some(x) = find_u64(obj, "cold_bytes_total") {
                s.advised.cold_bytes_total = x;
            }
            if let Some(x) = find_u64(obj, "pageout_bytes_total") {
                s.advised.pageout_bytes_total = x;
            }
            if let Some(x) = find_u64(obj, "cold_bytes_5m") {
                s.advised.cold_bytes_5m = x;
            }
            if let Some(x) = find_u64(obj, "pageout_bytes_5m") {
                s.advised.pageout_bytes_5m = x;
            }
            if let Some(x) = find_i64(obj, "est_net_saved_kb_5m") {
                s.advised.est_net_saved_kb_5m = x;
            }
        }
        if let Some(obj) = find_object(trimmed, "helper") {
            if let Some(b) = find_bool(obj, "connected") {
                s.helper.connected = b;
            }
            if let Some(b) = find_bool(obj, "hw_boost") {
                s.helper.hw_boost = b;
            }
            if let Some(x) = find_str(obj, "pp_profile") {
                s.helper.pp_profile = x;
            }
            if let Some(x) = find_u64(obj, "watermark_scale_factor") {
                s.helper.watermark_scale_factor = x as u32;
            }
            if let Some(x) = find_i64(obj, "dma_latency_us") {
                s.helper.dma_latency_us = x as i32;
            }
            if let Some(x) = find_u64(obj, "calls_ok") {
                s.helper.calls_ok = x;
            }
            if let Some(x) = find_u64(obj, "calls_err") {
                s.helper.calls_err = x;
            }
            if let Some(x) = find_str(obj, "last_error") {
                s.helper.last_error = x;
            }
        }
        if let Some(obj) = find_object(trimmed, "thermal") {
            if let Some(x) = find_i64(obj, "gpu_edge_c_x10") {
                s.thermal.gpu_edge_c_x10 = x as i32;
            }
            if let Some(x) = find_i64(obj, "gpu_junc_c_x10") {
                s.thermal.gpu_junc_c_x10 = x as i32;
            }
            if let Some(x) = find_i64(obj, "cpu_temp_c_x10") {
                s.thermal.cpu_temp_c_x10 = x as i32;
            }
            if let Some(b) = find_bool(obj, "throttled") {
                s.thermal.throttled = b;
            }
        }
        if let Some(obj) = find_object(trimmed, "net") {
            if let Some(b) = find_bool(obj, "enabled") {
                s.net.enabled = b;
            }
            if let Some(b) = find_bool(obj, "connected") {
                s.net.connected = b;
            }
            if let Some(b) = find_bool(obj, "applied") {
                s.net.applied = b;
            }
            if let Some(b) = find_bool(obj, "degraded") {
                s.net.degraded = b;
            }
            if let Some(x) = find_str(obj, "interface") {
                s.net.interface = x;
            }
            if let Some(b) = find_bool(obj, "priority") {
                s.net.priority = b;
            }
            if let Some(b) = find_bool(obj, "wifi_latency") {
                s.net.wifi_latency = b;
            }
            if let Some(x) = find_str(obj, "rps_mask") {
                s.net.rps_mask = x;
            }
            if let Some(b) = find_bool(obj, "bufferbloat_guard") {
                s.net.bufferbloat_guard = b;
            }
            if let Some(x) = find_u64(obj, "bulk_scopes") {
                s.net.scopes = x as usize;
            }
            if let Some(x) = find_u64(obj, "calls_ok") {
                s.net.calls_ok = x;
            }
            if let Some(x) = find_u64(obj, "calls_err") {
                s.net.calls_err = x;
            }
            if let Some(x) = find_str(obj, "last_error") {
                s.net.last_error = x;
            }
        }
        if let Some(obj) = find_object(trimmed, "last_action") {
            s.last_action = Some(LastActionSnapshot {
                ts_mono_ms: find_u64(obj, "ts_mono_ms").unwrap_or(0),
                kind: find_str(obj, "kind").unwrap_or_default(),
                target: find_str(obj, "target").unwrap_or_default(),
                bytes: find_u64(obj, "bytes").unwrap_or(0),
                result: find_str(obj, "result").unwrap_or_default(),
            });
        }
        if let Some(arr) = find_array(trimmed, "scopes") {
            for item in split_objects(arr) {
                if let Some(unit) = find_str(item, "unit") {
                    s.scopes.push(ScopeSnapshot {
                        unit,
                        kind: find_str(item, "kind").unwrap_or_else(|| "background".to_string()),
                        memory_current_kb: find_u64(item, "memory_current_kb").unwrap_or(0),
                        memory_low_kb: find_u64(item, "memory_low_kb").unwrap_or(0),
                        memory_high_kb: find_u64(item, "memory_high_kb").unwrap_or(u64::MAX),
                        cpu_weight: find_u64(item, "cpu_weight").unwrap_or(100) as u32,
                        uclamp_min_x1000: find_u64(item, "uclamp_min_x1000").unwrap_or(0) as u32,
                        io_weight: find_u64(item, "io_weight").unwrap_or(100) as u32,
                        boosted: find_bool(item, "boosted").unwrap_or(false),
                        clamped: find_bool(item, "clamped").unwrap_or(false),
                    });
                }
            }
        }
        Some(s)
    }
}

fn find_key_value_slice<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    let bytes = json.as_bytes();
    while let Some(rel) = json[search_from..].find(&needle) {
        let pos = search_from + rel + needle.len();
        let rest = json[pos..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            // Ensure needle wasn't preceded by backslash
            let abs_quote = search_from + rel;
            if abs_quote == 0 || bytes[abs_quote - 1] != b'\\' {
                return Some(after_colon.trim_start());
            }
        }
        search_from = pos;
    }
    None
}

pub fn find_u64(json: &str, key: &str) -> Option<u64> {
    let rest = find_key_value_slice(json, key)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

pub fn find_i64(json: &str, key: &str) -> Option<i64> {
    let rest = find_key_value_slice(json, key)?;
    let mut s = String::new();
    for (idx, c) in rest.chars().enumerate() {
        if (idx == 0 && c == '-') || c.is_ascii_digit() {
            s.push(c);
        } else {
            break;
        }
    }
    if s.is_empty() || s == "-" {
        return None;
    }
    s.parse().ok()
}

pub fn find_f64(json: &str, key: &str) -> Option<f64> {
    let rest = find_key_value_slice(json, key)?;
    let mut s = String::new();
    let mut seen_dot = false;
    for (idx, c) in rest.chars().enumerate() {
        if (idx == 0 && c == '-') || c.is_ascii_digit() {
            s.push(c);
        } else if c == '.' && !seen_dot {
            seen_dot = true;
            s.push(c);
        } else {
            break;
        }
    }
    if s.is_empty() || s == "-" || s == "." {
        return None;
    }
    s.parse::<f64>().ok().filter(|v| v.is_finite())
}

pub fn parse_shares_7(json: &str) -> Option<[f64; 7]> {
    let arr = find_array(json, "shares")?;
    let inner = arr.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut out = [0.0; 7];
    let mut count = 0usize;
    for tok in inner.split(',') {
        if count >= 7 {
            break;
        }
        let trimmed = tok.trim();
        let val = trimmed.parse::<f64>().ok().filter(|v| v.is_finite())?;
        out[count] = val.clamp(0.0, 1.0);
        count += 1;
    }
    if count == 7 {
        Some(out)
    } else {
        None
    }
}

pub fn find_bool(json: &str, key: &str) -> Option<bool> {
    let rest = find_key_value_slice(json, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub fn find_str(json: &str, key: &str) -> Option<String> {
    let rest = find_key_value_slice(json, key)?;
    let after_quote = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after_quote.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => return None,
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn find_delimited<'a>(json: &'a str, key: &str, open: char, close: char) -> Option<&'a str> {
    let rest = find_key_value_slice(json, key)?;
    if !rest.starts_with(open) {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, c) in rest.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            in_str = true;
        } else if c == open {
            depth += 1;
        } else if c == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(&rest[..=idx]);
            }
        }
    }
    None
}

pub fn find_object<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    find_delimited(json, key, '{', '}')
}

pub fn find_array<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    find_delimited(json, key, '[', ']')
}

pub fn split_objects(array_slice: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start: Option<usize> = None;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, c) in array_slice.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth += 1;
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        items.push(&array_slice[s..=idx]);
                    }
                }
            }
            _ => {}
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_snapshot_json() {
        let mut s = StateSnapshot {
            seq: 42,
            mode: "gaming".to_string(),
            mem_total_kb: 15_445_000,
            mem_available_kb: 8_100_000,
            ..StateSnapshot::default()
        };
        s.zram.present = true;
        s.zram.comp_alg = "lzo-rle".to_string();
        s.zram.recomp_alg = "zstd".to_string();
        s.zram.ratio_x1000 = 2850;
        s.advised.est_net_saved_kb_5m = -12_340;
        s.helper.connected = true;
        s.helper.hw_boost = true;
        s.helper.pp_profile = "3D_FULL_SCREEN".to_string();
        s.helper.dma_latency_us = 18;
        s.net.enabled = true;
        s.net.connected = true;
        s.net.applied = true;
        s.net.interface = "enp9s0".to_string();
        s.net.priority = true;
        s.net.rps_mask = "f0".to_string();
        s.net.scopes = 3;
        s.last_action = Some(LastActionSnapshot {
            ts_mono_ms: 9999,
            kind: "madv_cold".to_string(),
            target: "pid:1234 \"chrome\"".to_string(),
            bytes: 67_108_864,
            result: "ok".to_string(),
        });
        s.scopes.push(ScopeSnapshot {
            unit: "steam_app_12345.scope".to_string(),
            kind: "game".to_string(),
            memory_current_kb: 4_200_000,
            memory_low_kb: 980_000,
            memory_high_kb: u64::MAX,
            cpu_weight: 600,
            uclamp_min_x1000: 25_000,
            io_weight: 500,
            boosted: true,
            clamped: false,
        });

        let json = s.to_json();
        let parsed = StateSnapshot::from_json(&json).expect("valid json");
        assert_eq!(parsed.seq, 42);
        assert_eq!(parsed.mode, "gaming");
        assert_eq!(parsed.zram.ratio_x1000, 2850);
        assert_eq!(parsed.advised.est_net_saved_kb_5m, -12_340);
        assert_eq!(parsed.helper.pp_profile, "3D_FULL_SCREEN");
        assert!(parsed.net.enabled && parsed.net.connected && parsed.net.applied);
        assert_eq!(parsed.net.interface, "enp9s0");
        assert_eq!(parsed.net.rps_mask, "f0");
        assert_eq!(parsed.net.scopes, 3);
        assert_eq!(
            parsed.last_action.as_ref().unwrap().target,
            "pid:1234 \"chrome\""
        );
        assert_eq!(parsed.scopes.len(), 1);
        assert_eq!(parsed.scopes[0].unit, "steam_app_12345.scope");
        assert!(parsed.scopes[0].boosted);
    }

    #[test]
    fn staleness_check() {
        let s = StateSnapshot {
            ts_mono_ms: 10_000,
            tick_ms: 1_000,
            ..StateSnapshot::default()
        };
        assert!(!s.is_stale(14_000));
        assert!(s.is_stale(16_000));
    }

    #[test]
    fn snapshot_roundtrips_through_a_real_file_atomically() {
        let dir = std::env::temp_dir().join(format!("syszen-state-write-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested/state.json");
        let s = StateSnapshot {
            seq: 7,
            mode: "build".to_string(),
            mem_available_kb: 5_000_000,
            ..StateSnapshot::default()
        };
        s.write_atomic(&path).expect("state written");
        // No temporary sibling survives a successful write.
        let names: Vec<String> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["state.json".to_string()]);
        let back = StateSnapshot::read_from(&path).expect("state read");
        assert_eq!(back.seq, 7);
        assert_eq!(back.mode, "build");
        assert_eq!(back.mem_available_kb, 5_000_000);
        // A second write truncates rather than appending.
        let mut s2 = back;
        s2.seq = 8;
        s2.write_atomic(&path).unwrap();
        assert_eq!(StateSnapshot::read_from(&path).unwrap().seq, 8);
        let _ = fs::remove_dir_all(&dir);
        assert!(StateSnapshot::read_from(&path).is_none());
    }

    #[test]
    fn from_json_refuses_non_objects_and_unversioned_documents() {
        assert!(StateSnapshot::from_json("").is_none());
        assert!(StateSnapshot::from_json("[]").is_none());
        assert!(StateSnapshot::from_json("{\"v\":0}").is_none());
        assert!(StateSnapshot::from_json("{\"seq\":5}").is_none());
        // A document without any optional fields is still a valid v=1 state.
        let minimal = StateSnapshot::from_json("{\"v\":1}").expect("minimal state");
        assert_eq!(minimal.v, 1);
        assert_eq!(minimal.seq, 0);
    }

    #[test]
    fn numeric_scalar_parsers_reject_garbage_and_non_finite_values() {
        let doc = r#"{"a":42,"neg":-17,"cost":12.75,"bad":"x","nan":NaN,"dash":-}"#;
        assert_eq!(find_u64(doc, "a"), Some(42));
        assert_eq!(find_u64(doc, "neg"), None, "unsigned must not take a minus");
        assert_eq!(find_u64(doc, "missing"), None);
        assert_eq!(find_i64(doc, "neg"), Some(-17));
        assert_eq!(find_i64(doc, "dash"), None);
        assert_eq!(find_f64(doc, "cost"), Some(12.75));
        // NaN / infinity and a bare dash must never survive as numbers.
        assert_eq!(find_f64(r#"{"nan":NaN}"#, "nan"), None);
        assert_eq!(find_f64(r#"{"inf":inf}"#, "inf"), None);
        assert_eq!(find_f64(doc, "dash"), None);
        assert_eq!(find_bool(doc, "bad"), None);
        assert_eq!(find_bool(r#"{"t":true,"f":false}"#, "t"), Some(true));
    }

    #[test]
    fn string_and_delimited_parsers_handle_escapes_and_nesting() {
        let doc = r#"{"s":"a\"b\\c\nd","obj":{"in":{"deep":1}},"arr":[{"x":1},{"y":2}],"q":plain}"#;
        assert_eq!(find_str(doc, "s").as_deref(), Some("a\"b\\c\nd"));
        assert_eq!(find_str(doc, "q"), None, "unquoted value is not a string");
        assert_eq!(find_object(doc, "obj"), Some(r#"{"in":{"deep":1}}"#));
        assert_eq!(find_array(doc, "arr"), Some(r#"[{"x":1},{"y":2}]"#));
        assert_eq!(
            split_objects(r#"[{"x":1},{"y":2}]"#),
            vec![r#"{"x":1}"#, r#"{"y":2}"#]
        );
    }

    #[test]
    fn find_f64_and_shares_work() {
        let line = r#"{"stall_ms":16.25,"outcome_pct":-24.1,"shares":[0.10,0.06,0.02,0.02,0.68,0.02,0.00]}"#;
        assert_eq!(find_f64(line, "stall_ms"), Some(16.25));
        assert_eq!(find_f64(line, "outcome_pct"), Some(-24.1));
        let sh = parse_shares_7(line).expect("shares parsed");
        assert!((sh[0] - 0.10).abs() < 1e-9);
        assert!((sh[4] - 0.68).abs() < 1e-9);
        assert!((sh[6] - 0.00).abs() < 1e-9);
    }
}
