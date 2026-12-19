use crate::net::{collect_net_into, NetInfo};
use crate::sys::now_monotonic_ms;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, Default)]
pub struct PsiStats {
    pub some10: f64,
    pub some60: f64,
    pub some300: f64,
    pub full10: f64,
    pub full60: f64,
    pub full300: f64,
    pub some_total_us: u64,
    pub full_total_us: u64,
    pub present: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MemInfo {
    pub total_kb: u64,
    pub avail_kb: u64,
    pub free_kb: u64,
    pub cached_kb: u64,
    pub dirty_kb: u64,
    pub writeback_kb: u64,
    pub sreclaim_kb: u64,
    pub sunreclaim_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct VmStat {
    pub pgmajfault: u64,
    pub pswpin: u64,
    pub pswpout: u64,
    pub workingset_refault_anon: u64,
    pub workingset_refault_file: u64,
    pub pgscan_direct: u64,
    pub pgsteal_direct: u64,
    pub allocstall: u64,
    pub nr_writeback: u64,
    pub nr_dirty: u64,
    pub oom_kill: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ZramInfo {
    pub present: bool,
    pub orig_data_size: u64,
    pub compr_data_size: u64,
    pub mem_used_total: u64,
    pub mem_used_max: u64,
    pub same_pages: u64,
    pub pages_compacted: u64,
    pub huge_pages: u64,
    pub huge_pages_since: u64,
    pub failed_reads: u64,
    pub failed_writes: u64,
    pub comp_algorithm: String,
    pub recomp_algorithm: String,
}

#[derive(Debug, Clone, Default)]
pub struct SwapTier {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub used_bytes: u64,
    pub priority: i32,
}

#[derive(Debug, Clone, Default)]
pub struct GpuInfo {
    pub card: String,
    pub model: String,
    pub gpu_busy_pct: i32,
    pub sclk_mhz: u64,
    pub mclk_mhz: u64,
    pub vram_used_b: u64,
    pub vram_total_b: u64,
    pub gtt_used_b: u64,
    pub temp_edge_c: f64,
    pub temp_junc_c: f64,
    pub fan_rpm: u32,
    pub power_w: f64,
    pub power_cap_w: f64,
    pub dpm_level: String,
    pub power_profile: String,
}

#[derive(Debug, Clone, Default)]
pub struct NvmeInfo {
    pub name: String,
    pub model: String,
    pub scheduler: String,
    pub io_ticks_ms: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub temp_c: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct SchedInfo {
    pub sched_ext_state: String,
    pub sched_ext_ops: String,
    pub cpufreq_driver: String,
    pub cpufreq_governor: String,
    pub epp: String,
    pub mglru_enabled: Option<u64>,
    pub mglru_min_ttl_ms: Option<u64>,
    pub thp_enabled: String,
    pub watermark_scale_factor: Option<u64>,
    pub c3_latency_us: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct PowerSupplyInfo {
    pub has_battery: bool,
    pub on_battery: bool,
    pub battery_pct: Option<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct SystemMetrics {
    pub cpu_model: String,
    pub k10temp_c: Option<f64>,
    pub psi_cpu: PsiStats,
    pub psi_mem: PsiStats,
    pub psi_io: PsiStats,
    pub psi_irq: PsiStats,
    pub mem: MemInfo,
    pub vmstat: VmStat,
    pub zram: ZramInfo,
    pub swaps: Vec<SwapTier>,
    pub gpus: Vec<GpuInfo>,
    pub nvmes: Vec<NvmeInfo>,
    pub io_weight_effective: bool,
    pub sched: SchedInfo,
    pub power: PowerSupplyInfo,
    pub net: NetInfo,
    pub net_collected_ms: u64,
}

fn read_trim(path: impl AsRef<Path>) -> Option<String> {
    let mut s = fs::read_to_string(path).ok()?;
    let start = s.len() - s.trim_start().len();
    let end = s.trim_end().len();
    if start >= end {
        s.clear();
        return Some(s);
    }
    s.truncate(end);
    s.drain(..start);
    Some(s)
}

fn parse_u64_str(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn read_u64(path: impl AsRef<Path>) -> Option<u64> {
    let mut f = File::open(path.as_ref()).ok()?;
    let mut buf = [0u8; 64];
    let mut len = 0;
    while len < buf.len() {
        match f.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if len == buf.len() {
        let mut extra = [0u8; 1];
        loop {
            match f.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => return read_trim(path).and_then(|s| parse_u64_str(&s)),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
    }
    parse_u64_str(std::str::from_utf8(&buf[..len]).ok()?)
}

fn child_path<'a>(path: &'a mut PathBuf, dir: &Path, name: &str) -> &'a Path {
    path.clear();
    path.push(dir);
    path.push(name);
    path
}

pub fn parse_psi_str(text: &str) -> PsiStats {
    let mut out = PsiStats::default();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let is_some = kind == "some";
        let is_full = kind == "full";
        if !is_some && !is_full {
            continue;
        }
        out.present = true;
        for tok in parts {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            match (is_some, k) {
                (true, "avg10") => out.some10 = v.parse().unwrap_or(0.0),
                (true, "avg60") => out.some60 = v.parse().unwrap_or(0.0),
                (true, "avg300") => out.some300 = v.parse().unwrap_or(0.0),
                (true, "total") => out.some_total_us = v.parse().unwrap_or(0),
                (false, "avg10") => out.full10 = v.parse().unwrap_or(0.0),
                (false, "avg60") => out.full60 = v.parse().unwrap_or(0.0),
                (false, "avg300") => out.full300 = v.parse().unwrap_or(0.0),
                (false, "total") => out.full_total_us = v.parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    out
}

pub fn iocost_enabled(text: &str) -> bool {
    text.lines()
        .any(|line| line.split_whitespace().any(|token| token == "enable=1"))
}

/// Effective `memory.low` protection is capped by every ancestor cgroup.
/// `memory.min` is separate hard protection; it does not allocate a
/// `memory.low` budget to descendants.
pub fn memory_low_cap(ancestors: &[(String, u64)]) -> Option<(u64, String)> {
    ancestors
        .iter()
        .map(|(path, low)| (*low, path.clone()))
        // Keep the highest ancestor when several impose the same cap.
        .reduce(|best, current| if current.0 < best.0 { current } else { best })
}

pub fn parse_bracketed(text: &str) -> String {
    if let Some(a) = text.find('[') {
        if let Some(b) = text[a + 1..].find(']') {
            return text[a + 1..a + 1 + b].to_string();
        }
    }
    text.trim().to_string()
}

fn assign_str(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

fn parse_bracketed_into(text: &str, dst: &mut String) {
    if let Some(a) = text.find('[') {
        if let Some(b) = text[a + 1..].find(']') {
            assign_str(dst, &text[a + 1..a + 1 + b]);
            return;
        }
    }
    assign_str(dst, text.trim());
}

fn assign_read_trim(path: &str, scratch: &mut String, dst: &mut String, fallback: &str) {
    match read_str_into(path, scratch) {
        Some(text) => assign_str(dst, text.trim()),
        None => assign_str(dst, fallback),
    }
}

fn parse_active_dpm_mhz(path: &Path, scratch: &mut String) -> u64 {
    let Some(s) = read_str_into(path, scratch) else {
        return 0;
    };
    for line in s.lines() {
        if !line.contains('*') {
            continue;
        }
        for tok in line.split_whitespace() {
            if let Some(num) = tok.strip_suffix("Mhz").or_else(|| tok.strip_suffix("MHz")) {
                if let Ok(v) = num.parse::<u64>() {
                    return v;
                }
            }
        }
    }
    0
}

fn parse_active_power_profile_into(path: &Path, scratch: &mut String, dst: &mut String) {
    dst.clear();
    let Some(s) = read_str_into(path, scratch) else {
        return;
    };
    for line in s.lines() {
        if let Some(star) = line.find('*') {
            let prefix = line[..star].trim();
            let mut toks = prefix.split_whitespace();
            let idx = toks.next().unwrap_or("");
            let name = toks.next().unwrap_or("");
            if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
                if name.is_empty() {
                    assign_str(dst, idx);
                } else {
                    use std::fmt::Write as _;
                    let _ = write!(dst, "{idx}:{name}");
                }
                return;
            }
        }
    }
}

fn find_hwmon_dir(dev_dir: &Path) -> Option<PathBuf> {
    for candidate in [dev_dir.join("hwmon"), dev_dir.to_path_buf()] {
        let Ok(rd) = fs::read_dir(&candidate) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s.strip_prefix("hwmon") {
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(entry.path());
                }
            }
        }
    }
    None
}

fn read_str_into(path: impl AsRef<Path>, buf: &mut String) -> Option<&str> {
    buf.clear();
    let mut f = File::open(path).ok()?;
    f.read_to_string(buf).ok()?;
    Some(buf.as_str())
}

fn collect_meminfo(scratch: &mut String) -> MemInfo {
    read_str_into("/proc/meminfo", scratch).map_or_else(MemInfo::default, parse_meminfo_str)
}

fn parse_meminfo_str(text: &str) -> MemInfo {
    let mut m = MemInfo::default();
    let mut seen = 0u16;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(k) = it.next() else {
            continue;
        };
        if !matches!(
            k,
            "MemTotal:"
                | "MemAvailable:"
                | "MemFree:"
                | "Cached:"
                | "Dirty:"
                | "Writeback:"
                | "SReclaimable:"
                | "SUnreclaim:"
                | "SwapTotal:"
                | "SwapFree:"
        ) {
            continue;
        }
        let Some(v_str) = it.next() else {
            continue;
        };
        let Ok(v) = v_str.parse::<u64>() else {
            continue;
        };
        match k {
            "MemTotal:" => {
                m.total_kb = v;
                seen |= 1;
            }
            "MemAvailable:" => {
                m.avail_kb = v;
                seen |= 1 << 1;
            }
            "MemFree:" => {
                m.free_kb = v;
                seen |= 1 << 2;
            }
            "Cached:" => {
                m.cached_kb = v;
                seen |= 1 << 3;
            }
            "Dirty:" => {
                m.dirty_kb = v;
                seen |= 1 << 4;
            }
            "Writeback:" => {
                m.writeback_kb = v;
                seen |= 1 << 5;
            }
            "SReclaimable:" => {
                m.sreclaim_kb = v;
                seen |= 1 << 6;
            }
            "SUnreclaim:" => {
                m.sunreclaim_kb = v;
                seen |= 1 << 7;
            }
            "SwapTotal:" => {
                m.swap_total_kb = v;
                seen |= 1 << 8;
            }
            "SwapFree:" => {
                m.swap_free_kb = v;
                seen |= 1 << 9;
            }
            _ => {}
        }
        if seen == 0x03ff {
            break;
        }
    }
    m
}

fn collect_vmstat(scratch: &mut String) -> VmStat {
    read_str_into("/proc/vmstat", scratch).map_or_else(VmStat::default, parse_vmstat_str)
}

fn parse_vmstat_str(text: &str) -> VmStat {
    let mut v = VmStat::default();
    for line in text.lines() {
        let Some((k, val_s)) = line.split_once(' ') else {
            continue;
        };
        if !matches!(
            k,
            "pgmajfault"
                | "pswpin"
                | "pswpout"
                | "workingset_refault_anon"
                | "workingset_refault_file"
                | "oom_kill"
                | "nr_writeback"
                | "nr_dirty"
                | "pgsteal_direct"
                | "pgscan_direct"
        ) && !k.starts_with("allocstall_")
        {
            continue;
        }
        let Ok(val) = val_s.trim().parse::<u64>() else {
            continue;
        };
        match k {
            "pgmajfault" => v.pgmajfault = val,
            "pswpin" => v.pswpin = val,
            "pswpout" => v.pswpout = val,
            "workingset_refault_anon" => v.workingset_refault_anon = val,
            "workingset_refault_file" => v.workingset_refault_file = val,
            "oom_kill" => v.oom_kill = val,
            "nr_writeback" => v.nr_writeback = val,
            "nr_dirty" => v.nr_dirty = val,
            "pgsteal_direct" => v.pgsteal_direct = val,
            "pgscan_direct" => v.pgscan_direct = val,
            // allocstall is reported per zone; the direct reclaim counters
            // above are exact keys so pgscan_direct_throttle is not counted
            // as scanned pages.
            _ if k.starts_with("allocstall_") => v.allocstall = v.allocstall.saturating_add(val),
            _ => {}
        }
    }
    v
}

fn collect_zram_into(scratch: &mut String, z: &mut ZramInfo) {
    z.present = false;
    z.orig_data_size = 0;
    z.compr_data_size = 0;
    z.mem_used_total = 0;
    z.mem_used_max = 0;
    z.same_pages = 0;
    z.pages_compacted = 0;
    z.huge_pages = 0;
    z.huge_pages_since = 0;
    z.failed_reads = 0;
    z.failed_writes = 0;
    z.comp_algorithm.clear();
    z.recomp_algorithm.clear();
    // Machines may expose more than one zram device, so every device is
    // discovered instead of assuming zram0; statistics are summed.
    let mut devices: Vec<PathBuf> = match fs::read_dir(Path::new("/sys/block")) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("zram"))
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    if devices.is_empty() {
        return;
    }
    devices.sort();
    z.present = true;
    for device in &devices {
        collect_one_zram_into(device, scratch, z);
    }
}

fn collect_one_zram_into(device: &Path, scratch: &mut String, z: &mut ZramInfo) {
    let mm_path = device.join("mm_stat");
    if let Some(mm) = read_str_into(&mm_path, scratch) {
        let mut it = mm.split_whitespace().filter_map(|t| t.parse::<u64>().ok());
        if let (Some(a), Some(b), Some(c)) = (it.next(), it.next(), it.next()) {
            z.orig_data_size = z.orig_data_size.saturating_add(a);
            z.compr_data_size = z.compr_data_size.saturating_add(b);
            z.mem_used_total = z.mem_used_total.saturating_add(c);
        }
        let _d = it.next();
        if let Some(v) = it.next() {
            z.mem_used_max = z.mem_used_max.saturating_add(v);
        }
        if let Some(v) = it.next() {
            z.same_pages = z.same_pages.saturating_add(v);
        }
        if let Some(v) = it.next() {
            z.pages_compacted = z.pages_compacted.saturating_add(v);
        }
        if let Some(v) = it.next() {
            z.huge_pages = z.huge_pages.saturating_add(v);
        }
        if let Some(v) = it.next() {
            z.huge_pages_since = z.huge_pages_since.saturating_add(v);
        }
    }
    let io_path = device.join("io_stat");
    if let Some(io_s) = read_str_into(&io_path, scratch) {
        let mut it = io_s
            .split_whitespace()
            .filter_map(|t| t.parse::<u64>().ok());
        if let (Some(a), Some(b)) = (it.next(), it.next()) {
            z.failed_reads = z.failed_reads.saturating_add(a);
            z.failed_writes = z.failed_writes.saturating_add(b);
        }
    }
    // Algorithms are per device; keep the first reported one so the UI has a
    // stable value instead of concatenating several compressor lists.
    let alg_path = device.join("comp_algorithm");
    if z.comp_algorithm.is_empty() {
        if let Some(alg) = read_str_into(&alg_path, scratch) {
            parse_bracketed_into(alg, &mut z.comp_algorithm);
        }
    }
    let ralg_path = device.join("recomp_algorithm");
    if z.recomp_algorithm.is_empty() {
        if let Some(ralg) = read_str_into(&ralg_path, scratch) {
            parse_bracketed_into(ralg, &mut z.recomp_algorithm);
        }
    }
}

fn collect_swaps_into(scratch: &mut String, out: &mut Vec<SwapTier>) {
    if let Some(text) = read_str_into("/proc/swaps", scratch) {
        parse_swaps_str(text, out);
    }
}

fn parse_swaps_str(text: &str, out: &mut Vec<SwapTier>) {
    let mut count = 0usize;
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        if let (Some(path), Some(kind), Some(size), Some(used), Some(priority)) = (
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        ) {
            let size_kb = size.parse::<u64>().unwrap_or(0);
            let used_kb = used.parse::<u64>().unwrap_or(0);
            let priority = priority.parse::<i32>().unwrap_or(0);
            if count == out.len() {
                out.push(SwapTier::default());
            }
            let slot = &mut out[count];
            assign_str(&mut slot.path, path);
            assign_str(&mut slot.kind, kind);
            slot.size_bytes = size_kb * 1024;
            slot.used_bytes = used_kb * 1024;
            slot.priority = priority;
            count += 1;
        }
    }
    out.truncate(count);
}

fn cached_cpu_model() -> &'static str {
    static MODEL: OnceLock<String> = OnceLock::new();
    MODEL.get_or_init(|| {
        if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
            for line in cpuinfo.lines() {
                if let Some(rest) = line.strip_prefix("model name") {
                    if let Some((_, v)) = rest.split_once(':') {
                        return v.trim().to_string();
                    }
                }
            }
        }
        String::new()
    })
}

fn cached_cpu_temp_path() -> Option<&'static PathBuf> {
    static SENSOR: OnceLock<Option<PathBuf>> = OnceLock::new();
    SENSOR
        .get_or_init(|| {
            const SENSOR_PRIORITY: [&str; 5] =
                ["k10temp", "zenpower", "coretemp", "cpu_thermal", "acpitz"];
            let mut best: Option<(usize, PathBuf)> = None;
            let rd = fs::read_dir("/sys/class/hwmon").ok()?;
            for entry in rd.flatten() {
                let Some(name) = read_trim(entry.path().join("name")) else {
                    continue;
                };
                let Some(rank) = SENSOR_PRIORITY.iter().position(|&s| s == name) else {
                    continue;
                };
                if let Some(input) = (1..=4)
                    .map(|idx| entry.path().join(format!("temp{idx}_input")))
                    .find(|p| p.exists())
                {
                    if best.as_ref().is_none_or(|(best_rank, _)| rank < *best_rank) {
                        best = Some((rank, input));
                    }
                }
            }
            best.map(|(_, p)| p)
        })
        .as_ref()
}

fn collect_cpu_info_into(model: &mut String) -> Option<f64> {
    assign_str(model, cached_cpu_model());
    cached_cpu_temp_path()
        .and_then(read_u64)
        .map(|mc| mc as f64 / 1000.0)
}

struct CachedGpu {
    card: String,
    model: String,
    dev_dir: PathBuf,
    hwmon_dir: Option<PathBuf>,
    vram_total_b: u64,
}

fn cached_gpus() -> &'static [CachedGpu] {
    static GPUS: OnceLock<Vec<CachedGpu>> = OnceLock::new();
    GPUS.get_or_init(|| {
        let mut out = Vec::new();
        for idx in 0..8u32 {
            let card = format!("card{idx}");
            let dev_dir = PathBuf::from(format!("/sys/class/drm/{card}/device"));
            if !dev_dir.exists() {
                continue;
            }
            let vendor = read_u64(dev_dir.join("vendor")).unwrap_or(0);
            let device = read_u64(dev_dir.join("device")).unwrap_or(0);
            let hwmon_dir = find_hwmon_dir(&dev_dir);
            let vram_total_b = read_u64(dev_dir.join("mem_info_vram_total")).unwrap_or(0);
            out.push(CachedGpu {
                card,
                model: format!("{vendor:04x}:{device:04x}"),
                dev_dir,
                hwmon_dir,
                vram_total_b,
            });
        }
        out
    })
}

fn collect_gpus_into(scratch: &mut String, out: &mut Vec<GpuInfo>) {
    let metas = cached_gpus();
    let mut path = PathBuf::with_capacity(64);
    for (idx, meta) in metas.iter().enumerate() {
        if idx == out.len() {
            out.push(GpuInfo::default());
        }
        let dev = &meta.dev_dir;
        let g = &mut out[idx];
        assign_str(&mut g.card, &meta.card);
        assign_str(&mut g.model, &meta.model);
        g.gpu_busy_pct = read_u64(child_path(&mut path, dev, "gpu_busy_percent"))
            .map(|v| v as i32)
            .unwrap_or(-1);
        g.sclk_mhz = parse_active_dpm_mhz(child_path(&mut path, dev, "pp_dpm_sclk"), scratch);
        g.mclk_mhz = parse_active_dpm_mhz(child_path(&mut path, dev, "pp_dpm_mclk"), scratch);
        g.vram_used_b = read_u64(child_path(&mut path, dev, "mem_info_vram_used")).unwrap_or(0);
        g.vram_total_b = meta.vram_total_b;
        g.gtt_used_b = read_u64(child_path(&mut path, dev, "mem_info_gtt_used")).unwrap_or(0);
        match read_str_into(
            child_path(&mut path, dev, "power_dpm_force_performance_level"),
            scratch,
        ) {
            Some(text) => assign_str(&mut g.dpm_level, text.trim()),
            None => g.dpm_level.clear(),
        }
        parse_active_power_profile_into(
            child_path(&mut path, dev, "pp_power_profile_mode"),
            scratch,
            &mut g.power_profile,
        );
        g.temp_edge_c = 0.0;
        g.temp_junc_c = 0.0;
        g.fan_rpm = 0;
        g.power_w = 0.0;
        g.power_cap_w = 0.0;
        if let Some(ref hwmon) = meta.hwmon_dir {
            g.temp_edge_c =
                read_u64(child_path(&mut path, hwmon, "temp1_input")).unwrap_or(0) as f64 / 1000.0;
            g.temp_junc_c =
                read_u64(child_path(&mut path, hwmon, "temp2_input")).unwrap_or(0) as f64 / 1000.0;
            g.fan_rpm = read_u64(child_path(&mut path, hwmon, "fan1_input")).unwrap_or(0) as u32;
            g.power_w = read_u64(child_path(&mut path, hwmon, "power1_average")).unwrap_or(0)
                as f64
                / 1_000_000.0;
            g.power_cap_w = read_u64(child_path(&mut path, hwmon, "power1_cap")).unwrap_or(0)
                as f64
                / 1_000_000.0;
        }
    }
    out.truncate(metas.len());
}

struct CachedNvme {
    name: String,
    base: PathBuf,
    model: String,
    temp_path: Option<PathBuf>,
}

fn cached_nvmes() -> &'static [CachedNvme] {
    static NVMES: OnceLock<Vec<CachedNvme>> = OnceLock::new();
    NVMES.get_or_init(|| {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir("/sys/block") else {
            return out;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("nvme") {
                continue;
            }
            let base = entry.path();
            let model = read_trim(base.join("device/model")).unwrap_or_default();
            let temp_path = find_hwmon_dir(&base.join("device")).map(|hw| hw.join("temp1_input"));
            out.push(CachedNvme {
                name,
                base,
                model,
                temp_path,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    })
}

fn collect_nvmes_into(scratch: &mut String, out: &mut Vec<NvmeInfo>) {
    let devs = cached_nvmes();
    let mut path = PathBuf::with_capacity(64);
    for (idx, meta) in devs.iter().enumerate() {
        if idx == out.len() {
            out.push(NvmeInfo::default());
        }
        let slot = &mut out[idx];
        assign_str(&mut slot.name, &meta.name);
        assign_str(&mut slot.model, &meta.model);
        match read_str_into(
            child_path(&mut path, &meta.base, "queue/scheduler"),
            scratch,
        ) {
            Some(text) => parse_bracketed_into(text, &mut slot.scheduler),
            None => slot.scheduler.clear(),
        }
        slot.temp_c = meta
            .temp_path
            .as_ref()
            .and_then(read_u64)
            .map(|mc| mc as f64 / 1000.0);
        slot.io_ticks_ms = u64::MAX;
        slot.read_bytes = 0;
        slot.write_bytes = 0;
    }
    out.truncate(devs.len());
    if devs.is_empty() {
        return;
    }
    if let Some(diskstats) = read_str_into("/proc/diskstats", scratch) {
        for line in diskstats.lines() {
            let mut cols = line.split_ascii_whitespace();
            let (Some(_), Some(_), Some(name)) = (cols.next(), cols.next(), cols.next()) else {
                continue;
            };
            let Some(idx) = devs.iter().position(|meta| meta.name == name) else {
                continue;
            };
            if out[idx].io_ticks_ms != u64::MAX {
                continue;
            }
            // diskstats cols after name: [3]=rd_ios, [4]=rd_merges, [5]=rd_sectors ... [9]=wr_sectors ... [12]=io_ticks
            let _c3 = cols.next();
            let _c4 = cols.next();
            let read_bytes = cols
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_mul(512);
            let _c6 = cols.next();
            let _c7 = cols.next();
            let _c8 = cols.next();
            let write_bytes = cols
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_mul(512);
            let _c10 = cols.next();
            let _c11 = cols.next();
            let io_ticks_ms = cols.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            out[idx].read_bytes = read_bytes;
            out[idx].write_bytes = write_bytes;
            out[idx].io_ticks_ms = io_ticks_ms;
        }
    }
    for slot in out.iter_mut() {
        if slot.io_ticks_ms == u64::MAX {
            slot.io_ticks_ms = 0;
        }
    }
}

fn cached_c3_latency_path() -> Option<&'static PathBuf> {
    static C3: OnceLock<Option<PathBuf>> = OnceLock::new();
    C3.get_or_init(|| {
        for st in 0..8 {
            let p = PathBuf::from(format!("/sys/devices/system/cpu/cpu0/cpuidle/state{st}"));
            if read_trim(p.join("name")).as_deref() == Some("C3") {
                return Some(p.join("latency"));
            }
        }
        None
    })
    .as_ref()
}

fn collect_sched_into(scratch: &mut String, info: &mut SchedInfo) {
    assign_read_trim(
        "/sys/kernel/sched_ext/state",
        scratch,
        &mut info.sched_ext_state,
        "unavailable",
    );
    assign_read_trim(
        "/sys/kernel/sched_ext/root/ops",
        scratch,
        &mut info.sched_ext_ops,
        "",
    );
    assign_read_trim(
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver",
        scratch,
        &mut info.cpufreq_driver,
        "",
    );
    assign_read_trim(
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
        scratch,
        &mut info.cpufreq_governor,
        "",
    );
    assign_read_trim(
        "/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference",
        scratch,
        &mut info.epp,
        "",
    );
    info.mglru_enabled = read_u64("/sys/kernel/mm/lru_gen/enabled");
    info.mglru_min_ttl_ms = read_u64("/sys/kernel/mm/lru_gen/min_ttl_ms");
    match read_str_into("/sys/kernel/mm/transparent_hugepage/enabled", scratch) {
        Some(text) => parse_bracketed_into(text, &mut info.thp_enabled),
        None => info.thp_enabled.clear(),
    }
    info.watermark_scale_factor = read_u64("/proc/sys/vm/watermark_scale_factor");
    info.c3_latency_us = cached_c3_latency_path().and_then(read_u64);
}

fn collect_power_supply_into(scratch: &mut String, info: &mut PowerSupplyInfo) {
    info.has_battery = false;
    info.on_battery = false;
    info.battery_pct = None;
    let Ok(rd) = fs::read_dir("/sys/class/power_supply") else {
        return;
    };
    let mut ac_online: Option<bool> = None;
    let mut discharging = false;
    let mut path = PathBuf::with_capacity(64);
    for entry in rd.flatten() {
        let dir = entry.path();
        let kind = read_str_into(child_path(&mut path, &dir, "type"), scratch)
            .map(|s| s.trim())
            .unwrap_or("");
        if kind == "Mains" || kind == "USB" {
            if let Some(online) = read_u64(child_path(&mut path, &dir, "online")) {
                if online == 1 {
                    ac_online = Some(true);
                } else if ac_online.is_none() {
                    ac_online = Some(false);
                }
            }
        } else if kind == "Battery" {
            info.has_battery = true;
            if let Some(cap) = read_u64(child_path(&mut path, &dir, "capacity")) {
                info.battery_pct = Some(cap.min(100) as u8);
            }
            if read_str_into(child_path(&mut path, &dir, "status"), scratch).map(|s| s.trim())
                == Some("Discharging")
            {
                discharging = true;
            }
        }
    }
    info.on_battery = info.has_battery && (discharging || ac_online == Some(false));
}

pub fn collect_metrics() -> SystemMetrics {
    let mut scratch = String::with_capacity(8192);
    collect_metrics_with_scratch(&mut scratch)
}

/// Same collection as `collect_metrics`, reusing the caller's scratch
/// buffer for the many small `/proc` and `/sys` reads of one tick.
pub fn collect_metrics_with_scratch(scratch: &mut String) -> SystemMetrics {
    let mut metrics = SystemMetrics::default();
    collect_metrics_into(scratch, &mut metrics);
    metrics
}

/// Same collection as `collect_metrics_with_scratch`, reusing the caller's
/// `SystemMetrics` strings and vectors across ticks.
pub fn collect_metrics_into(scratch: &mut String, metrics: &mut SystemMetrics) {
    metrics.k10temp_c = collect_cpu_info_into(&mut metrics.cpu_model);
    metrics.psi_cpu = read_str_into("/proc/pressure/cpu", scratch)
        .map(parse_psi_str)
        .unwrap_or_default();
    metrics.psi_mem = read_str_into("/proc/pressure/memory", scratch)
        .map(parse_psi_str)
        .unwrap_or_default();
    metrics.psi_io = read_str_into("/proc/pressure/io", scratch)
        .map(parse_psi_str)
        .unwrap_or_default();
    metrics.psi_irq = read_str_into("/proc/pressure/irq", scratch)
        .map(parse_psi_str)
        .unwrap_or_default();
    metrics.mem = collect_meminfo(scratch);
    metrics.vmstat = collect_vmstat(scratch);
    collect_zram_into(scratch, &mut metrics.zram);
    collect_swaps_into(scratch, &mut metrics.swaps);
    collect_gpus_into(scratch, &mut metrics.gpus);
    collect_nvmes_into(scratch, &mut metrics.nvmes);
    metrics.io_weight_effective = read_str_into("/sys/fs/cgroup/io.cost.qos", scratch)
        .map(iocost_enabled)
        .unwrap_or(false);
    collect_sched_into(scratch, &mut metrics.sched);
    collect_power_supply_into(scratch, &mut metrics.power);
    // Network counters are coalesced: the daemon tick must not turn into
    // a /proc/net scanner, and 5 s is enough for rates, retrans deltas
    // and softirq concentration. No new thread, timer or wakeup is added.
    let now_ms = now_monotonic_ms();
    if metrics.net_collected_ms == 0 || now_ms.saturating_sub(metrics.net_collected_ms) >= 5_000 {
        collect_net_into(&mut metrics.net);
        metrics.net_collected_ms = now_ms;
    }
}

pub fn read_cpu_totals() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    parse_cpu_totals_str(&text)
}

fn parse_cpu_totals_str(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().next()?;
    let mut vals = line
        .split_whitespace()
        .skip(1)
        .filter_map(|t| t.parse::<u64>().ok());
    let user = vals.next()?;
    let nice = vals.next()?;
    let sys = vals.next()?;
    let idle = vals.next()?;
    let iowait = vals.next().unwrap_or(0);
    let irq = vals.next().unwrap_or(0);
    let softirq = vals.next().unwrap_or(0);
    let steal = vals.next().unwrap_or(0);
    let total = user + nice + sys + idle + iowait + irq + softirq + steal;
    Some((total, idle + iowait))
}

pub fn has_mount_opt(mountpoint: &str, opt: &str) -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .map(|text| mountinfo_has_opt(&text, mountpoint, opt))
        .unwrap_or(false)
}

fn mountinfo_has_opt(text: &str, mountpoint: &str, opt: &str) -> bool {
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let lcols: Vec<&str> = left.split_whitespace().collect();
        if lcols.len() < 6 {
            continue;
        }
        if lcols[4] == mountpoint {
            if lcols[5].split(',').any(|o| o == opt) {
                return true;
            }
            if let Some(super_opts) = right.split_whitespace().nth(2) {
                if super_opts.split(',').any(|o| o == opt) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psi_parser_works() {
        let raw = "some avg10=1.25 avg60=0.50 avg300=0.10 total=123456\nfull avg10=0.10 avg60=0.05 avg300=0.00 total=9876\n";
        let p = parse_psi_str(raw);
        assert!(p.present);
        assert!((p.some10 - 1.25).abs() < 1e-6);
        assert_eq!(p.some_total_us, 123456);
        assert!((p.full10 - 0.10).abs() < 1e-6);
        assert_eq!(p.full_total_us, 9876);
        assert!(!parse_psi_str("").present);
        assert!(!parse_psi_str("unavailable\n").present);
        assert!(parse_psi_str("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n").present);
    }

    #[test]
    fn vmstat_parser_uses_exact_direct_reclaim_keys() {
        let v = parse_vmstat_str(
            "allocstall_dma 2\nallocstall_normal 3\npgsteal_direct 11\npgsteal_direct_extra 100\npgscan_direct 13\npgscan_direct_throttle 100\n",
        );
        assert_eq!(v.allocstall, 5);
        assert_eq!(v.pgsteal_direct, 11);
        assert_eq!(v.pgscan_direct, 13);
    }

    #[test]
    fn kernel_control_availability_parsers() {
        assert!(!iocost_enabled(""));
        assert!(!iocost_enabled("259:0 enable=0 ctrl=auto\n"));
        assert!(iocost_enabled("259:0 enable=1 ctrl=auto\n"));
        let ancestors = vec![
            ("user.slice".to_string(), 0),
            ("user.slice/user-1000.slice".to_string(), 512),
        ];
        assert_eq!(
            memory_low_cap(&ancestors),
            Some((0, "user.slice".to_string()))
        );
        let equal_caps = vec![
            ("user.slice".to_string(), 512),
            ("user.slice/user-1000.slice".to_string(), 512),
        ];
        assert_eq!(
            memory_low_cap(&equal_caps),
            Some((512, "user.slice".to_string()))
        );
        assert_eq!(memory_low_cap(&[]), None);
    }

    #[test]
    fn meminfo_parser_extracts_exact_keys_and_ignores_noise() {
        let m = parse_meminfo_str(
            "MemTotal: 16300000 kB\nMemAvailable: 9000000 kB\nMemFree: 1000 kB\nCached: 2000 kB\nDirty: 4 kB\nWriteback: 8 kB\nSReclaimable: 16 kB\nSUnreclaim: 32 kB\nSwapTotal: 4000000 kB\nSwapFree: 3000000 kB\nHugePages_Total: 0\nMemTotal: 1 kB\n",
        );
        assert_eq!(m.total_kb, 16_300_000);
        assert_eq!(m.avail_kb, 9_000_000);
        assert_eq!(m.free_kb, 1_000);
        assert_eq!(m.cached_kb, 2_000);
        assert_eq!(m.dirty_kb, 4);
        assert_eq!(m.writeback_kb, 8);
        assert_eq!(m.sreclaim_kb, 16);
        assert_eq!(m.sunreclaim_kb, 32);
        assert_eq!(m.swap_total_kb, 4_000_000);
        assert_eq!(m.swap_free_kb, 3_000_000);
        assert_eq!(parse_meminfo_str("").total_kb, 0);
        let junk = parse_meminfo_str("MemTotal: notanumber kB\nMemAvailable:\n\n");
        assert_eq!(junk.total_kb, 0);
        assert_eq!(junk.avail_kb, 0);
    }

    #[test]
    fn cpu_totals_parse_the_first_stat_line() {
        let (total, idle) =
            parse_cpu_totals_str("cpu  100 10 30 400 50 6 7 8 0 0 0\ncpu0 1 1 1 1 1 1 1 1\n")
                .unwrap();
        assert_eq!(total, 100 + 10 + 30 + 400 + 50 + 6 + 7 + 8);
        assert_eq!(idle, 400 + 50);
        // A short line still parses: optional tail columns default to zero.
        let (total, idle) = parse_cpu_totals_str("cpu  1 2 3 4\n").unwrap();
        assert_eq!(total, 10);
        assert_eq!(idle, 4);
        assert!(parse_cpu_totals_str("").is_none());
        assert!(parse_cpu_totals_str("garbage no numbers\n").is_none());
    }

    #[test]
    fn swaps_parser_reads_the_data_rows_only() {
        let mut out = Vec::new();
        parse_swaps_str(
            "Filename\t\t\t\tType\t\t\tSize\tUsed\tPriority\n/swapfile file\t4194300\t0\t-2\n/zram0 partition\t1048576\t512\t100\nshort-row\n",
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].size_bytes, 4_194_300 * 1024);
        assert_eq!(out[0].priority, -2);
        assert_eq!(out[1].used_bytes, 512 * 1024);
        assert_eq!(out[1].priority, 100);
        let mut empty = Vec::new();
        parse_swaps_str("", &mut empty);
        assert!(empty.is_empty());
    }

    #[test]
    fn mountinfo_option_match_is_exact_per_column() {
        let text = "36 35 0:34 / /sys rw,nosuid,nodev,noexec,relatime shared:9 - sysfs sysfs rw\n841 23 0:45 / /home rw,relatime shared:1 - ext4 /dev/nvme0n1p3 rw\n";
        assert!(mountinfo_has_opt(text, "/home", "relatime"));
        assert!(!mountinfo_has_opt(text, "/home", "nosuid"));
        assert!(mountinfo_has_opt(text, "/sys", "nosuid"));
        assert!(!mountinfo_has_opt(text, "/missing", "rw"));
        assert!(!mountinfo_has_opt(
            "broken line without separator",
            "/sys",
            "rw"
        ));
    }

    #[test]
    fn bracket_parser_works() {
        assert_eq!(
            parse_bracketed("none mq-deadline [kyber] adios bfq"),
            "kyber"
        );
        assert_eq!(parse_bracketed("always [madvise] never"), "madvise");
    }
}
