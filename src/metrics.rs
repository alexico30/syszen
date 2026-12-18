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

fn parse_active_power_profile(path: &Path, scratch: &mut String) -> String {
    let Some(s) = read_str_into(path, scratch) else {
        return String::new();
    };
    for line in s.lines() {
        if let Some(star) = line.find('*') {
            let prefix = line[..star].trim();
            let mut toks = prefix.split_whitespace();
            let idx = toks.next().unwrap_or("");
            let name = toks.next().unwrap_or("");
            if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
                return if name.is_empty() {
                    idx.to_string()
                } else {
                    format!("{idx}:{name}")
                };
            }
        }
    }
    String::new()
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
    let mut m = MemInfo::default();
    let Some(text) = read_str_into("/proc/meminfo", scratch) else {
        return m;
    };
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

fn collect_zram(scratch: &mut String) -> ZramInfo {
    let mut z = ZramInfo::default();
    let base = Path::new("/sys/block/zram0");
    if !base.exists() {
        return z;
    }
    z.present = true;
    if let Some(mm) = read_str_into("/sys/block/zram0/mm_stat", scratch) {
        let mut it = mm.split_whitespace().filter_map(|t| t.parse::<u64>().ok());
        if let (Some(a), Some(b), Some(c)) = (it.next(), it.next(), it.next()) {
            z.orig_data_size = a;
            z.compr_data_size = b;
            z.mem_used_total = c;
        }
        let _d = it.next();
        if let Some(v) = it.next() {
            z.mem_used_max = v;
        }
        if let Some(v) = it.next() {
            z.same_pages = v;
        }
        if let Some(v) = it.next() {
            z.pages_compacted = v;
        }
        if let Some(v) = it.next() {
            z.huge_pages = v;
        }
        if let Some(v) = it.next() {
            z.huge_pages_since = v;
        }
    }
    if let Some(io_s) = read_str_into("/sys/block/zram0/io_stat", scratch) {
        let mut it = io_s
            .split_whitespace()
            .filter_map(|t| t.parse::<u64>().ok());
        if let (Some(a), Some(b)) = (it.next(), it.next()) {
            z.failed_reads = a;
            z.failed_writes = b;
        }
    }
    if let Some(alg) = read_str_into("/sys/block/zram0/comp_algorithm", scratch) {
        z.comp_algorithm = parse_bracketed(alg);
    }
    if let Some(ralg) = read_str_into("/sys/block/zram0/recomp_algorithm", scratch) {
        z.recomp_algorithm = parse_bracketed(ralg);
    }
    z
}

fn collect_swaps(scratch: &mut String) -> Vec<SwapTier> {
    let mut out = Vec::new();
    let Some(text) = read_str_into("/proc/swaps", scratch) else {
        return out;
    };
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
            out.push(SwapTier {
                path: path.to_string(),
                kind: kind.to_string(),
                size_bytes: size_kb * 1024,
                used_bytes: used_kb * 1024,
                priority,
            });
        }
    }
    out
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

fn collect_cpu_info() -> (String, Option<f64>) {
    let model = cached_cpu_model().to_string();
    let temp = cached_cpu_temp_path()
        .and_then(read_u64)
        .map(|mc| mc as f64 / 1000.0);
    (model, temp)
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

fn collect_gpus(scratch: &mut String) -> Vec<GpuInfo> {
    let metas = cached_gpus();
    let mut out = Vec::with_capacity(metas.len());
    let mut path = PathBuf::with_capacity(64);
    for meta in metas {
        let dev = &meta.dev_dir;
        let mut g = GpuInfo {
            card: meta.card.clone(),
            model: meta.model.clone(),
            gpu_busy_pct: read_u64(child_path(&mut path, dev, "gpu_busy_percent"))
                .map(|v| v as i32)
                .unwrap_or(-1),
            sclk_mhz: parse_active_dpm_mhz(child_path(&mut path, dev, "pp_dpm_sclk"), scratch),
            mclk_mhz: parse_active_dpm_mhz(child_path(&mut path, dev, "pp_dpm_mclk"), scratch),
            vram_used_b: read_u64(child_path(&mut path, dev, "mem_info_vram_used")).unwrap_or(0),
            vram_total_b: meta.vram_total_b,
            gtt_used_b: read_u64(child_path(&mut path, dev, "mem_info_gtt_used")).unwrap_or(0),
            dpm_level: read_trim(child_path(
                &mut path,
                dev,
                "power_dpm_force_performance_level",
            ))
            .unwrap_or_default(),
            power_profile: parse_active_power_profile(
                child_path(&mut path, dev, "pp_power_profile_mode"),
                scratch,
            ),
            ..GpuInfo::default()
        };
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
        out.push(g);
    }
    out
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

fn collect_nvmes(scratch: &mut String) -> Vec<NvmeInfo> {
    let devs = cached_nvmes();
    if devs.is_empty() {
        return Vec::new();
    }
    let mut stats = vec![None; devs.len()];
    if let Some(diskstats) = read_str_into("/proc/diskstats", scratch) {
        for line in diskstats.lines() {
            let mut cols = line.split_ascii_whitespace();
            let (Some(_), Some(_), Some(name)) = (cols.next(), cols.next(), cols.next()) else {
                continue;
            };
            let Some(idx) = devs.iter().position(|meta| meta.name == name) else {
                continue;
            };
            if stats[idx].is_some() {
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
            stats[idx] = Some((read_bytes, write_bytes, io_ticks_ms));
        }
    }
    let mut out = Vec::with_capacity(devs.len());
    let mut path = PathBuf::with_capacity(64);
    for (meta, stat) in devs.iter().zip(stats) {
        let scheduler = read_str_into(
            child_path(&mut path, &meta.base, "queue/scheduler"),
            scratch,
        )
        .map(parse_bracketed)
        .unwrap_or_default();
        let temp_c = meta
            .temp_path
            .as_ref()
            .and_then(read_u64)
            .map(|mc| mc as f64 / 1000.0);
        let (read_bytes, write_bytes, io_ticks_ms) = stat.unwrap_or_default();
        out.push(NvmeInfo {
            name: meta.name.clone(),
            model: meta.model.clone(),
            scheduler,
            io_ticks_ms,
            read_bytes,
            write_bytes,
            temp_c,
        });
    }
    out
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

fn collect_sched(scratch: &mut String) -> SchedInfo {
    SchedInfo {
        sched_ext_state: read_trim("/sys/kernel/sched_ext/state")
            .unwrap_or_else(|| "unavailable".into()),
        sched_ext_ops: read_trim("/sys/kernel/sched_ext/root/ops").unwrap_or_default(),
        cpufreq_driver: read_trim("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver")
            .unwrap_or_default(),
        cpufreq_governor: read_trim("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
            .unwrap_or_default(),
        epp: read_trim("/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference")
            .unwrap_or_default(),
        mglru_enabled: read_u64("/sys/kernel/mm/lru_gen/enabled"),
        mglru_min_ttl_ms: read_u64("/sys/kernel/mm/lru_gen/min_ttl_ms"),
        thp_enabled: read_str_into("/sys/kernel/mm/transparent_hugepage/enabled", scratch)
            .map(parse_bracketed)
            .unwrap_or_default(),
        watermark_scale_factor: read_u64("/proc/sys/vm/watermark_scale_factor"),
        c3_latency_us: cached_c3_latency_path().and_then(read_u64),
    }
}

fn collect_power_supply(scratch: &mut String) -> PowerSupplyInfo {
    let mut info = PowerSupplyInfo::default();
    let Ok(rd) = fs::read_dir("/sys/class/power_supply") else {
        return info;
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
    info
}

pub fn collect_metrics() -> SystemMetrics {
    let mut scratch = String::with_capacity(8192);
    collect_metrics_with_scratch(&mut scratch)
}

/// Same collection as `collect_metrics`, reusing the caller's scratch
/// buffer for the many small `/proc` and `/sys` reads of one tick.
pub fn collect_metrics_with_scratch(scratch: &mut String) -> SystemMetrics {
    let (cpu_model, k10temp_c) = collect_cpu_info();
    SystemMetrics {
        cpu_model,
        k10temp_c,
        psi_cpu: read_str_into("/proc/pressure/cpu", scratch)
            .map(parse_psi_str)
            .unwrap_or_default(),
        psi_mem: read_str_into("/proc/pressure/memory", scratch)
            .map(parse_psi_str)
            .unwrap_or_default(),
        psi_io: read_str_into("/proc/pressure/io", scratch)
            .map(parse_psi_str)
            .unwrap_or_default(),
        psi_irq: read_str_into("/proc/pressure/irq", scratch)
            .map(parse_psi_str)
            .unwrap_or_default(),
        mem: collect_meminfo(scratch),
        vmstat: collect_vmstat(scratch),
        zram: collect_zram(scratch),
        swaps: collect_swaps(scratch),
        gpus: collect_gpus(scratch),
        nvmes: collect_nvmes(scratch),
        io_weight_effective: read_str_into("/sys/fs/cgroup/io.cost.qos", scratch)
            .map(iocost_enabled)
            .unwrap_or(false),
        sched: collect_sched(scratch),
        power: collect_power_supply(scratch),
    }
}

pub fn read_cpu_totals() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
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
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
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
    fn bracket_parser_works() {
        assert_eq!(
            parse_bracketed("none mq-deadline [kyber] adios bfq"),
            "kyber"
        );
        assert_eq!(parse_bracketed("always [madvise] never"), "madvise");
    }
}
