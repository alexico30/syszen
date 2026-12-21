use std::fs;
use std::path::PathBuf;

const MIN_COLD_MB: u64 = 512;
const MAX_COLD_MB: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Aggressiveness {
    Balanced,
    #[default]
    Aggressive,
    Extreme,
}

impl Aggressiveness {
    pub fn parse(val: &str) -> Option<Self> {
        if val.eq_ignore_ascii_case("balanced") {
            Some(Self::Balanced)
        } else if val.eq_ignore_ascii_case("aggressive") {
            Some(Self::Aggressive)
        } else if val.eq_ignore_ascii_case("extreme") {
            Some(Self::Extreme)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Aggressive => "aggressive",
            Self::Extreme => "extreme",
        }
    }
}

/// Parse a configured probe target. Empty means active probes are off.
/// Supported forms are `host:port` and `[ipv6]:port`.
///
/// This lives in `config` rather than `net` because it is pure string
/// parsing: `config` is compiled on every platform while `net` is
/// Linux-only, and `Config::validate` needs it on all targets.
pub fn parse_probe_target(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 255 || raw.chars().any(char::is_whitespace) {
        return None;
    }
    let (host, port_raw, bracketed) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        (host, rest.strip_prefix(':')?, true)
    } else {
        let (host, port) = raw.rsplit_once(':')?;
        (host, port, false)
    };
    if host.is_empty() || host.contains('/') {
        return None;
    }
    // A bare (unbracketed) host may not contain ':' or '%': "::1:443" would
    // otherwise parse as host "::1", hiding a missing-bracket mistake. Only
    // the bracketed form carries an IPv6 address or a zone id.
    let allowed = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '-' | '_')
            || (bracketed && matches!(c, ':' | '%'))
    };
    if !host.chars().all(allowed) {
        return None;
    }
    let port = port_raw.parse::<u16>().ok()?;
    (port != 0).then(|| (host.to_string(), port))
}

#[derive(Debug, Clone)]
pub struct Config {
    pub aggressiveness: Aggressiveness,
    pub active_poll_ms: u64,
    pub idle_poll_ms: u64,
    pub helper_timeout_ms: u64,
    pub madv_batch_mb: u64,
    pub madv_pregame_mb: u64,
    pub madv_max_mb: u64,
    pub zram_min_waste_mb: u64,
    pub min_rss_kb: u64,
    pub clean_max_age_days: u64,
    pub psi_memory_some10_threshold: f64,
    pub low_mem_cold_mb: u64,
    pub low_mem_pageout_mb: u64,
    pub pregame_flush_avail_mb: u64,
    pub gpu_profile: u64,
    pub dma_latency_us: i32,
    pub gaming_watermark_scale: u32,
    pub enable_madv_cold: bool,
    pub enable_madv_pageout: bool,
    pub enable_zram_compact: bool,
    pub enable_zram_recompress: bool,
    pub enable_epp: bool,
    pub enable_gpu_boost: bool,
    pub enable_dma_latency: bool,
    pub enable_thp_tuning: bool,
    pub enable_cgroup_freeze: bool,
    pub enable_battery_guard: bool,
    pub enable_shader_warmup: bool,
    pub enable_ready_room: bool,
    pub enable_janitor: bool,
    pub enable_topology_steering: bool,
    pub enable_notify: bool,
    pub enable_network_guard: bool,
    pub net_priority: bool,
    pub net_wifi_latency: bool,
    pub net_rps_steering: bool,
    pub net_bufferbloat_guard: bool,
    pub net_up_mbps: u64,
    pub net_down_mbps: u64,
    pub net_probe_target: String,
    pub dry_run: bool,
    pub doctor_require: Vec<String>,
    pub game_whitelist: Vec<String>,
    pub protect_whitelist: Vec<String>,
    pub deferrable_whitelist: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveThresholds {
    pub low_mem_cold_mb: u64,
    pub low_mem_pageout_mb: u64,
    pub pregame_flush_avail_mb: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            aggressiveness: Aggressiveness::Aggressive,
            active_poll_ms: 1000,
            idle_poll_ms: 15000,
            helper_timeout_ms: 1500,
            madv_batch_mb: 128,
            madv_pregame_mb: 256,
            madv_max_mb: 512,
            zram_min_waste_mb: 128,
            min_rss_kb: 204_800,
            clean_max_age_days: 14,
            psi_memory_some10_threshold: 5.0,
            low_mem_cold_mb: 0, // 0 = auto (balanced ~34%, aggressive ~40%, extreme ~46%)
            low_mem_pageout_mb: 0, // 0 = auto (balanced ~22%, aggressive ~28%, extreme ~34%)
            pregame_flush_avail_mb: 0, // 0 = auto (balanced ~44%, aggressive ~50%, extreme ~56%)
            gpu_profile: 0,     // 0 = auto/read-only unless configured (1 = 3D_FULL_SCREEN, 4 = VR)
            dma_latency_us: 18,
            gaming_watermark_scale: 50,
            enable_madv_cold: true,
            enable_madv_pageout: true,
            enable_zram_compact: true,
            enable_zram_recompress: true,
            enable_epp: true,
            enable_gpu_boost: true,
            enable_dma_latency: true,
            enable_thp_tuning: true,
            enable_cgroup_freeze: true,
            enable_battery_guard: true,
            enable_shader_warmup: true,
            enable_ready_room: true,
            enable_janitor: true,
            enable_topology_steering: true,
            enable_notify: true,
            // Active network mutation is opt-in: it changes global qdisc,
            // nft, RPS or Wi-Fi state through syszen-net-helper. Passive
            // observability and `syszen net bench` work without this flag.
            enable_network_guard: false,
            net_priority: true,
            net_wifi_latency: true,
            net_rps_steering: true,
            net_bufferbloat_guard: false,
            net_up_mbps: 0,
            net_down_mbps: 0,
            net_probe_target: "1.1.1.1:443".to_string(),
            dry_run: false,
            doctor_require: Vec::new(),
            game_whitelist: Vec::new(),
            protect_whitelist: Vec::new(),
            deferrable_whitelist: Vec::new(),
        }
    }
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl Config {
    pub fn load() -> (Self, Vec<String>) {
        let mut cfg = Self::default();
        let mut warnings = Vec::new();
        let etc_path = PathBuf::from("/etc/syszen.conf");
        let mut paths = vec![etc_path];
        if let Some(user_path) = user_config_path() {
            paths.push(user_path);
        }
        for path in paths {
            if !path.exists() {
                continue;
            }
            match fs::read_to_string(&path) {
                Ok(text) => cfg.apply_str(&text, &path.display().to_string(), &mut warnings),
                Err(e) => warnings.push(format!("{}: cannot read config: {e}", path.display())),
            }
        }
        (cfg, warnings)
    }

    pub fn apply_str(&mut self, text: &str, source: &str, warnings: &mut Vec<String>) {
        let mut seen_keys = std::collections::HashSet::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            // A '#' starts a comment at line start or after a space or tab,
            // so whitelist values may contain '#'.
            let line = trimmed
                .match_indices('#')
                .find(|&(idx, _)| idx == 0 || trimmed[..idx].ends_with([' ', '\t']))
                .map_or(trimmed, |(idx, _)| trimmed[..idx].trim_end());
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                warnings.push(format!("{source}:{line_no}: expected key = value"));
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if !seen_keys.insert(key.to_string()) {
                warnings.push(format!("{source}:{line_no}: duplicate key '{key}'"));
            }
            let mut bad = false;
            match key {
                "aggressiveness" => match Aggressiveness::parse(val) {
                    Some(profile) => self.aggressiveness = profile,
                    None => bad = true,
                },
                "active_poll_ms" => match val.parse::<u64>() {
                    Ok(n) if (250..=10000).contains(&n) => self.active_poll_ms = n,
                    _ => bad = true,
                },
                "idle_poll_ms" => match val.parse::<u64>() {
                    Ok(n) if (1000..=120_000).contains(&n) => self.idle_poll_ms = n,
                    _ => bad = true,
                },
                "helper_timeout_ms" => match val.parse::<u64>() {
                    Ok(n) if (100..=10_000).contains(&n) => self.helper_timeout_ms = n,
                    _ => bad = true,
                },
                "madv_batch_mb" => match val.parse::<u64>() {
                    Ok(n) if (4..=512).contains(&n) => self.madv_batch_mb = n,
                    _ => bad = true,
                },
                "madv_pregame_mb" => match val.parse::<u64>() {
                    Ok(n) if (16..=512).contains(&n) => self.madv_pregame_mb = n,
                    _ => bad = true,
                },
                "madv_max_mb" => match val.parse::<u64>() {
                    Ok(n) if (16..=512).contains(&n) => self.madv_max_mb = n,
                    _ => bad = true,
                },
                "zram_min_waste_mb" => match val.parse::<u64>() {
                    Ok(n) if (16..=4096).contains(&n) => self.zram_min_waste_mb = n,
                    _ => bad = true,
                },
                "min_rss_kb" => match val.parse::<u64>() {
                    Ok(n) if (16_384..=8_388_608).contains(&n) => self.min_rss_kb = n,
                    _ => bad = true,
                },
                "clean_max_age_days" => match val.parse::<u64>() {
                    Ok(n) if (1..=365).contains(&n) => self.clean_max_age_days = n,
                    _ => bad = true,
                },
                "psi_memory_some10_threshold" => match val.parse::<f64>() {
                    Ok(n) if (0.5..=100.0).contains(&n) => self.psi_memory_some10_threshold = n,
                    _ => bad = true,
                },
                "low_mem_cold_mb" => match val.parse::<u64>() {
                    Ok(0) => self.low_mem_cold_mb = 0,
                    Ok(n) if (MIN_COLD_MB..=MAX_COLD_MB).contains(&n) => self.low_mem_cold_mb = n,
                    _ => bad = true,
                },
                "low_mem_pageout_mb" => match val.parse::<u64>() {
                    Ok(0) => self.low_mem_pageout_mb = 0,
                    Ok(n) if (256..=65536).contains(&n) => self.low_mem_pageout_mb = n,
                    _ => bad = true,
                },
                "pregame_flush_avail_mb" => match val.parse::<u64>() {
                    Ok(0) => self.pregame_flush_avail_mb = 0,
                    Ok(n) if (512..=65536).contains(&n) => self.pregame_flush_avail_mb = n,
                    _ => bad = true,
                },
                "gpu_profile" => match val.parse::<u64>() {
                    Ok(n @ (0 | 1 | 4)) => self.gpu_profile = n,
                    _ => bad = true,
                },
                "dma_latency_us" => match val.parse::<i32>() {
                    Ok(n) if (0..=1000).contains(&n) => self.dma_latency_us = n,
                    _ => bad = true,
                },
                "gaming_watermark_scale" => match val.parse::<u32>() {
                    Ok(n) if (10..=200).contains(&n) => self.gaming_watermark_scale = n,
                    _ => bad = true,
                },
                "enable_madv_cold" => match parse_bool(val) {
                    Some(b) => self.enable_madv_cold = b,
                    None => bad = true,
                },
                "enable_madv_pageout" => match parse_bool(val) {
                    Some(b) => self.enable_madv_pageout = b,
                    None => bad = true,
                },
                "enable_zram_compact" => match parse_bool(val) {
                    Some(b) => self.enable_zram_compact = b,
                    None => bad = true,
                },
                "enable_zram_recompress" => match parse_bool(val) {
                    Some(b) => self.enable_zram_recompress = b,
                    None => bad = true,
                },
                "enable_epp" => match parse_bool(val) {
                    Some(b) => self.enable_epp = b,
                    None => bad = true,
                },
                "enable_gpu_boost" => match parse_bool(val) {
                    Some(b) => self.enable_gpu_boost = b,
                    None => bad = true,
                },
                "enable_dma_latency" => match parse_bool(val) {
                    Some(b) => self.enable_dma_latency = b,
                    None => bad = true,
                },
                "enable_thp_tuning" => match parse_bool(val) {
                    Some(b) => self.enable_thp_tuning = b,
                    None => bad = true,
                },
                "enable_cgroup_freeze" => match parse_bool(val) {
                    Some(b) => self.enable_cgroup_freeze = b,
                    None => bad = true,
                },
                "enable_battery_guard" => match parse_bool(val) {
                    Some(b) => self.enable_battery_guard = b,
                    None => bad = true,
                },
                "enable_shader_warmup" => match parse_bool(val) {
                    Some(b) => self.enable_shader_warmup = b,
                    None => bad = true,
                },
                "enable_ready_room" => match parse_bool(val) {
                    Some(b) => self.enable_ready_room = b,
                    None => bad = true,
                },
                "enable_janitor" => match parse_bool(val) {
                    Some(b) => self.enable_janitor = b,
                    None => bad = true,
                },
                "enable_topology_steering" => match parse_bool(val) {
                    Some(b) => self.enable_topology_steering = b,
                    None => bad = true,
                },
                "enable_notify" => match parse_bool(val) {
                    Some(b) => self.enable_notify = b,
                    None => bad = true,
                },
                "enable_network_guard" => match parse_bool(val) {
                    Some(b) => self.enable_network_guard = b,
                    None => bad = true,
                },
                "net_priority" => match parse_bool(val) {
                    Some(b) => self.net_priority = b,
                    None => bad = true,
                },
                "net_wifi_latency" => match parse_bool(val) {
                    Some(b) => self.net_wifi_latency = b,
                    None => bad = true,
                },
                "net_rps_steering" => match parse_bool(val) {
                    Some(b) => self.net_rps_steering = b,
                    None => bad = true,
                },
                "net_irq_steering" => match parse_bool(val) {
                    // Removed mechanism: an old config stays readable only
                    // when it did not enable IRQ steering. `true` fails
                    // instead of silently doing nothing.
                    Some(false) => {}
                    _ => bad = true,
                },
                "net_bufferbloat_guard" => match parse_bool(val) {
                    Some(b) => self.net_bufferbloat_guard = b,
                    None => bad = true,
                },
                "net_up_mbps" => match val.parse::<u64>() {
                    Ok(n) if n <= 100_000 => self.net_up_mbps = n,
                    _ => bad = true,
                },
                "net_down_mbps" => match val.parse::<u64>() {
                    Ok(n) if n <= 100_000 => self.net_down_mbps = n,
                    _ => bad = true,
                },
                "net_probe_target" => {
                    if val.len() <= 255 && !val.chars().any(char::is_whitespace) {
                        self.net_probe_target = val.to_string();
                    } else {
                        bad = true;
                    }
                }
                "dry_run" => match parse_bool(val) {
                    Some(b) => self.dry_run = b,
                    None => bad = true,
                },
                "doctor_require" => {
                    self.doctor_require = val
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                "game_whitelist" => {
                    self.game_whitelist = val
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                "protect_whitelist" => {
                    self.protect_whitelist = val
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                "deferrable_whitelist" => {
                    self.deferrable_whitelist = val
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                _ => warnings.push(format!("{source}:{line_no}: unknown key '{key}'")),
            }
            if bad {
                warnings.push(format!(
                    "{source}:{line_no}: invalid value '{val}' for '{key}'"
                ));
            }
        }
    }

    pub fn effective_thresholds(&self, total_mb: u64) -> EffectiveThresholds {
        let total = if total_mb == 0 { 16_384 } else { total_mb };
        fn auto(value: u64, pct: u64, min: u64, max: u64, total: u64) -> u64 {
            if value != 0 {
                value
            } else {
                total
                    .saturating_mul(pct)
                    .saturating_div(100)
                    .clamp(min, max)
            }
        }
        let (cold_pct, pageout_pct, pregame_pct, cold_max, pageout_max, pregame_max) =
            match self.aggressiveness {
                Aggressiveness::Balanced => (34, 22, 44, 12_288, 8_192, 16_384),
                Aggressiveness::Aggressive => (40, 28, 50, 16_384, 12_288, 24_576),
                Aggressiveness::Extreme => (46, 34, 56, 24_576, 16_384, 32_768),
            };
        let mut cold = auto(self.low_mem_cold_mb, cold_pct, 768, cold_max, total);
        if self.low_mem_cold_mb == 0 {
            let min = MIN_COLD_MB.max(self.low_mem_pageout_mb.saturating_add(1));
            let max = if self.pregame_flush_avail_mb == 0 {
                MAX_COLD_MB
            } else {
                MAX_COLD_MB.min(self.pregame_flush_avail_mb)
            };
            if min <= max {
                cold = cold.clamp(min, max);
            }
        }
        let mut pageout = auto(
            self.low_mem_pageout_mb,
            pageout_pct,
            512,
            pageout_max,
            total,
        );
        let mut pregame = auto(
            self.pregame_flush_avail_mb,
            pregame_pct,
            1_024,
            pregame_max,
            total,
        );
        if self.low_mem_pageout_mb == 0 {
            pageout = pageout.min(cold.saturating_mul(3) / 4).max(256);
        }
        if self.pregame_flush_avail_mb == 0 {
            pregame = pregame.max(cold);
        }
        EffectiveThresholds {
            low_mem_cold_mb: cold,
            low_mem_pageout_mb: pageout,
            pregame_flush_avail_mb: pregame,
        }
    }

    pub fn effective_madv_batch_mb(&self) -> u64 {
        match self.aggressiveness {
            Aggressiveness::Balanced => self.madv_batch_mb,
            Aggressiveness::Aggressive => self.madv_batch_mb.saturating_mul(2).min(512),
            Aggressiveness::Extreme => self.madv_batch_mb.saturating_mul(4).min(1_024),
        }
    }

    pub fn effective_madv_pregame_mb(&self) -> u64 {
        match self.aggressiveness {
            Aggressiveness::Balanced => self.madv_pregame_mb,
            Aggressiveness::Aggressive => self.madv_pregame_mb.saturating_mul(2).min(768),
            Aggressiveness::Extreme => self.madv_pregame_mb.saturating_mul(3).min(1_024),
        }
    }

    pub fn effective_madv_max_mb(&self) -> u64 {
        match self.aggressiveness {
            Aggressiveness::Balanced => self.madv_max_mb,
            Aggressiveness::Aggressive => self.madv_max_mb.saturating_mul(2).min(1_024),
            Aggressiveness::Extreme => self.madv_max_mb.saturating_mul(3).min(1_536),
        }
    }

    pub fn effective_min_rss_kb(&self) -> u64 {
        match self.aggressiveness {
            Aggressiveness::Balanced => self.min_rss_kb,
            Aggressiveness::Aggressive => (self.min_rss_kb.saturating_mul(5) / 8).max(16_384),
            Aggressiveness::Extreme => (self.min_rss_kb.saturating_mul(3) / 10).max(16_384),
        }
    }

    pub fn effective_psi_memory_some10_threshold(&self) -> f64 {
        match self.aggressiveness {
            Aggressiveness::Balanced => self.psi_memory_some10_threshold,
            Aggressiveness::Aggressive => (self.psi_memory_some10_threshold * 0.6).max(0.5),
            Aggressiveness::Extreme => (self.psi_memory_some10_threshold * 0.3).max(0.5),
        }
    }

    pub fn effective_clean_max_age_days(&self) -> u64 {
        match self.aggressiveness {
            Aggressiveness::Balanced => self.clean_max_age_days,
            Aggressiveness::Aggressive => self.clean_max_age_days.min(7),
            Aggressiveness::Extreme => self.clean_max_age_days.min(3),
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();
        if self.idle_poll_ms < self.active_poll_ms {
            errs.push(format!(
                "idle_poll_ms ({}) must be >= active_poll_ms ({})",
                self.idle_poll_ms, self.active_poll_ms
            ));
        }
        if self.low_mem_cold_mb != 0
            && self.low_mem_pageout_mb != 0
            && self.low_mem_cold_mb <= self.low_mem_pageout_mb
        {
            errs.push(format!(
                "low_mem_cold_mb ({}) must be > low_mem_pageout_mb ({})",
                self.low_mem_cold_mb, self.low_mem_pageout_mb
            ));
        }
        if self.pregame_flush_avail_mb != 0
            && self.low_mem_cold_mb != 0
            && self.pregame_flush_avail_mb < self.low_mem_cold_mb
        {
            errs.push(format!(
                "pregame_flush_avail_mb ({}) must be >= low_mem_cold_mb ({})",
                self.pregame_flush_avail_mb, self.low_mem_cold_mb
            ));
        }
        if self.low_mem_cold_mb == 0 {
            if self.low_mem_pageout_mb >= MAX_COLD_MB {
                errs.push(format!(
                    "low_mem_pageout_mb ({}) must be < {MAX_COLD_MB} when low_mem_cold_mb is auto",
                    self.low_mem_pageout_mb
                ));
            } else if self.pregame_flush_avail_mb != 0
                && self.pregame_flush_avail_mb <= self.low_mem_pageout_mb
            {
                errs.push(format!(
                    "pregame_flush_avail_mb ({}) must be > low_mem_pageout_mb ({}) when low_mem_cold_mb is auto",
                    self.pregame_flush_avail_mb, self.low_mem_pageout_mb
                ));
            }
        }
        if self.madv_max_mb < self.madv_batch_mb {
            errs.push(format!(
                "madv_max_mb ({}) must be >= madv_batch_mb ({})",
                self.madv_max_mb, self.madv_batch_mb
            ));
        }
        if self.psi_memory_some10_threshold <= 0.0 || self.psi_memory_some10_threshold > 100.0 {
            errs.push(format!(
                "psi_memory_some10_threshold ({:.2}) must be in (0.0, 100.0]",
                self.psi_memory_some10_threshold
            ));
        }
        if self.net_bufferbloat_guard && !self.enable_network_guard {
            errs.push("net_bufferbloat_guard requires enable_network_guard = true".to_string());
        }
        if self.net_bufferbloat_guard && (self.net_up_mbps == 0 || self.net_down_mbps == 0) {
            errs.push(
                "net_bufferbloat_guard requires net_up_mbps and net_down_mbps > 0".to_string(),
            );
        }
        if !self.net_probe_target.is_empty() && parse_probe_target(&self.net_probe_target).is_none()
        {
            errs.push(format!(
                "net_probe_target ({}) must be empty or host:port",
                self.net_probe_target
            ));
        }
        errs
    }

    pub(crate) fn validate_with_warnings<'a>(
        &self,
        parse_warnings: &'a [String],
    ) -> Result<(), (&'a [String], Vec<String>)> {
        let invariant_errors = self.validate();
        if parse_warnings.is_empty() && invariant_errors.is_empty() {
            Ok(())
        } else {
            Err((parse_warnings, invariant_errors))
        }
    }

    pub fn load_strict() -> Result<(Self, Vec<String>), Vec<String>> {
        let (cfg, parse_warnings) = Self::load();
        let mut errs = parse_warnings;
        errs.extend(cfg.validate());
        if errs.is_empty() {
            Ok((cfg, Vec::new()))
        } else {
            Err(errs)
        }
    }

    pub fn dump(&self) -> String {
        format!(
            concat!(
                "aggressiveness = {}\n",
                "active_poll_ms = {}\n",
                "idle_poll_ms = {}\n",
                "helper_timeout_ms = {}\n",
                "madv_batch_mb = {}\n",
                "madv_pregame_mb = {}\n",
                "madv_max_mb = {}\n",
                "zram_min_waste_mb = {}\n",
                "min_rss_kb = {}\n",
                "clean_max_age_days = {}\n",
                "psi_memory_some10_threshold = {:.2}\n",
                "low_mem_cold_mb = {}\n",
                "low_mem_pageout_mb = {}\n",
                "pregame_flush_avail_mb = {}\n",
                "gpu_profile = {}\n",
                "dma_latency_us = {}\n",
                "gaming_watermark_scale = {}\n",
                "enable_madv_cold = {}\n",
                "enable_madv_pageout = {}\n",
                "enable_zram_compact = {}\n",
                "enable_zram_recompress = {}\n",
                "enable_epp = {}\n",
                "enable_gpu_boost = {}\n",
                "enable_dma_latency = {}\n",
                "enable_thp_tuning = {}\n",
                "enable_cgroup_freeze = {}\n",
                "enable_battery_guard = {}\n",
                "enable_shader_warmup = {}\n",
                "enable_ready_room = {}\n",
                "enable_janitor = {}\n",
                "enable_topology_steering = {}\n",
                "enable_notify = {}\n",
                "enable_network_guard = {}\n",
                "net_priority = {}\n",
                "net_wifi_latency = {}\n",
                "net_rps_steering = {}\n",
                "net_bufferbloat_guard = {}\n",
                "net_up_mbps = {}\n",
                "net_down_mbps = {}\n",
                "net_probe_target = {}\n",
                "dry_run = {}\n",
                "doctor_require = {}\n",
                "game_whitelist = {}\n",
                "protect_whitelist = {}\n",
                "deferrable_whitelist = {}\n",
            ),
            self.aggressiveness.as_str(),
            self.active_poll_ms,
            self.idle_poll_ms,
            self.helper_timeout_ms,
            self.madv_batch_mb,
            self.madv_pregame_mb,
            self.madv_max_mb,
            self.zram_min_waste_mb,
            self.min_rss_kb,
            self.clean_max_age_days,
            self.psi_memory_some10_threshold,
            self.low_mem_cold_mb,
            self.low_mem_pageout_mb,
            self.pregame_flush_avail_mb,
            self.gpu_profile,
            self.dma_latency_us,
            self.gaming_watermark_scale,
            self.enable_madv_cold,
            self.enable_madv_pageout,
            self.enable_zram_compact,
            self.enable_zram_recompress,
            self.enable_epp,
            self.enable_gpu_boost,
            self.enable_dma_latency,
            self.enable_thp_tuning,
            self.enable_cgroup_freeze,
            self.enable_battery_guard,
            self.enable_shader_warmup,
            self.enable_ready_room,
            self.enable_janitor,
            self.enable_topology_steering,
            self.enable_notify,
            self.enable_network_guard,
            self.net_priority,
            self.net_wifi_latency,
            self.net_rps_steering,
            self.net_bufferbloat_guard,
            self.net_up_mbps,
            self.net_down_mbps,
            self.net_probe_target,
            self.dry_run,
            self.doctor_require.join(", "),
            self.game_whitelist.join(", "),
            self.protect_whitelist.join(", "),
            self.deferrable_whitelist.join(", "),
        )
    }

    pub fn render_default_conf() -> String {
        format!(
            "# syszen configuration (SIGHUP reload supported)\n\
             # Cross-field invariants checked by `syszen config check`:\n\
             #   idle_poll_ms >= active_poll_ms\n\
             #   pregame_flush_avail_mb >= low_mem_cold_mb > low_mem_pageout_mb\n\
             #   madv_max_mb >= madv_batch_mb\n\n{}",
            Self::default().dump()
        )
    }
}

pub(crate) fn validated_env_dir(value: Option<String>) -> Option<PathBuf> {
    let path = PathBuf::from(value?);
    (path.is_absolute() && path.parent().is_some()).then_some(path)
}

pub(crate) fn env_dir(name: &str) -> Option<PathBuf> {
    validated_env_dir(std::env::var(name).ok())
}

pub fn user_config_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = env_dir("APPDATA") {
            return Some(appdata.join("syszen").join("config"));
        }
    }
    if let Some(xdg) = env_dir("XDG_CONFIG_HOME") {
        return Some(xdg.join("syszen/config"));
    }
    env_dir("HOME").map(|h| h.join(".config/syszen/config"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_and_invalid_config() {
        let mut cfg = Config::default();
        let mut warn = Vec::new();
        cfg.apply_str(
            "
            # comment
            aggressiveness = extreme
            active_poll_ms = 500
            gpu_profile = 4
            dma_latency_us = 18
            enable_cgroup_freeze = false
            enable_thp_tuning = false
            enable_ready_room = false
            enable_janitor = false
            unknown_key = 123
            gaming_watermark_scale = 9999
            game_whitelist = My Game, foo#bar
            protect_whitelist = Helium, Discord
            ",
            "test.conf",
            &mut warn,
        );
        assert_eq!(cfg.aggressiveness, Aggressiveness::Extreme);
        assert_eq!(cfg.active_poll_ms, 500);
        assert_eq!(cfg.gpu_profile, 4);
        assert_eq!(cfg.dma_latency_us, 18);
        assert!(!cfg.enable_cgroup_freeze);
        assert!(!cfg.enable_thp_tuning);
        assert!(!cfg.enable_ready_room);
        assert!(!cfg.enable_janitor);
        assert_eq!(cfg.gaming_watermark_scale, 50); // untouched on invalid range
        assert_eq!(cfg.game_whitelist, ["my game", "foo#bar"]);
        assert_eq!(cfg.protect_whitelist, ["helium", "discord"]);
        assert_eq!(warn.len(), 2);
    }

    #[test]
    fn aggressiveness_profiles_scale_doses() {
        let mut cfg = Config::default();
        assert_eq!(cfg.aggressiveness, Aggressiveness::Aggressive);
        let aggressive = cfg.effective_thresholds(16_384);
        cfg.aggressiveness = Aggressiveness::Balanced;
        let balanced = cfg.effective_thresholds(16_384);
        cfg.aggressiveness = Aggressiveness::Extreme;
        let extreme = cfg.effective_thresholds(16_384);
        assert!(balanced.low_mem_cold_mb < aggressive.low_mem_cold_mb);
        assert!(aggressive.low_mem_cold_mb < extreme.low_mem_cold_mb);
        assert!(balanced.low_mem_pageout_mb < aggressive.low_mem_pageout_mb);
        assert!(aggressive.low_mem_pageout_mb < extreme.low_mem_pageout_mb);
        assert_eq!(cfg.effective_madv_batch_mb(), 512);
        assert_eq!(cfg.effective_clean_max_age_days(), 3);
        let mut warn = Vec::new();
        cfg.apply_str("aggressiveness = reckless", "test.conf", &mut warn);
        assert_eq!(cfg.aggressiveness, Aggressiveness::Extreme);
        assert_eq!(warn.len(), 1);
    }

    #[test]
    fn validate_cross_field_invariants() {
        assert_eq!(validated_env_dir(None), None);
        assert_eq!(validated_env_dir(Some(String::new())), None);
        assert_eq!(validated_env_dir(Some("relative/path".into())), None);
        assert_eq!(validated_env_dir(Some("/".into())), None);
        let temp = std::env::temp_dir();
        assert_eq!(
            validated_env_dir(Some(temp.to_string_lossy().into_owned())),
            Some(temp)
        );
        let mut cfg = Config::default();
        assert!(cfg.validate().is_empty());
        cfg.low_mem_cold_mb = 2000;
        cfg.low_mem_pageout_mb = 3000;
        cfg.idle_poll_ms = 500;
        cfg.active_poll_ms = 1000;
        let errs = cfg.validate();
        assert_eq!(errs.len(), 2);
        cfg.pregame_flush_avail_mb = 1000;
        assert_eq!(cfg.validate().len(), 3);
    }

    #[test]
    fn auto_thresholds_scale_by_ram() {
        let cfg = Config::default();
        let e8 = cfg.effective_thresholds(8_192);
        let e16 = cfg.effective_thresholds(16_384);
        let e64 = cfg.effective_thresholds(65_536);
        assert!(e8.low_mem_pageout_mb < e8.low_mem_cold_mb);
        assert!(e8.low_mem_cold_mb <= e8.pregame_flush_avail_mb);
        // Default profile is aggressive: earlier reclaim than balanced.
        assert!(e16.low_mem_cold_mb > 6000 && e16.low_mem_cold_mb < 7000);
        assert_eq!(e64.low_mem_cold_mb, 16_384);
    }

    #[test]
    fn config_regression_auto_cold_respects_manual_bounds() {
        for aggressiveness in [
            Aggressiveness::Balanced,
            Aggressiveness::Aggressive,
            Aggressiveness::Extreme,
        ] {
            for total_mb in [0, 1, 8_192, 34_085, 65_536, u64::MAX] {
                let automatic_cold = Config {
                    aggressiveness,
                    ..Config::default()
                }
                .effective_thresholds(total_mb)
                .low_mem_cold_mb;

                for (pageout, pregame, cold) in [
                    (0, 512, 512),
                    (511, 512, 512),
                    (512, 513, 513),
                    (0, 767, 767),
                    (40_000, 0, 40_001),
                    (65_535, 0, 65_536),
                    (65_535, 65_536, 65_536),
                    (256, 65_536, automatic_cold),
                ] {
                    let cfg = Config {
                        aggressiveness,
                        low_mem_pageout_mb: pageout,
                        pregame_flush_avail_mb: pregame,
                        ..Config::default()
                    };
                    assert!(cfg.validate().is_empty(), "{cfg:?}");
                    let effective = cfg.effective_thresholds(total_mb);
                    assert_eq!(
                        effective.low_mem_cold_mb, cold,
                        "{aggressiveness:?}, {total_mb} MB RAM, pageout={pageout}, pregame={pregame}"
                    );
                    if pageout != 0 {
                        assert_eq!(effective.low_mem_pageout_mb, pageout);
                    }
                    if pregame != 0 {
                        assert_eq!(effective.pregame_flush_avail_mb, pregame);
                    }
                    assert!(effective.pregame_flush_avail_mb >= effective.low_mem_cold_mb);
                    assert!(effective.low_mem_cold_mb > effective.low_mem_pageout_mb);
                }
            }
        }
    }

    #[test]
    fn config_regression_impossible_auto_cold_is_invalid() {
        for (pageout, pregame) in [
            (65_536, 512),
            (65_536, 0),
            (65_537, 65_536),
            (1_024, 512),
            (512, 512),
            (u64::MAX, 0),
        ] {
            let cfg = Config {
                low_mem_pageout_mb: pageout,
                pregame_flush_avail_mb: pregame,
                ..Config::default()
            };
            let effective = cfg.effective_thresholds(34_085);
            assert_eq!(effective.low_mem_pageout_mb, pageout);
            if pregame != 0 {
                assert_eq!(effective.pregame_flush_avail_mb, pregame);
            }
            assert!(
                !cfg.validate().is_empty(),
                "pageout={pageout}, pregame={pregame}"
            );
        }

        // Direct construction can bypass the parser's pregame minimum.
        let cfg = Config {
            pregame_flush_avail_mb: 1,
            ..Config::default()
        };
        assert_eq!(cfg.effective_thresholds(34_085).pregame_flush_avail_mb, 1);
    }

    #[test]
    fn config_regression_manual_cold_and_all_auto_keep_existing_thresholds() {
        for (aggressiveness, expected) in [
            (Aggressiveness::Balanced, (12_288, 8_192, 16_384)),
            (Aggressiveness::Aggressive, (16_384, 12_288, 24_576)),
            (Aggressiveness::Extreme, (24_576, 16_384, 32_768)),
        ] {
            let cfg = Config {
                aggressiveness,
                ..Config::default()
            };
            let effective = cfg.effective_thresholds(65_536);
            assert_eq!(
                (
                    effective.low_mem_cold_mb,
                    effective.low_mem_pageout_mb,
                    effective.pregame_flush_avail_mb,
                ),
                expected,
            );
        }

        for (cold, pageout, pregame, effective_pageout, effective_pregame, valid) in [
            (512, 0, 0, 384, 1_024, true),
            (512, 511, 512, 511, 512, true),
            (512, 512, 512, 512, 512, false),
            (513, 512, 512, 512, 512, false),
            (65_536, 65_535, 0, 65_535, 65_536, true),
        ] {
            let cfg = Config {
                low_mem_cold_mb: cold,
                low_mem_pageout_mb: pageout,
                pregame_flush_avail_mb: pregame,
                ..Config::default()
            };
            assert_eq!(cfg.validate().is_empty(), valid, "{cfg:?}");
            assert_eq!(
                cfg.effective_thresholds(1),
                EffectiveThresholds {
                    low_mem_cold_mb: cold,
                    low_mem_pageout_mb: effective_pageout,
                    pregame_flush_avail_mb: effective_pregame,
                },
            );
        }
    }

    #[test]
    fn config_regression_tab_and_space_start_comments() {
        let mut cfg = Config::default();
        let mut warnings = Vec::new();
        cfg.apply_str(
            "\t# full-line comment\nlow_mem_cold_mb = 512\t# comment\n\
             low_mem_pageout_mb = 511 # comment\n\
             game_whitelist = My Game, foo#bar\t# comment",
            "test.conf",
            &mut warnings,
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(cfg.low_mem_cold_mb, 512);
        assert_eq!(cfg.low_mem_pageout_mb, 511);
        assert_eq!(cfg.game_whitelist, ["my game", "foo#bar"]);
    }

    #[test]
    fn probe_target_parsing_is_strict() {
        assert_eq!(
            parse_probe_target("1.1.1.1:443"),
            Some(("1.1.1.1".to_string(), 443))
        );
        assert_eq!(
            parse_probe_target("[2606:4700:4700::1111]:443"),
            Some(("2606:4700:4700::1111".to_string(), 443))
        );
        assert_eq!(parse_probe_target(""), None);
        assert_eq!(parse_probe_target("example.com:0"), None);
        assert_eq!(parse_probe_target("host with space:443"), None);
        assert_eq!(parse_probe_target("noPort"), None);
        // A bare IPv6 address without brackets must not slip through as a
        // host with a stray colon.
        assert_eq!(parse_probe_target("::1:443"), None);
        assert_eq!(parse_probe_target("fe80::1%eth0:443"), None);
        assert_eq!(
            parse_probe_target("[fe80::1%eth0]:443"),
            Some(("fe80::1%eth0".to_string(), 443))
        );
    }
}
