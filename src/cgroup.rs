use crate::config::Aggressiveness;
use crate::metrics::{parse_psi_str, PsiStats};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeRole {
    Protected,
    Game,
    Background,
    Indexer,
}

/// Owner of an arbiter overlay. Clearing one source must never erase a
/// clamp installed by another subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClampSource {
    Stutter,
    Phase,
    Thermal,
    DynamicMemory,
    Deferrable,
    Freeze,
}

impl ClampSource {
    fn index(self) -> usize {
        match self {
            Self::Stutter => 0,
            Self::Phase => 1,
            Self::Thermal => 2,
            Self::DynamicMemory => 3,
            Self::Deferrable => 4,
            Self::Freeze => 5,
        }
    }
}

const CLAMP_SOURCES: usize = 6;

type IoLatencyPlan = (String, Option<u64>, Option<u64>);
type IoLatencyApplied = (String, Option<u64>, Option<u64>, Option<u64>);
type IoMaxPlan = (String, IoLimits, IoLimits);
type IoMaxApplied = (String, IoLimits, IoLimits, IoLimits);

/// Per-device `io.max` limits. `None` is the kernel's `max` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoLimits {
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
    pub riops: Option<u64>,
    pub wiops: Option<u64>,
}

impl IoLimits {
    pub const UNLIMITED: Self = Self {
        rbps: None,
        wbps: None,
        riops: None,
        wiops: None,
    };

    fn merge_min(self, other: Self) -> Self {
        fn min(a: Option<u64>, b: Option<u64>) -> Option<u64> {
            match (a, b) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        }
        Self {
            rbps: min(self.rbps, other.rbps),
            wbps: min(self.wbps, other.wbps),
            riops: min(self.riops, other.riops),
            wiops: min(self.wiops, other.wiops),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct SavedIoDevice {
    latency_original: Option<u64>,
    latency_written: Option<Option<u64>>,
    latency_foreign: bool,
    latency_unsupported: bool,
    latency_overlay: [Option<u64>; CLAMP_SOURCES],
    max_original: IoLimits,
    max_written: Option<IoLimits>,
    max_foreign: bool,
    max_unsupported: bool,
    max_overlay: [Option<IoLimits>; CLAMP_SOURCES],
}

#[derive(Clone, Debug, Default)]
struct SavedScope {
    cpu_weight: Option<String>,
    io_weight: Option<String>,
    cpu_idle: Option<String>,
    cpu_uclamp_min: Option<String>,
    cpu_uclamp_max: Option<String>,
    memory_low: Option<String>,
    memory_high: Option<String>,
    cgroup_freeze: Option<String>,
    cpuset_saved: Option<Option<String>>,
    cpuset_written: Option<String>,
    memory_high_dynamic: bool,
    written: [Option<String>; 8],
    foreign_mask: u8,
    base: [Option<String>; 8],
    overlay: [[Option<String>; CLAMP_SOURCES]; 8],
    io_devices: HashMap<String, SavedIoDevice>,
}

const FIELD_NAMES: [&str; 8] = [
    "cpu.weight",
    "io.weight",
    "cpu.idle",
    "cpu.uclamp.min",
    "cpu.uclamp.max",
    "memory.low",
    "memory.high",
    "cgroup.freeze",
];
const FIELD_DEFAULTS: [&str; 8] = ["100", "100", "0", "0.00", "max", "0", "max", "0"];

struct PlannedWrite {
    index: usize,
    name: &'static str,
    before: Option<String>,
    desired: String,
}

/// Monotonic per-scope counters. Policy stores two of these and attributes
/// pressure from deltas, never from lifetime totals or process RSS alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeCounters {
    pub cpu_psi_some_us: u64,
    pub cpu_psi_full_us: u64,
    pub memory_psi_some_us: u64,
    pub memory_psi_full_us: u64,
    pub io_psi_some_us: u64,
    pub io_psi_full_us: u64,
    pub cpu_usage_us: u64,
    pub cpu_throttled_us: u64,
    pub cpu_nr_throttled: u64,
    pub memory_current_bytes: u64,
    pub memory_high_events: u64,
    pub memory_max_events: u64,
    pub memory_oom_events: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub io_read_ops: u64,
    pub io_write_ops: u64,
}

pub struct CgroupManager {
    root: PathBuf,
    total_ram: u64,
    saved: HashMap<PathBuf, SavedScope>,
    cpuset_disabled: bool,
}

impl Default for CgroupManager {
    fn default() -> Self {
        Self::with_root(PathBuf::from("/sys/fs/cgroup"))
    }
}

impl CgroupManager {
    pub fn with_root(root: PathBuf) -> Self {
        let total_ram = total_ram_bytes();
        Self::with_root_and_ram(root, total_ram)
    }

    pub fn with_root_and_ram(root: PathBuf, total_ram: u64) -> Self {
        Self {
            root,
            total_ram,
            saved: HashMap::new(),
            cpuset_disabled: false,
        }
    }

    pub fn cgroup_dir(&self, rel_cgroup: &str) -> Option<PathBuf> {
        let stripped = rel_cgroup.trim_start_matches('/');
        if !valid_rel_cgroup(stripped) {
            return None;
        }
        let dir = self.root.join(stripped);
        if self.root == Path::new("/sys/fs/cgroup")
            && (!stripped.contains("/app.slice/") || !stripped.ends_with(".scope"))
        {
            return None;
        }
        Some(dir)
    }

    pub fn apply_role(
        &mut self,
        rel_cgroup: &str,
        role: ScopeRole,
        gaming_active: bool,
        allow_freeze_indexer: bool,
        total_ram_bytes: u64,
    ) -> io::Result<()> {
        self.apply_role_tuned(
            rel_cgroup,
            role,
            gaming_active,
            allow_freeze_indexer,
            total_ram_bytes,
            None,
            false,
            Aggressiveness::Balanced,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_role_tuned(
        &mut self,
        rel_cgroup: &str,
        role: ScopeRole,
        gaming_active: bool,
        allow_freeze_indexer: bool,
        total_ram_bytes: u64,
        game_low_override: Option<u64>,
        thermal_throttled: bool,
        aggressiveness: Aggressiveness,
    ) -> io::Result<()> {
        if total_ram_bytes > 0 {
            self.total_ram = total_ram_bytes;
        }
        let dir = self.dir_or_err(rel_cgroup)?;
        let total = if self.total_ram == 0 {
            8 * 1024 * 1024 * 1024
        } else {
            self.total_ram
        };
        let saved = self.ensure_saved(&dir);
        let reserve = (2 * 1024 * 1024 * 1024u64).min(total / 3);
        let max_low_budget = total.saturating_sub(reserve);
        let mut writes: Vec<(&str, String)> = Vec::new();
        match role {
            ScopeRole::Protected => {
                let low = (total / 32)
                    .clamp(64 * 1024 * 1024, 512 * 1024 * 1024)
                    .min(max_low_budget);
                let (cpu_weight, io_weight, uclamp, thermal_uclamp) = match aggressiveness {
                    Aggressiveness::Balanced => ("400", "300", "15.00", "7.50"),
                    Aggressiveness::Aggressive => ("600", "500", "25.00", "12.50"),
                    Aggressiveness::Extreme => ("800", "700", "40.00", "20.00"),
                };
                let uclamp = if thermal_throttled {
                    thermal_uclamp
                } else {
                    uclamp
                };
                writes.push(("cpu.uclamp.min", uclamp.to_string()));
                writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                writes.push(("cpu.weight", cpu_weight.to_string()));
                writes.push(("io.weight", io_weight.to_string()));
                writes.push(("cpu.idle", "0".to_string()));
                writes.push(("memory.low", low.to_string()));
                writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                writes.push(("cgroup.freeze", "0".to_string()));
            }
            ScopeRole::Game => {
                let default_low = (total / 16).clamp(128 * 1024 * 1024, 1024 * 1024 * 1024);
                let low = game_low_override
                    .unwrap_or(default_low)
                    .clamp(128 * 1024 * 1024, max_low_budget.max(128 * 1024 * 1024));
                let (cpu_weight, io_weight, uclamp, thermal_uclamp) = match aggressiveness {
                    Aggressiveness::Balanced => ("600", "500", "25.00", "12.50"),
                    Aggressiveness::Aggressive => ("900", "800", "40.00", "20.00"),
                    Aggressiveness::Extreme => ("1200", "1000", "60.00", "30.00"),
                };
                let uclamp = if thermal_throttled {
                    thermal_uclamp
                } else {
                    uclamp
                };
                writes.push(("cpu.uclamp.min", uclamp.to_string()));
                writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                writes.push(("cpu.weight", cpu_weight.to_string()));
                writes.push(("io.weight", io_weight.to_string()));
                writes.push(("cpu.idle", "0".to_string()));
                writes.push(("memory.low", low.to_string()));
                writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                writes.push(("cgroup.freeze", "0".to_string()));
            }
            ScopeRole::Background => {
                let (cpu_idle, cpu_weight, io_weight, uclamp_max, memory_divisor) =
                    match aggressiveness {
                        Aggressiveness::Balanced => ("0", "20", "20", "50.00", 4),
                        Aggressiveness::Aggressive => ("0", "5", "5", "25.00", 6),
                        Aggressiveness::Extreme => ("1", "1", "1", "10.00", 8),
                    };
                writes.push(("cpu.uclamp.min", saved_or(&saved.cpu_uclamp_min, "0.00")));
                writes.push(("memory.low", saved_or(&saved.memory_low, "0")));
                // Linux has no reliable visible-window signal here, so an
                // ordinary Background scope may be the app in front of the
                // user. cpu.idle for that role is therefore gaming-only;
                // indexers keep it in every mode.
                writes.push((
                    "cpu.idle",
                    if gaming_active { cpu_idle } else { "0" }.to_string(),
                ));
                writes.push(("cgroup.freeze", "0".to_string()));
                if gaming_active {
                    let mem_high_bytes = ((total / memory_divisor) / 4096).max(1) * 4096;
                    writes.push(("cpu.weight", cpu_weight.to_string()));
                    writes.push(("io.weight", io_weight.to_string()));
                    writes.push(("cpu.uclamp.max", uclamp_max.to_string()));
                    writes.push(("memory.high", mem_high_bytes.to_string()));
                } else {
                    writes.push(("cpu.weight", saved_or(&saved.cpu_weight, "100")));
                    writes.push(("io.weight", saved_or(&saved.io_weight, "100")));
                    writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                    writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                }
            }
            ScopeRole::Indexer => {
                let (cpu_weight, io_weight, uclamp_max) = match aggressiveness {
                    Aggressiveness::Balanced => {
                        ("10", "10", saved_or(&saved.cpu_uclamp_max, "max"))
                    }
                    Aggressiveness::Aggressive => ("5", "5", "25.00".to_string()),
                    Aggressiveness::Extreme => ("1", "1", "10.00".to_string()),
                };
                writes.push(("cpu.idle", "1".to_string()));
                writes.push(("cpu.weight", cpu_weight.to_string()));
                writes.push(("io.weight", io_weight.to_string()));
                writes.push(("cpu.uclamp.min", saved_or(&saved.cpu_uclamp_min, "0.00")));
                writes.push(("cpu.uclamp.max", uclamp_max));
                writes.push(("memory.low", saved_or(&saved.memory_low, "0")));
                writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                let freeze = if gaming_active && allow_freeze_indexer {
                    "1"
                } else {
                    "0"
                };
                writes.push(("cgroup.freeze", freeze.to_string()));
            }
        }
        // Role values are the base layer. Phase may relax or boost that
        // base; every other source can only restrict it. Overlays survive
        // periodic role reapplies until their owner clears them.
        let mut base_updates = Vec::new();
        if let Some(scope) = self.saved.get(&dir) {
            for (name, desired) in &mut writes {
                if let Some(index) = field_index(name) {
                    if scope.base[index].as_deref() != Some(desired.as_str()) {
                        base_updates.push((index, desired.clone()));
                    }
                    *desired = effective_value(scope, index, None, None, desired);
                }
            }
        }
        self.apply_fields(&dir, &writes, false)?;
        if let Some(scope) = self.saved.get_mut(&dir) {
            for (index, desired) in base_updates {
                scope.base[index] = Some(desired);
            }
        }
        Ok(())
    }

    pub fn set_memory_high(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        bytes: Option<u64>,
    ) -> io::Result<()> {
        let dir = self.dir_or_err(rel_cgroup)?;
        let saved = self.ensure_saved(&dir);
        let index = field_index("memory.high").unwrap_or(6);
        let candidate = bytes.map(|value| value.max(16 * 1024 * 1024).to_string());
        let base = saved.base[index]
            .clone()
            .unwrap_or_else(|| saved_or(&saved.memory_high, "max"));
        let desired = effective_value(saved, index, Some(source), candidate.as_deref(), &base);
        match self.apply_fields(&dir, &[("memory.high", desired)], true) {
            Ok(()) => {
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.overlay[index][source.index()] = candidate;
                    entry.memory_high_dynamic =
                        entry.overlay[index][ClampSource::DynamicMemory.index()].is_some();
                }
                Ok(())
            }
            Err(error) => {
                if self.field_foreign(&dir, index) {
                    if let Some(entry) = self.saved.get_mut(&dir) {
                        entry.overlay[index][source.index()] = None;
                        entry.memory_high_dynamic =
                            entry.overlay[index][ClampSource::DynamicMemory.index()].is_some();
                    }
                }
                Err(error)
            }
        }
    }

    pub fn set_cpu_weight(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        weight: Option<u32>,
    ) -> io::Result<()> {
        self.set_weight_file(rel_cgroup, "cpu.weight", source, weight, |s| &s.cpu_weight)
    }

    pub fn set_io_weight(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        weight: Option<u32>,
    ) -> io::Result<()> {
        self.set_weight_file(rel_cgroup, "io.weight", source, weight, |s| &s.io_weight)
    }

    /// Current arbiter weight without the temporary Stutter overlay.
    /// Policy uses it to avoid recording a clamp experiment that cannot
    /// change the already-effective value.
    pub fn effective_weight(&self, rel_cgroup: &str, cpu: bool) -> Option<u32> {
        let dir = self.cgroup_dir(rel_cgroup)?;
        let scope = self.saved.get(&dir)?;
        let index = if cpu { 0 } else { 1 };
        let mut best = scope.overlay[index][ClampSource::Phase.index()]
            .clone()
            .unwrap_or_else(|| base_value(scope, index));
        for (slot, overlay) in scope.overlay[index].iter().enumerate() {
            if slot == ClampSource::Phase.index() || slot == ClampSource::Stutter.index() {
                continue;
            }
            if let Some(value) = overlay {
                if overlay_wins(index, value, &best) {
                    best = value.clone();
                }
            }
        }
        best.split_whitespace().last()?.parse().ok()
    }

    pub fn set_cpu_idle(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        idle: Option<bool>,
    ) -> io::Result<()> {
        self.set_bool_field(rel_cgroup, "cpu.idle", source, idle)
    }

    pub fn set_freeze(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        frozen: Option<bool>,
    ) -> io::Result<()> {
        self.set_bool_field(rel_cgroup, "cgroup.freeze", source, frozen)
    }

    fn set_bool_field(
        &mut self,
        rel_cgroup: &str,
        file: &'static str,
        source: ClampSource,
        value: Option<bool>,
    ) -> io::Result<()> {
        let dir = self.dir_or_err(rel_cgroup)?;
        self.ensure_saved(&dir);
        if !dir.join(file).exists() {
            if let Some(scope) = self.saved.get_mut(&dir) {
                if let Some(index) = field_index(file) {
                    scope.overlay[index][source.index()] = None;
                }
            }
            return Ok(());
        }
        let index = field_index(file)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unmanaged cgroup field"))?;
        let candidate = value.map(|value| if value { "1" } else { "0" }.to_string());
        let Some(scope) = self.saved.get(&dir) else {
            return Err(io::Error::other("saved cgroup scope is unavailable"));
        };
        let base = base_value(scope, index);
        let desired = effective_value(scope, index, Some(source), candidate.as_deref(), &base);
        match self.apply_fields(&dir, &[(file, desired)], true) {
            Ok(()) => {
                if let Some(scope) = self.saved.get_mut(&dir) {
                    scope.overlay[index][source.index()] = candidate;
                }
                Ok(())
            }
            Err(error) => {
                if self.field_foreign(&dir, index) {
                    if let Some(scope) = self.saved.get_mut(&dir) {
                        scope.overlay[index][source.index()] = None;
                    }
                }
                Err(error)
            }
        }
    }

    /// Devices known for this scope from accounted IO or existing nested-keyed
    /// configuration. Policy unions these across scopes: a game that has not
    /// issued IO yet may have no `io.stat` line of its own.
    pub fn io_devices(&self, rel_cgroup: &str) -> Vec<String> {
        self.dir_or_err(rel_cgroup)
            .map(|dir| io_devices_in_dir(&dir))
            .unwrap_or_default()
    }

    /// Install or clear one owner's `io.latency` target on each device.
    /// Returns how many devices now carry the effective target. Missing or
    /// unsupported `io.latency` is a fallback signal (`Ok(0)`), not a reason
    /// to fail the whole governor transaction.
    pub fn set_io_latency(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        target_us: Option<u64>,
        devices: &[String],
    ) -> io::Result<usize> {
        let dir = self.dir_or_err(rel_cgroup)?;
        self.ensure_saved(&dir);
        let candidate = target_us
            .filter(|value| *value > 0)
            .map(|value| value.clamp(1_000, 1_000_000));
        self.apply_io_latency_dir(&dir, source, candidate, devices)
    }

    /// Install or clear one owner's per-device `io.max` caps. Existing caps
    /// are never relaxed: the effective value is the component-wise minimum
    /// of the original configuration and every active overlay.
    pub fn set_io_max(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        limits: Option<IoLimits>,
        devices: &[String],
    ) -> io::Result<usize> {
        if limits.is_some_and(|limits| {
            [limits.rbps, limits.wbps, limits.riops, limits.wiops]
                .into_iter()
                .any(|value| value == Some(0))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "io.max limits must be positive or max",
            ));
        }
        let dir = self.dir_or_err(rel_cgroup)?;
        self.ensure_saved(&dir);
        self.apply_io_max_dir(&dir, source, limits, devices)
    }

    fn set_weight_file(
        &mut self,
        rel_cgroup: &str,
        file: &'static str,
        source: ClampSource,
        weight: Option<u32>,
        saved_field: fn(&SavedScope) -> &Option<String>,
    ) -> io::Result<()> {
        let dir = self.dir_or_err(rel_cgroup)?;
        let saved = self.ensure_saved(&dir);
        let index = field_index(file)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unmanaged cgroup field"))?;
        let candidate = weight.map(|w| w.clamp(1, 10_000).to_string());
        let base = saved.base[index]
            .clone()
            .unwrap_or_else(|| saved_or(saved_field(saved), "100"));
        let desired = effective_value(saved, index, Some(source), candidate.as_deref(), &base);
        match self.apply_fields(&dir, &[(file, desired)], true) {
            Ok(()) => {
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.overlay[index][source.index()] = candidate;
                }
                Ok(())
            }
            Err(error) => {
                if self.field_foreign(&dir, index) {
                    if let Some(entry) = self.saved.get_mut(&dir) {
                        entry.overlay[index][source.index()] = None;
                    }
                }
                Err(error)
            }
        }
    }

    pub fn read_io_pressure(&self, rel_cgroup: &str) -> Option<PsiStats> {
        let dir = self.dir_or_err(rel_cgroup).ok()?;
        let text = fs::read_to_string(dir.join("io.pressure")).ok()?;
        text.contains("full").then(|| parse_psi_str(&text))
    }

    pub fn read_scope_counters(&self, rel_cgroup: &str) -> Option<ScopeCounters> {
        let dir = self.dir_or_err(rel_cgroup).ok()?;
        let pressure = |name: &str| {
            fs::read_to_string(dir.join(name))
                .map(|text| parse_psi_str(&text))
                .unwrap_or_default()
        };
        let cpu = pressure("cpu.pressure");
        let memory = pressure("memory.pressure");
        let io_pressure = pressure("io.pressure");
        let mut out = ScopeCounters {
            cpu_psi_some_us: cpu.some_total_us,
            cpu_psi_full_us: cpu.full_total_us,
            memory_psi_some_us: memory.some_total_us,
            memory_psi_full_us: memory.full_total_us,
            io_psi_some_us: io_pressure.some_total_us,
            io_psi_full_us: io_pressure.full_total_us,
            memory_current_bytes: read_trim(&dir, "memory.current")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
            ..ScopeCounters::default()
        };
        read_keyed_u64(&dir, "cpu.stat", |key, value| match key {
            "usage_usec" => out.cpu_usage_us = value,
            "throttled_usec" => out.cpu_throttled_us = value,
            "nr_throttled" => out.cpu_nr_throttled = value,
            _ => {}
        });
        read_keyed_u64(&dir, "memory.events", |key, value| match key {
            "high" => out.memory_high_events = value,
            "max" => out.memory_max_events = value,
            "oom" => out.memory_oom_events = value,
            _ => {}
        });
        if let Ok(text) = fs::read_to_string(dir.join("io.stat")) {
            for token in text.split_whitespace() {
                let Some((key, value)) = token.split_once('=') else {
                    continue;
                };
                let Ok(value) = value.parse::<u64>() else {
                    continue;
                };
                let target = match key {
                    "rbytes" => &mut out.io_read_bytes,
                    "wbytes" => &mut out.io_write_bytes,
                    "rios" => &mut out.io_read_ops,
                    "wios" => &mut out.io_write_ops,
                    _ => continue,
                };
                *target = target.saturating_add(value);
            }
        }
        Some(out)
    }

    pub fn effective_cpuset_str(&self, rel_cgroup: &str) -> Option<String> {
        if self.cpuset_disabled {
            return None;
        }
        let dir = self.dir_or_err(rel_cgroup).ok()?;
        read_trim(&dir, "cpuset.cpus.effective")
    }

    /// Apply or release a topology cpuset. `Ok(true)` means the requested
    /// state is ours or already restored; `Ok(false)` means foreign,
    /// unsupported or vanished state was respected and nothing was written.
    pub fn set_cpuset_cpus(&mut self, rel_cgroup: &str, list: Option<&str>) -> io::Result<bool> {
        let dir = match self.dir_or_err(rel_cgroup) {
            Ok(dir) => dir,
            Err(error) if list.is_none() && error.kind() == io::ErrorKind::NotFound => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        if !dir.join("cpuset.cpus").exists() {
            if list.is_none() {
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.cpuset_saved = None;
                    entry.cpuset_written = None;
                }
            }
            return Ok(false);
        }
        let _ = self.ensure_saved(&dir);
        match list {
            Some(val) => {
                if self.cpuset_disabled {
                    return Ok(false);
                }
                let trimmed = val.trim();
                let current = read_trim(&dir, "cpuset.cpus");
                let mut foreign = false;
                let mut already = false;
                if let Some(entry) = self.saved.get_mut(&dir) {
                    if entry.cpuset_saved.is_none() {
                        if current.is_some() {
                            foreign = true;
                        } else {
                            entry.cpuset_saved = Some(None);
                        }
                    } else if entry.cpuset_written.as_deref() != current.as_deref() {
                        foreign = !(entry.cpuset_written.is_none() && current.is_none());
                        if foreign {
                            entry.cpuset_saved = None;
                            entry.cpuset_written = None;
                        }
                    }
                    already = entry.cpuset_written.as_deref() == Some(trimmed)
                        && current.as_deref() == Some(trimmed);
                }
                if foreign {
                    return Ok(false);
                }
                if already {
                    return Ok(true);
                }
                if let Err(e) = fs::write(dir.join("cpuset.cpus"), trimmed) {
                    if matches!(
                        e.raw_os_error(),
                        Some(13 | 95) // EACCES | EOPNOTSUPP when controller is unconfigured globally
                    ) {
                        self.cpuset_disabled = true;
                    }
                    return Err(e);
                }
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.cpuset_written = Some(trimmed.to_string());
                }
                Ok(true)
            }
            None => {
                let Some(entry) = self.saved.get_mut(&dir) else {
                    return Ok(true);
                };
                match restore_cpuset_field(&dir, entry) {
                    Ok(restored) => {
                        entry.cpuset_saved = None;
                        entry.cpuset_written = None;
                        Ok(restored)
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    pub fn read_memory_current_bytes(&self, rel_cgroup: &str) -> Option<u64> {
        let dir = self.dir_or_err(rel_cgroup).ok()?;
        read_trim(&dir, "memory.current")?.parse::<u64>().ok()
    }

    pub fn read_memory_high_bytes(&self, rel_cgroup: &str) -> Option<u64> {
        let dir = self.dir_or_err(rel_cgroup).ok()?;
        let val = read_trim(&dir, "memory.high")?;
        if val == "max" {
            Some(u64::MAX)
        } else {
            val.parse::<u64>().ok()
        }
    }

    pub fn read_scope_snapshot(
        &self,
        rel_cgroup: &str,
        kind: &str,
        boosted: bool,
        clamped: bool,
    ) -> Option<crate::state::ScopeSnapshot> {
        let dir = self.dir_or_err(rel_cgroup).ok()?;
        let unit = rel_cgroup
            .rsplit('/')
            .next()
            .unwrap_or(rel_cgroup)
            .to_string();
        let mem_cur = read_trim(&dir, "memory.current")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            / 1024;
        let mem_low = read_trim(&dir, "memory.low")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            / 1024;
        let mem_high = match read_trim(&dir, "memory.high").as_deref() {
            Some("max") | None => u64::MAX,
            Some(v) => v.parse::<u64>().unwrap_or(u64::MAX) / 1024,
        };
        let cpu_weight = read_trim(&dir, "cpu.weight")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(100);
        let uclamp_min_x1000 = read_trim(&dir, "cpu.uclamp.min")
            .and_then(|s| s.parse::<f64>().ok())
            .map(|f| (f * 1000.0).round() as u32)
            .unwrap_or(0);
        let io_weight = read_trim(&dir, "io.weight")
            .and_then(|s| {
                s.split_whitespace()
                    .last()
                    .and_then(|n| n.parse::<u32>().ok())
            })
            .unwrap_or(100);
        Some(crate::state::ScopeSnapshot {
            unit,
            kind: kind.to_string(),
            memory_current_kb: mem_cur,
            memory_low_kb: mem_low,
            memory_high_kb: mem_high,
            cpu_weight,
            uclamp_min_x1000,
            io_weight,
            boosted,
            clamped,
        })
    }

    pub fn try_reclaim_bytes(&mut self, rel_cgroup: &str, bytes: u64) -> bool {
        if bytes == 0 {
            return false;
        }
        let Ok(dir) = self.dir_or_err(rel_cgroup) else {
            return false;
        };
        fs::write(dir.join("memory.reclaim"), format!("{bytes}\n")).is_ok()
    }

    pub fn restore_dir(&mut self, rel_cgroup: &str) -> io::Result<()> {
        let dir = self.cgroup_dir(rel_cgroup).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid relative cgroup path")
        })?;
        if let Some(saved) = self.saved.remove(&dir) {
            if dir.is_dir() {
                restore_saved(&dir, &saved);
            }
        }
        Ok(())
    }

    pub fn restore_all(&mut self) {
        let saved = std::mem::take(&mut self.saved);
        for (dir, scope) in saved {
            restore_saved(&dir, &scope);
        }
    }

    fn field_foreign(&self, dir: &Path, index: usize) -> bool {
        self.saved
            .get(dir)
            .is_some_and(|scope| scope.foreign_mask & (1 << index) != 0)
    }

    pub fn has_source_overlay(&self, source: ClampSource) -> bool {
        self.saved.values().any(|scope| {
            scope
                .overlay
                .iter()
                .any(|fields| fields[source.index()].is_some())
                || scope.io_devices.values().any(|device| {
                    device.latency_overlay[source.index()].is_some()
                        || device.max_overlay[source.index()].is_some()
                })
        })
    }

    pub fn has_io_latency_overlay(&self, source: ClampSource) -> bool {
        self.saved.values().any(|scope| {
            scope
                .io_devices
                .values()
                .any(|device| device.latency_overlay[source.index()].is_some())
        })
    }

    pub fn has_source_overlay_field(
        &self,
        rel_cgroup: &str,
        source: ClampSource,
        cpu: bool,
    ) -> bool {
        let Some(dir) = self.cgroup_dir(rel_cgroup) else {
            return false;
        };
        self.saved
            .get(&dir)
            .is_some_and(|scope| scope.overlay[if cpu { 0 } else { 1 }][source.index()].is_some())
    }

    /// Scopes where a CPU/IO weight overlay from `source` is still tracked
    /// after a blanket clear, as `[cpu_remaining, io_remaining]`.
    pub fn source_weight_overlay_scopes(&self, source: ClampSource) -> Vec<(String, [bool; 2])> {
        self.saved
            .iter()
            .filter_map(|(dir, scope)| {
                let remaining = [
                    scope.overlay[0][source.index()].is_some(),
                    scope.overlay[1][source.index()].is_some(),
                ];
                if !remaining[0] && !remaining[1] {
                    return None;
                }
                let rel = dir.strip_prefix(&self.root).ok()?;
                Some((rel.to_string_lossy().into_owned(), remaining))
            })
            .collect()
    }

    /// Clear one owner's overlays everywhere. Other owners stay active.
    /// Foreign or vanished fields are forgotten rather than fought over;
    /// a real write error keeps that overlay for a later retry.
    pub fn clear_source(&mut self, source: ClampSource) -> usize {
        let dirs: Vec<PathBuf> = self.saved.keys().cloned().collect();
        let mut cleared = 0;
        for dir in dirs {
            for index in 0..FIELD_NAMES.len() {
                let desired = {
                    let Some(scope) = self.saved.get(&dir) else {
                        continue;
                    };
                    if scope.overlay[index][source.index()].is_none() {
                        continue;
                    }
                    let base = base_value(scope, index);
                    effective_value(scope, index, Some(source), None, &base)
                };
                let should_clear = self
                    .apply_fields(&dir, &[(FIELD_NAMES[index], desired)], false)
                    .is_ok();
                if should_clear {
                    if let Some(scope) = self.saved.get_mut(&dir) {
                        scope.overlay[index][source.index()] = None;
                        if index == 6 && source == ClampSource::DynamicMemory {
                            scope.memory_high_dynamic = false;
                        }
                        cleared += 1;
                    }
                }
            }
            if let Ok(count) = self.clear_io_source_dir(&dir, source) {
                cleared += count;
            }
        }
        cleared
    }

    /// Clear only one owner's nested-keyed IO overlays everywhere. Used when
    /// the latency shield turns off but Phase CPU/IO weights must stay.
    pub fn clear_io_latency_source(&mut self, source: ClampSource) -> usize {
        let dirs: Vec<PathBuf> = self.saved.keys().cloned().collect();
        let mut cleared = 0;
        for dir in dirs {
            let devices: Vec<String> = self
                .saved
                .get(&dir)
                .map(|scope| scope.io_devices.keys().cloned().collect())
                .unwrap_or_default();
            for device in devices {
                if self
                    .apply_io_latency_dir(&dir, source, None, std::slice::from_ref(&device))
                    .is_ok()
                {
                    cleared += 1;
                }
            }
        }
        cleared
    }

    /// Clear one owner's overlays for a single scope. Used when a scope
    /// stops being deferrable but keeps its role: other owners (stutter,
    /// thermal, dynamic memory) must not be disturbed.
    pub fn clear_source_scope(&mut self, rel_cgroup: &str, source: ClampSource) -> io::Result<()> {
        let dir = self.dir_or_err(rel_cgroup)?;
        let desireds: Vec<(usize, String)> = {
            let Some(scope) = self.saved.get(&dir) else {
                return Ok(());
            };
            (0..FIELD_NAMES.len())
                .filter(|&index| scope.overlay[index][source.index()].is_some())
                .map(|index| {
                    let base = base_value(scope, index);
                    let desired = effective_value(scope, index, Some(source), None, &base);
                    (index, desired)
                })
                .collect()
        };
        let mut first_error = None;
        for (index, desired) in desireds {
            let should_clear =
                match self.apply_fields(&dir, &[(FIELD_NAMES[index], desired)], false) {
                    Ok(()) => true,
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                        false
                    }
                };
            if should_clear {
                if let Some(scope) = self.saved.get_mut(&dir) {
                    scope.overlay[index][source.index()] = None;
                    if index == 6 && source == ClampSource::DynamicMemory {
                        scope.memory_high_dynamic = false;
                    }
                }
            }
        }
        if let Err(error) = self.clear_io_source_dir(&dir, source) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Clear every overlay for a scope whose role changed. A clamp made
    /// for Background must never survive promotion to Game/Protected.
    pub fn clear_overlays(&mut self, rel_cgroup: &str) -> io::Result<()> {
        let dir = self.cgroup_dir(rel_cgroup).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid relative cgroup path")
        })?;
        let desireds: Vec<(usize, String)> = {
            let Some(scope) = self.saved.get(&dir) else {
                return Ok(());
            };
            (0..FIELD_NAMES.len())
                .filter(|&index| scope.overlay[index].iter().any(Option::is_some))
                .map(|index| (index, base_value(scope, index)))
                .collect()
        };
        let mut first_error = None;
        for (index, desired) in desireds {
            let should_clear =
                match self.apply_fields(&dir, &[(FIELD_NAMES[index], desired)], false) {
                    Ok(()) => true,
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                        false
                    }
                };
            if should_clear {
                if let Some(scope) = self.saved.get_mut(&dir) {
                    scope.overlay[index] = Default::default();
                    if index == 6 {
                        scope.memory_high_dynamic = false;
                    }
                }
            }
        }
        if let Err(error) = self.clear_io_overlays_dir(&dir) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn clear_io_source_dir(&mut self, dir: &Path, source: ClampSource) -> io::Result<usize> {
        let devices: Vec<String> = self
            .saved
            .get(dir)
            .map(|scope| scope.io_devices.keys().cloned().collect())
            .unwrap_or_default();
        let mut cleared = 0;
        let mut first_error = None;
        for device in devices {
            match self.apply_io_latency_dir(dir, source, None, std::slice::from_ref(&device)) {
                Ok(_) => cleared += 1,
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
            match self.apply_io_max_dir(dir, source, None, std::slice::from_ref(&device)) {
                Ok(_) => cleared += 1,
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        first_error.map_or(Ok(cleared), Err)
    }

    fn clear_io_overlays_dir(&mut self, dir: &Path) -> io::Result<()> {
        let devices: Vec<String> = self
            .saved
            .get(dir)
            .map(|scope| scope.io_devices.keys().cloned().collect())
            .unwrap_or_default();
        let mut first_error = None;
        for source in [
            ClampSource::Stutter,
            ClampSource::Phase,
            ClampSource::Thermal,
            ClampSource::DynamicMemory,
            ClampSource::Deferrable,
            ClampSource::Freeze,
        ] {
            for device in &devices {
                if let Err(error) =
                    self.apply_io_latency_dir(dir, source, None, std::slice::from_ref(device))
                {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
                if let Err(error) =
                    self.apply_io_max_dir(dir, source, None, std::slice::from_ref(device))
                {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn apply_io_latency_dir(
        &mut self,
        dir: &Path,
        source: ClampSource,
        candidate: Option<u64>,
        devices: &[String],
    ) -> io::Result<usize> {
        let Some(current_map) = read_io_latency_map(dir) else {
            if let Some(scope) = self.saved.get_mut(dir) {
                for entry in scope.io_devices.values_mut() {
                    entry.latency_overlay[source.index()] = None;
                    entry.latency_written = None;
                    entry.latency_foreign = false;
                }
            }
            return Ok(0);
        };
        let max_map = read_io_max_map(dir).unwrap_or_default();
        let devices = resolve_io_devices(dir, devices);
        if devices.is_empty() {
            return Ok(0);
        }
        let mut planned: Vec<IoLatencyPlan> = Vec::new();
        {
            let scope = self.saved.get_mut(dir).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "cgroup scope is not tracked")
            })?;
            for device in devices {
                let current = current_map.get(&device).copied().flatten();
                let entry =
                    scope
                        .io_devices
                        .entry(device.clone())
                        .or_insert_with(|| SavedIoDevice {
                            latency_original: current,
                            max_original: max_map.get(&device).copied().unwrap_or_default(),
                            ..SavedIoDevice::default()
                        });
                if entry.latency_unsupported {
                    entry.latency_overlay[source.index()] = None;
                    continue;
                }
                let expected = entry.latency_written.unwrap_or(entry.latency_original);
                if entry.latency_foreign || current != expected {
                    entry.latency_foreign = true;
                    entry.latency_written = None;
                    entry.latency_overlay[source.index()] = None;
                    continue;
                }
                let desired = effective_latency(entry, source, candidate);
                planned.push((device, current, desired));
            }
        }

        let mut applied: Vec<IoLatencyApplied> = Vec::new();
        let mut unchanged: Vec<(String, Option<u64>)> = Vec::new();
        for (device, before, desired) in planned {
            if desired == before {
                unchanged.push((device, before));
                continue;
            }
            let line = format!("{} target={}\n", device, desired.unwrap_or(0));
            if let Err(error) = fs::write(dir.join("io.latency"), line) {
                if io_unsupported_error(&error) {
                    if let Some(entry) = self
                        .saved
                        .get_mut(dir)
                        .and_then(|scope| scope.io_devices.get_mut(&device))
                    {
                        entry.latency_unsupported = true;
                        entry.latency_overlay[source.index()] = None;
                    }
                    continue;
                }
                for (done_device, done_before, _, done_actual) in applied.iter().rev() {
                    let now = read_io_latency_map(dir)
                        .and_then(|map| map.get(done_device).copied().flatten());
                    if now == *done_actual {
                        let _ = fs::write(
                            dir.join("io.latency"),
                            format!("{} target={}\n", done_device, done_before.unwrap_or(0)),
                        );
                    }
                }
                return Err(error);
            }
            let actual = read_io_latency_map(dir)
                .and_then(|map| map.get(&device).copied().flatten())
                .or(desired);
            if actual != desired {
                if let Some(entry) = self
                    .saved
                    .get_mut(dir)
                    .and_then(|scope| scope.io_devices.get_mut(&device))
                {
                    entry.latency_foreign = true;
                    entry.latency_written = None;
                    entry.latency_overlay[source.index()] = None;
                }
                continue;
            }
            applied.push((device, before, desired, actual));
        }
        let count = applied.len() + unchanged.len();
        if let Some(scope) = self.saved.get_mut(dir) {
            for (device, current) in unchanged {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.latency_overlay[source.index()] = candidate;
                    entry.latency_written = Some(current);
                    entry.latency_foreign = false;
                }
            }
            for (device, _, _, actual) in applied {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.latency_overlay[source.index()] = candidate;
                    entry.latency_written = Some(actual);
                    entry.latency_foreign = false;
                }
            }
        }
        Ok(count)
    }

    fn apply_io_max_dir(
        &mut self,
        dir: &Path,
        source: ClampSource,
        candidate: Option<IoLimits>,
        devices: &[String],
    ) -> io::Result<usize> {
        let Some(current_map) = read_io_max_map(dir) else {
            if let Some(scope) = self.saved.get_mut(dir) {
                for entry in scope.io_devices.values_mut() {
                    entry.max_overlay[source.index()] = None;
                    entry.max_written = None;
                    entry.max_foreign = false;
                }
            }
            return Ok(0);
        };
        let latency_map = read_io_latency_map(dir).unwrap_or_default();
        let devices = resolve_io_devices(dir, devices);
        if devices.is_empty() {
            return Ok(0);
        }
        let mut planned: Vec<IoMaxPlan> = Vec::new();
        {
            let scope = self.saved.get_mut(dir).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "cgroup scope is not tracked")
            })?;
            for device in devices {
                let current = current_map.get(&device).copied().unwrap_or_default();
                let entry =
                    scope
                        .io_devices
                        .entry(device.clone())
                        .or_insert_with(|| SavedIoDevice {
                            latency_original: latency_map.get(&device).copied().flatten(),
                            max_original: current,
                            ..SavedIoDevice::default()
                        });
                if entry.max_unsupported {
                    entry.max_overlay[source.index()] = None;
                    continue;
                }
                let expected = entry.max_written.unwrap_or(entry.max_original);
                if entry.max_foreign || current != expected {
                    entry.max_foreign = true;
                    entry.max_written = None;
                    entry.max_overlay[source.index()] = None;
                    continue;
                }
                let desired = effective_io_max(entry, source, candidate);
                planned.push((device, current, desired));
            }
        }

        let mut applied: Vec<IoMaxApplied> = Vec::new();
        let mut unchanged: Vec<(String, IoLimits)> = Vec::new();
        for (device, before, desired) in planned {
            if desired == before {
                unchanged.push((device, before));
                continue;
            }
            if let Err(error) = fs::write(dir.join("io.max"), io_max_line(&device, desired)) {
                if io_unsupported_error(&error) {
                    if let Some(entry) = self
                        .saved
                        .get_mut(dir)
                        .and_then(|scope| scope.io_devices.get_mut(&device))
                    {
                        entry.max_unsupported = true;
                        entry.max_overlay[source.index()] = None;
                    }
                    continue;
                }
                for (done_device, done_before, _, done_actual) in applied.iter().rev() {
                    let now = read_io_max_map(dir)
                        .and_then(|map| map.get(done_device).copied())
                        .unwrap_or_default();
                    if now == *done_actual {
                        let _ =
                            fs::write(dir.join("io.max"), io_max_line(done_device, *done_before));
                    }
                }
                return Err(error);
            }
            let actual = read_io_max_map(dir)
                .and_then(|map| map.get(&device).copied())
                .unwrap_or(desired);
            if actual != desired {
                if let Some(entry) = self
                    .saved
                    .get_mut(dir)
                    .and_then(|scope| scope.io_devices.get_mut(&device))
                {
                    entry.max_foreign = true;
                    entry.max_written = None;
                    entry.max_overlay[source.index()] = None;
                }
                continue;
            }
            applied.push((device, before, desired, actual));
        }
        let count = applied.len() + unchanged.len();
        if let Some(scope) = self.saved.get_mut(dir) {
            for (device, current) in unchanged {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.max_overlay[source.index()] = candidate;
                    entry.max_written = Some(current);
                    entry.max_foreign = false;
                }
            }
            for (device, _, _, actual) in applied {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.max_overlay[source.index()] = candidate;
                    entry.max_written = Some(actual);
                    entry.max_foreign = false;
                }
            }
        }
        Ok(count)
    }

    fn dir_or_err(&self, rel_cgroup: &str) -> io::Result<PathBuf> {
        let dir = self.cgroup_dir(rel_cgroup).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid relative cgroup path")
        })?;
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "cgroup dir missing",
            ));
        }
        Ok(dir)
    }

    /// Apply one cgroup transaction.
    ///
    /// A field is ours only while it still contains the value read back after
    /// our last write (or the value present before we first managed it). If
    /// systemd, GameMode, ananicy or the administrator changes it, that field
    /// becomes foreign and syszen stops fighting for it. Unchanged fields are
    /// not rewritten. If a later write fails, earlier writes from this call
    /// are restored in reverse order, provided nobody changed them meanwhile.
    fn apply_fields(
        &mut self,
        dir: &Path,
        writes: &[(&'static str, String)],
        require_all: bool,
    ) -> io::Result<()> {
        let mut planned = Vec::with_capacity(writes.len());
        {
            let scope = self.saved.get_mut(dir).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "cgroup scope is not tracked")
            })?;
            for (name, desired) in writes {
                let Some(index) = FIELD_NAMES.iter().position(|field| field == name) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unmanaged cgroup field",
                    ));
                };
                if !dir.join(name).exists() {
                    if require_all {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "cgroup controller field is missing",
                        ));
                    }
                    continue;
                }
                let current = read_trim(dir, name);
                let expected = scope.written[index]
                    .clone()
                    .or_else(|| saved_value(scope, index).map(str::to_owned));
                if scope.foreign_mask & (1 << index) != 0
                    || !option_values_equal(name, current.as_deref(), expected.as_deref())
                {
                    scope.foreign_mask |= 1 << index;
                    scope.written[index] = None;
                    if require_all {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "cgroup field is owned by another controller",
                        ));
                    }
                    continue;
                }
                if current
                    .as_deref()
                    .is_some_and(|value| values_equal(name, value, desired))
                {
                    continue;
                }
                planned.push(PlannedWrite {
                    index,
                    name,
                    before: current,
                    desired: desired.clone(),
                });
            }
        }

        let mut applied: Vec<(PlannedWrite, String)> = Vec::with_capacity(planned.len());
        for write in planned {
            if let Err(error) = fs::write(dir.join(write.name), &write.desired) {
                for (done, actual) in applied.iter().rev() {
                    if read_trim(dir, done.name)
                        .as_deref()
                        .is_some_and(|value| values_equal(done.name, value, actual))
                    {
                        let _ =
                            fs::write(dir.join(done.name), done.before.as_deref().unwrap_or("\n"));
                    }
                }
                return Err(error);
            }
            let actual = read_trim(dir, write.name).unwrap_or_else(|| write.desired.clone());
            applied.push((write, actual));
        }
        if let Some(scope) = self.saved.get_mut(dir) {
            for (write, actual) in applied {
                scope.written[write.index] = Some(actual);
            }
        }
        Ok(())
    }

    fn ensure_saved(&mut self, dir: &Path) -> &SavedScope {
        self.saved
            .entry(dir.to_path_buf())
            .or_insert_with(|| SavedScope {
                cpu_weight: read_trim(dir, "cpu.weight"),
                io_weight: read_trim(dir, "io.weight"),
                cpu_idle: read_trim(dir, "cpu.idle"),
                cpu_uclamp_min: read_trim(dir, "cpu.uclamp.min"),
                cpu_uclamp_max: read_trim(dir, "cpu.uclamp.max"),
                memory_low: read_trim(dir, "memory.low"),
                memory_high: read_trim(dir, "memory.high"),
                cgroup_freeze: read_trim(dir, "cgroup.freeze"),
                cpuset_saved: None,
                cpuset_written: None,
                memory_high_dynamic: false,
                written: Default::default(),
                foreign_mask: 0,
                base: Default::default(),
                overlay: Default::default(),
                io_devices: HashMap::new(),
            })
    }
}

impl Drop for CgroupManager {
    fn drop(&mut self) {
        self.restore_all();
    }
}

fn valid_rel_cgroup(rel: &str) -> bool {
    if rel.is_empty() || rel.len() > 512 || rel.contains(char::from(0)) {
        return false;
    }
    let path = Path::new(rel);
    let mut count = 0usize;
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                count += 1;
                let Some(text) = part.to_str() else {
                    return false;
                };
                if text.is_empty()
                    || !text.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@' | ':' | '\\')
                    })
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    count > 0
}

fn read_trim(dir: &Path, name: &str) -> Option<String> {
    let text = fs::read_to_string(dir.join(name)).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn saved_or(value: &Option<String>, fallback: &str) -> String {
    value.clone().unwrap_or_else(|| fallback.to_string())
}

fn field_index(name: &str) -> Option<usize> {
    FIELD_NAMES.iter().position(|field| *field == name)
}

fn base_value(scope: &SavedScope, index: usize) -> String {
    scope.base[index].clone().unwrap_or_else(|| {
        saved_value(scope, index)
            .unwrap_or(FIELD_DEFAULTS[index])
            .to_owned()
    })
}

/// Effective value for one field. Phase is a contextual base modifier and
/// may relax Background CPU or boost Game IO. Every other source is a cap:
/// restrictive fields take the minimum, protective fields the maximum, and
/// no cap can accidentally relax the role base.
fn effective_value(
    scope: &SavedScope,
    index: usize,
    replacing: Option<ClampSource>,
    candidate: Option<&str>,
    base: &str,
) -> String {
    let phase = if replacing == Some(ClampSource::Phase) {
        candidate
    } else {
        scope.overlay[index][ClampSource::Phase.index()].as_deref()
    };
    let mut best = phase.unwrap_or(base);
    for (slot, overlay) in scope.overlay[index].iter().enumerate() {
        if slot == ClampSource::Phase.index() {
            continue;
        }
        let value = if replacing.is_some_and(|source| source.index() == slot) {
            candidate
        } else {
            overlay.as_deref()
        };
        let Some(value) = value else {
            continue;
        };
        if overlay_wins(index, value, best) {
            best = value;
        }
    }
    best.to_owned()
}

fn overlay_wins(index: usize, candidate: &str, current: &str) -> bool {
    let candidate = field_numeric(candidate);
    let current = field_numeric(current);
    match index {
        // cpu.idle, cpu.uclamp.min, memory.low and cgroup.freeze are
        // protective: the strongest active request wins.
        2 | 3 | 5 | 7 => candidate > current,
        _ => candidate < current,
    }
}

fn field_numeric(value: &str) -> f64 {
    let value = value.split_whitespace().last().unwrap_or(value);
    if value == "max" {
        f64::INFINITY
    } else {
        value.parse().unwrap_or(0.0)
    }
}

fn saved_value(scope: &SavedScope, index: usize) -> Option<&str> {
    match index {
        0 => scope.cpu_weight.as_deref(),
        1 => scope.io_weight.as_deref(),
        2 => scope.cpu_idle.as_deref(),
        3 => scope.cpu_uclamp_min.as_deref(),
        4 => scope.cpu_uclamp_max.as_deref(),
        5 => scope.memory_low.as_deref(),
        6 => scope.memory_high.as_deref(),
        7 => scope.cgroup_freeze.as_deref(),
        _ => None,
    }
}

fn values_equal(name: &str, left: &str, right: &str) -> bool {
    let left = left.trim();
    let right = right.trim();
    if name == "io.weight" {
        return left.split_whitespace().last() == right.split_whitespace().last();
    }
    if name.starts_with("cpu.uclamp.") {
        if let (Ok(left), Ok(right)) = (left.parse::<f64>(), right.parse::<f64>()) {
            // Linux cgroup v2 quantizes uclamp into 1024 buckets (~0.0977% step).
            return (left - right).abs() < 0.06;
        }
    }
    if matches!(name, "memory.low" | "memory.high") {
        if let (Ok(left), Ok(right)) = (left.parse::<u64>(), right.parse::<u64>()) {
            return left.abs_diff(right) < 4096;
        }
    }
    left == right
}

fn option_values_equal(name: &str, left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => values_equal(name, left, right),
        (None, None) => true,
        _ => false,
    }
}

fn read_keyed_u64(dir: &Path, name: &str, mut visit: impl FnMut(&str, u64)) {
    let Ok(text) = fs::read_to_string(dir.join(name)) else {
        return;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(key), Some(value)) = (
            parts.next(),
            parts.next().and_then(|value| value.parse().ok()),
        ) {
            visit(key, value);
        }
    }
}

fn valid_io_device(device: &str) -> bool {
    let Some((major, minor)) = device.split_once(':') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
        && major.parse::<u32>().is_ok()
        && minor.parse::<u32>().is_ok()
}

fn parse_io_latency(text: &str) -> HashMap<String, Option<u64>> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(device) = parts.next().filter(|device| valid_io_device(device)) else {
            continue;
        };
        for token in parts {
            if let Some(value) = token.strip_prefix("target=") {
                if let Ok(target) = value.parse::<u64>() {
                    out.insert(device.to_string(), (target > 0).then_some(target));
                }
            }
        }
    }
    out
}

fn parse_io_max(text: &str) -> HashMap<String, IoLimits> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(device) = parts.next().filter(|device| valid_io_device(device)) else {
            continue;
        };
        let mut limits = IoLimits::UNLIMITED;
        for token in parts {
            let Some((key, value)) = token.split_once('=') else {
                continue;
            };
            let parsed = if value == "max" {
                None
            } else if let Ok(value) = value.parse::<u64>() {
                Some(value)
            } else {
                continue;
            };
            match key {
                "rbps" => limits.rbps = parsed,
                "wbps" => limits.wbps = parsed,
                "riops" => limits.riops = parsed,
                "wiops" => limits.wiops = parsed,
                _ => {}
            }
        }
        out.insert(device.to_string(), limits);
    }
    out
}

fn io_devices_in_dir(dir: &Path) -> Vec<String> {
    let mut devices = Vec::new();
    for name in ["io.stat", "io.latency", "io.max"] {
        if let Ok(text) = fs::read_to_string(dir.join(name)) {
            for line in text.lines() {
                if let Some(device) = line.split_whitespace().next() {
                    if valid_io_device(device) {
                        devices.push(device.to_string());
                    }
                }
            }
        }
    }
    devices.sort();
    devices.dedup();
    devices
}

fn resolve_io_devices(dir: &Path, devices: &[String]) -> Vec<String> {
    if devices.is_empty() {
        return io_devices_in_dir(dir);
    }
    let mut devices: Vec<String> = devices
        .iter()
        .filter(|device| valid_io_device(device))
        .cloned()
        .collect();
    devices.sort();
    devices.dedup();
    devices
}

fn read_io_latency_map(dir: &Path) -> Option<HashMap<String, Option<u64>>> {
    let path = dir.join("io.latency");
    if !path.exists() {
        return None;
    }
    Some(
        fs::read_to_string(path)
            .map(|text| parse_io_latency(&text))
            .unwrap_or_default(),
    )
}

fn read_io_max_map(dir: &Path) -> Option<HashMap<String, IoLimits>> {
    let path = dir.join("io.max");
    if !path.exists() {
        return None;
    }
    Some(
        fs::read_to_string(path)
            .map(|text| parse_io_max(&text))
            .unwrap_or_default(),
    )
}

fn effective_latency(
    entry: &SavedIoDevice,
    replacing: ClampSource,
    candidate: Option<u64>,
) -> Option<u64> {
    // Phase is the contextual foreground target. Other owners only
    // deprioritize, so their strongest (largest) target wins over the base.
    let phase = if replacing == ClampSource::Phase {
        candidate
    } else {
        entry.latency_overlay[ClampSource::Phase.index()]
    };
    let mut best = phase.or(entry.latency_original);
    for (slot, overlay) in entry.latency_overlay.iter().enumerate() {
        if slot == ClampSource::Phase.index() {
            continue;
        }
        let value = if replacing.index() == slot {
            candidate
        } else {
            *overlay
        };
        if let Some(value) = value {
            best = Some(best.map_or(value, |current| current.max(value)));
        }
    }
    best.filter(|value| *value > 0)
}

fn effective_io_max(
    entry: &SavedIoDevice,
    replacing: ClampSource,
    candidate: Option<IoLimits>,
) -> IoLimits {
    let mut best = entry.max_original;
    for (slot, overlay) in entry.max_overlay.iter().enumerate() {
        let value = if replacing.index() == slot {
            candidate
        } else {
            *overlay
        };
        if let Some(value) = value {
            best = best.merge_min(value);
        }
    }
    best
}

fn io_max_line(device: &str, limits: IoLimits) -> String {
    fn value(value: Option<u64>) -> String {
        value.map_or_else(|| "max".to_string(), |value| value.to_string())
    }
    format!(
        "{} rbps={} wbps={} riops={} wiops={}\n",
        device,
        value(limits.rbps),
        value(limits.wbps),
        value(limits.riops),
        value(limits.wiops)
    )
}

fn io_unsupported_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::Unsupported
            | io::ErrorKind::NotFound
            | io::ErrorKind::InvalidInput
    )
}

fn restore_io_saved(dir: &Path, saved: &SavedScope) {
    let latency_map = read_io_latency_map(dir).unwrap_or_default();
    let max_map = read_io_max_map(dir).unwrap_or_default();
    for (device, entry) in &saved.io_devices {
        if !entry.latency_foreign && !entry.latency_unsupported {
            if let Some(written) = entry.latency_written {
                let current = latency_map.get(device).copied().flatten();
                if current == written && written != entry.latency_original {
                    let _ = fs::write(
                        dir.join("io.latency"),
                        format!(
                            "{} target={}\n",
                            device,
                            entry.latency_original.unwrap_or(0)
                        ),
                    );
                }
            }
        }
        if !entry.max_foreign && !entry.max_unsupported {
            if let Some(written) = entry.max_written {
                let current = max_map.get(device).copied().unwrap_or_default();
                if current == written && written != entry.max_original {
                    let _ = fs::write(dir.join("io.max"), io_max_line(device, entry.max_original));
                }
            }
        }
    }
}

fn restore_cpuset_field(dir: &Path, saved: &SavedScope) -> io::Result<bool> {
    let Some(ref orig_opt) = saved.cpuset_saved else {
        return Ok(true);
    };
    let Some(ref written) = saved.cpuset_written else {
        return Ok(true);
    };
    if read_trim(dir, "cpuset.cpus").as_deref() != Some(written.as_str()) {
        return Ok(false);
    }
    let val = orig_opt.as_deref().unwrap_or("\n");
    fs::write(dir.join("cpuset.cpus"), val)?;
    Ok(true)
}

fn restore_saved(dir: &Path, saved: &SavedScope) {
    // Unfreeze first. Restore only values still exactly as syszen left them;
    // a later systemd/GameMode/administrator change is not ours to erase.
    for index in [7, 3, 4, 0, 1, 2, 5, 6] {
        if index == 3 {
            restore_io_saved(dir, saved);
        }
        if saved.foreign_mask & (1 << index) != 0 {
            continue;
        }
        let Some(written) = saved.written[index].as_deref() else {
            continue;
        };
        let name = FIELD_NAMES[index];
        if read_trim(dir, name)
            .as_deref()
            .is_some_and(|value| values_equal(name, value, written))
        {
            let _ = fs::write(
                dir.join(name),
                saved_value(saved, index).unwrap_or(FIELD_DEFAULTS[index]),
            );
        }
    }
    let _ = restore_cpuset_field(dir, saved);
}

fn total_ram_bytes() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let mut parts = rest.split_whitespace();
            if let Some(kib) = parts.next().and_then(|value| value.parse::<u64>().ok()) {
                return kib.saturating_mul(1024);
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_root() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("syszen-cgroup-test-{}-{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&root);
        assert!(fs::create_dir_all(&root).is_ok());
        root
    }

    fn write_scope_files(scope: &Path) {
        fs::create_dir_all(scope).unwrap();
        for (name, value) in [
            ("cpu.uclamp.min", "0.00"),
            ("cpu.uclamp.max", "max"),
            ("cpu.weight", "100"),
            ("io.weight", "default 100"),
            ("cpu.idle", "0"),
            ("memory.low", "0"),
            ("memory.high", "max"),
            ("cgroup.freeze", "0"),
        ] {
            fs::write(scope.join(name), value).unwrap();
        }
    }

    fn write_io_files(scope: &Path) {
        fs::write(
            scope.join("io.stat"),
            "259:0 rbytes=100 wbytes=200 rios=3 wios=4\n",
        )
        .unwrap();
        fs::write(scope.join("io.latency"), "").unwrap();
        fs::write(scope.join("io.max"), "").unwrap();
    }

    #[test]
    fn cgroup_dir_validation() {
        let manager = CgroupManager::with_root_and_ram(PathBuf::from("/sys/fs/cgroup"), 0);
        assert!(manager
            .cgroup_dir("user.slice/user-1000.slice/app.slice/app-firefox.scope")
            .is_some());
        assert!(manager.cgroup_dir("").is_none());
        assert!(manager.cgroup_dir("/etc").is_none());
        assert!(manager.cgroup_dir("../etc").is_none());
        assert!(manager.cgroup_dir("a/../../b").is_none());
        assert!(manager.cgroup_dir("a/b c").is_none());
    }

    #[test]
    fn aggressiveness_scales_cgroup_doses_and_restores() {
        let root = temp_root();
        let aggressive = root.join("bg-aggressive.scope");
        let extreme = root.join("bg-extreme.scope");
        let game = root.join("game.scope");
        for scope in [&aggressive, &extreme, &game] {
            write_scope_files(scope);
        }
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);

        manager
            .apply_role_tuned(
                "bg-aggressive.scope",
                ScopeRole::Background,
                true,
                false,
                0,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .unwrap();
        assert_eq!(
            fs::read_to_string(aggressive.join("cpu.weight")).unwrap(),
            "5"
        );
        assert_eq!(
            fs::read_to_string(aggressive.join("io.weight")).unwrap(),
            "5"
        );
        assert_eq!(
            fs::read_to_string(aggressive.join("cpu.uclamp.max")).unwrap(),
            "25.00"
        );
        assert_eq!(
            fs::read_to_string(aggressive.join("cpu.idle")).unwrap(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(aggressive.join("memory.high")).unwrap(),
            "1431654400"
        );

        manager
            .apply_role_tuned(
                "bg-extreme.scope",
                ScopeRole::Background,
                true,
                false,
                0,
                None,
                false,
                Aggressiveness::Extreme,
            )
            .unwrap();
        assert_eq!(fs::read_to_string(extreme.join("cpu.weight")).unwrap(), "1");
        assert_eq!(fs::read_to_string(extreme.join("io.weight")).unwrap(), "1");
        assert_eq!(
            fs::read_to_string(extreme.join("cpu.uclamp.max")).unwrap(),
            "10.00"
        );
        assert_eq!(fs::read_to_string(extreme.join("cpu.idle")).unwrap(), "1");
        assert_eq!(
            fs::read_to_string(extreme.join("memory.high")).unwrap(),
            "1073741824"
        );

        manager
            .apply_role_tuned(
                "game.scope",
                ScopeRole::Game,
                true,
                false,
                0,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .unwrap();
        assert_eq!(fs::read_to_string(game.join("cpu.weight")).unwrap(), "900");
        assert_eq!(fs::read_to_string(game.join("io.weight")).unwrap(), "800");
        assert_eq!(
            fs::read_to_string(game.join("cpu.uclamp.min")).unwrap(),
            "40.00"
        );
        assert_eq!(fs::read_to_string(game.join("cpu.idle")).unwrap(), "0");

        // Leaving Gaming must release the Extreme squeeze even before a
        // full restore, because this scope may be the foreground app.
        manager
            .apply_role_tuned(
                "bg-extreme.scope",
                ScopeRole::Background,
                false,
                false,
                0,
                None,
                false,
                Aggressiveness::Extreme,
            )
            .unwrap();
        assert_eq!(fs::read_to_string(extreme.join("cpu.idle")).unwrap(), "0");
        assert_eq!(
            fs::read_to_string(extreme.join("cpu.weight")).unwrap(),
            "100"
        );
        assert_eq!(
            fs::read_to_string(extreme.join("memory.high")).unwrap(),
            "max"
        );

        manager.restore_dir("bg-aggressive.scope").unwrap();
        assert_eq!(
            fs::read_to_string(aggressive.join("cpu.weight")).unwrap(),
            "100"
        );
        assert_eq!(
            fs::read_to_string(aggressive.join("io.weight")).unwrap(),
            "default 100"
        );
        assert_eq!(
            fs::read_to_string(aggressive.join("cpu.uclamp.max")).unwrap(),
            "max"
        );
        assert!(values_equal("cpu.uclamp.min", "40.04", "40.00"));
        assert!(values_equal("cpu.uclamp.max", "9.96", "10.00"));
        assert!(!values_equal("cpu.uclamp.min", "15.00", "25.00"));
        manager
            .apply_role("game.scope", ScopeRole::Background, false, false, 0)
            .unwrap();
        assert_eq!(fs::read_to_string(game.join("memory.low")).unwrap(), "0");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn effective_weight_excludes_stutter_overlay() {
        let root = temp_root();
        let scope = root.join("bg.scope");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role_tuned(
                "bg.scope",
                ScopeRole::Background,
                true,
                false,
                0,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .unwrap();
        assert_eq!(manager.effective_weight("bg.scope", true), Some(5));
        assert_eq!(manager.effective_weight("bg.scope", false), Some(5));

        manager
            .set_cpu_weight("bg.scope", ClampSource::Stutter, Some(2))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "2");
        assert_eq!(manager.effective_weight("bg.scope", true), Some(5));

        manager
            .set_cpu_weight("bg.scope", ClampSource::Phase, Some(15))
            .unwrap();
        assert_eq!(manager.effective_weight("bg.scope", true), Some(15));
        manager
            .set_cpu_weight("bg.scope", ClampSource::Stutter, None)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "15");

        manager.restore_dir("bg.scope").unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "100");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn protected_and_dynamic_memory_high_restore() {
        let root = temp_root();
        let scope = root.join("app.slice");
        assert!(fs::create_dir_all(&scope).is_ok());
        for (name, value) in [
            ("cpu.uclamp.min", "0.00"),
            ("cpu.uclamp.max", "max"),
            ("cpu.weight", "100"),
            ("io.weight", "100"),
            ("cpu.idle", "0"),
            ("memory.low", "0"),
            ("memory.high", "max"),
            ("cgroup.freeze", "0"),
        ] {
            assert!(fs::write(scope.join(name), value).is_ok());
        }
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        assert!(manager
            .apply_role("app.slice", ScopeRole::Protected, false, false, 0)
            .is_ok());
        assert_eq!(
            fs::read_to_string(scope.join("cpu.uclamp.min")).unwrap_or_default(),
            "15.00"
        );
        assert_eq!(
            fs::read_to_string(scope.join("cpu.weight")).unwrap_or_default(),
            "400"
        );
        assert!(manager
            .set_memory_high(
                "app.slice",
                ClampSource::DynamicMemory,
                Some(1024 * 1024 * 1024)
            )
            .is_ok());
        assert!(manager
            .apply_role("app.slice", ScopeRole::Background, false, false, 0)
            .is_ok());
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap_or_default(),
            "1073741824"
        );
        assert!(manager
            .set_memory_high("app.slice", ClampSource::DynamicMemory, None)
            .is_ok());
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap_or_default(),
            "max"
        );
        assert!(manager.restore_dir("app.slice").is_ok());
        assert_eq!(
            fs::read_to_string(scope.join("cpu.uclamp.min")).unwrap_or_default(),
            "0.00"
        );
        assert_eq!(
            fs::read_to_string(scope.join("cpu.weight")).unwrap_or_default(),
            "100"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn cpuset_raii_restore_and_respect_foreign() {
        let root = temp_root();
        let scope = root.join("bg.scope");
        let foreign = root.join("pinned.scope");
        let nofile = root.join("nofile.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::create_dir_all(&foreign).unwrap();
        fs::create_dir_all(&nofile).unwrap();
        fs::write(scope.join("cpuset.cpus"), "").unwrap();
        fs::write(foreign.join("cpuset.cpus"), "0-3\n").unwrap();

        let mut mgr = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        assert!(mgr.set_cpuset_cpus("bg.scope", Some("4-7")).unwrap());
        assert_eq!(
            fs::read_to_string(scope.join("cpuset.cpus")).unwrap(),
            "4-7"
        );
        // Foreign non-empty cpuset must not be overwritten
        assert!(!mgr.set_cpuset_cpus("pinned.scope", Some("4-7")).unwrap());
        assert_eq!(
            fs::read_to_string(foreign.join("cpuset.cpus")).unwrap(),
            "0-3\n"
        );
        // A scope without cpuset.cpus is unsupported, not steered.
        assert!(!mgr.set_cpuset_cpus("nofile.scope", Some("4-7")).unwrap());
        // Restoring previously empty cpuset writes newline so kernel inherits parent
        assert!(mgr.set_cpuset_cpus("bg.scope", None).unwrap());
        assert_eq!(fs::read_to_string(scope.join("cpuset.cpus")).unwrap(), "\n");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn clear_overlays_partial_failure_keeps_failed_overlay() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_root();
        let scope = root.join("bg.scope");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role_tuned(
                "bg.scope",
                ScopeRole::Background,
                true,
                false,
                0,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .unwrap();
        manager
            .set_cpu_weight("bg.scope", ClampSource::Stutter, Some(2))
            .unwrap();
        fs::set_permissions(scope.join("cpu.weight"), fs::Permissions::from_mode(0o444)).unwrap();
        assert!(manager.clear_overlays("bg.scope").is_err());
        // The failed field stays tracked for retry; other fields cleared.
        assert!(manager.has_source_overlay(ClampSource::Stutter));
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "2");
        // io.weight has no overlay: its Background role base remains until
        // the promoted role is applied.
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "5");
        fs::set_permissions(scope.join("cpu.weight"), fs::Permissions::from_mode(0o644)).unwrap();
        manager.clear_overlays("bg.scope").unwrap();
        assert!(!manager.has_source_overlay(ClampSource::Stutter));
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        manager
            .apply_role("bg.scope", ScopeRole::Protected, false, false, 0)
            .unwrap();
        // apply_role uses the balanced profile: Protected base is 400/300.
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "400");
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "300");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn field_ownership_is_idempotent_and_respects_foreign_changes() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Protected, false, false, 0)
            .unwrap();

        fs::set_permissions(scope.join("cpu.weight"), fs::Permissions::from_mode(0o444)).unwrap();
        manager
            .apply_role("app.slice", ScopeRole::Protected, false, false, 0)
            .unwrap();
        fs::set_permissions(scope.join("cpu.weight"), fs::Permissions::from_mode(0o644)).unwrap();

        fs::write(scope.join("cpu.weight"), "777").unwrap();
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "777");
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "20");
        assert!(manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, Some(10))
            .is_err());

        manager.restore_dir("app.slice").unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "777");
        assert_eq!(
            fs::read_to_string(scope.join("io.weight")).unwrap(),
            "default 100"
        );
        assert_eq!(
            fs::read_to_string(scope.join("cpu.uclamp.min")).unwrap(),
            "0.00"
        );
        assert_eq!(fs::read_to_string(scope.join("memory.low")).unwrap(), "0");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn failed_transaction_rolls_back_earlier_fields() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        fs::remove_file(scope.join("cpu.weight")).unwrap();
        fs::create_dir(scope.join("cpu.weight")).unwrap();
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        assert!(manager
            .apply_role("app.slice", ScopeRole::Protected, false, false, 0)
            .is_err());
        assert_eq!(
            fs::read_to_string(scope.join("cpu.uclamp.min")).unwrap(),
            "0.00"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn scope_counters_parse_pressure_and_sum_io_devices() {
        let root = temp_root();
        let scope = root.join("app.slice");
        fs::create_dir_all(&scope).unwrap();
        fs::write(
            scope.join("cpu.pressure"),
            "some avg10=1.00 avg60=0.00 avg300=0.00 total=1200\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=300\n",
        )
        .unwrap();
        fs::write(
            scope.join("memory.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=40\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=10\n",
        )
        .unwrap();
        fs::write(
            scope.join("io.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=90\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=20\n",
        )
        .unwrap();
        fs::write(
            scope.join("cpu.stat"),
            "usage_usec 5000\nnr_throttled 3\nthrottled_usec 700\n",
        )
        .unwrap();
        fs::write(scope.join("memory.events"), "high 4\nmax 2\noom 1\n").unwrap();
        fs::write(scope.join("memory.current"), "1048576\n").unwrap();
        fs::write(
            scope.join("io.stat"),
            "8:0 rbytes=100 wbytes=200 rios=3 wios=4\n259:0 rbytes=50 wbytes=70 rios=2 wios=1\n",
        )
        .unwrap();
        let manager = CgroupManager::with_root_and_ram(root.clone(), 0);
        let io_pressure = manager.read_io_pressure("app.slice").unwrap();
        assert_eq!(io_pressure.some_total_us, 90);
        assert_eq!(io_pressure.full_total_us, 20);
        let counters = manager.read_scope_counters("app.slice").unwrap();
        assert_eq!(counters.cpu_psi_some_us, 1200);
        assert_eq!(counters.memory_psi_full_us, 10);
        assert_eq!(counters.io_psi_some_us, 90);
        assert_eq!(counters.cpu_usage_us, 5000);
        assert_eq!(counters.cpu_throttled_us, 700);
        assert_eq!(counters.memory_high_events, 4);
        assert_eq!(counters.memory_current_bytes, 1_048_576);
        assert_eq!(counters.io_read_bytes, 150);
        assert_eq!(counters.io_write_bytes, 270);
        assert_eq!(counters.io_read_ops, 5);
        assert_eq!(counters.io_write_ops, 5);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn overlay_survives_role_reapply_and_clear_restores_role_base() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "20");
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "2147483648"
        );

        manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, Some(5))
            .unwrap();
        manager
            .set_io_weight("app.slice", ClampSource::Stutter, Some(7))
            .unwrap();
        manager
            .set_memory_high(
                "app.slice",
                ClampSource::DynamicMemory,
                Some(1024 * 1024 * 1024),
            )
            .unwrap();
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "7");
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "1073741824"
        );

        manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, None)
            .unwrap();
        manager
            .set_io_weight("app.slice", ClampSource::Stutter, None)
            .unwrap();
        manager
            .set_memory_high("app.slice", ClampSource::DynamicMemory, None)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "20");
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "20");
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "2147483648"
        );

        manager.restore_dir("app.slice").unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "100");
        assert_eq!(
            fs::read_to_string(scope.join("io.weight")).unwrap(),
            "default 100"
        );
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "max"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn stacked_overlays_clear_only_their_owner() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();

        manager
            .set_cpu_weight("app.slice", ClampSource::Phase, Some(40))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "40");
        manager
            .set_cpu_weight("app.slice", ClampSource::Thermal, Some(10))
            .unwrap();
        manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, Some(15))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "10");
        manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, None)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "10");
        manager
            .set_cpu_weight("app.slice", ClampSource::Thermal, None)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "40");
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "40");
        manager
            .set_cpu_weight("app.slice", ClampSource::Phase, None)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "20");

        manager
            .set_io_weight("app.slice", ClampSource::Phase, Some(800))
            .unwrap();
        manager
            .set_io_weight("app.slice", ClampSource::Stutter, Some(10))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "10");
        manager
            .set_io_weight("app.slice", ClampSource::Stutter, None)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "800");
        manager
            .set_io_weight("app.slice", ClampSource::Phase, None)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "20");

        manager
            .set_memory_high(
                "app.slice",
                ClampSource::DynamicMemory,
                Some(1024 * 1024 * 1024),
            )
            .unwrap();
        manager
            .set_memory_high("app.slice", ClampSource::Stutter, Some(512 * 1024 * 1024))
            .unwrap();
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "536870912"
        );
        manager
            .set_memory_high("app.slice", ClampSource::Stutter, None)
            .unwrap();
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "1073741824"
        );
        manager
            .set_memory_high("app.slice", ClampSource::DynamicMemory, None)
            .unwrap();
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "2147483648"
        );

        manager.restore_dir("app.slice").unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "100");
        assert_eq!(
            fs::read_to_string(scope.join("io.weight")).unwrap(),
            "default 100"
        );
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "max"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn clear_source_and_restrictive_overlay_semantics() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();

        manager
            .set_cpu_weight("app.slice", ClampSource::Thermal, Some(25))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "20");
        manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, Some(15))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "15");
        assert_eq!(manager.clear_source(ClampSource::Thermal), 1);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "15");
        assert_eq!(manager.clear_source(ClampSource::Stutter), 1);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "20");

        manager
            .set_io_weight("app.slice", ClampSource::Phase, Some(800))
            .unwrap();
        manager
            .set_io_weight("app.slice", ClampSource::Stutter, Some(40))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "40");
        assert_eq!(manager.clear_source(ClampSource::Phase), 1);
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "20");
        assert_eq!(manager.clear_source(ClampSource::Stutter), 1);

        manager
            .set_cpu_weight("app.slice", ClampSource::Phase, Some(40))
            .unwrap();
        manager
            .set_cpu_weight("app.slice", ClampSource::Thermal, Some(10))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "10");
        manager.clear_overlays("app.slice").unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "20");
        manager.restore_dir("app.slice").unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn foreign_clear_keeps_other_overlay_owners() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        manager
            .set_cpu_weight("app.slice", ClampSource::Thermal, Some(10))
            .unwrap();
        manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, Some(15))
            .unwrap();
        fs::write(scope.join("cpu.weight"), "777").unwrap();
        assert!(manager
            .set_cpu_weight("app.slice", ClampSource::Stutter, None)
            .is_err());
        assert_eq!(
            manager.saved.values().next().unwrap().overlay[0][ClampSource::Thermal.index()]
                .as_deref(),
            Some("10")
        );
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "777");
        manager.restore_dir("app.slice").unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "777");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn io_latency_and_max_ownership_restore_and_foreign() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        write_io_files(&scope);
        let devices = vec!["259:0".to_string()];
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(manager.io_devices("app.slice"), devices);
        assert_eq!(
            manager
                .set_io_latency("app.slice", ClampSource::Deferrable, Some(75_000), &devices)
                .unwrap(),
            1
        );
        assert_eq!(
            fs::read_to_string(scope.join("io.latency")).unwrap(),
            "259:0 target=75000\n"
        );
        let limits = IoLimits {
            rbps: Some(16 * 1024 * 1024),
            wbps: Some(8 * 1024 * 1024),
            riops: Some(2_000),
            wiops: Some(1_000),
        };
        assert_eq!(
            manager
                .set_io_max("app.slice", ClampSource::Deferrable, Some(limits), &devices)
                .unwrap(),
            1
        );
        assert_eq!(
            fs::read_to_string(scope.join("io.max")).unwrap(),
            "259:0 rbps=16777216 wbps=8388608 riops=2000 wiops=1000\n"
        );
        assert_eq!(manager.clear_source(ClampSource::Deferrable), 2);
        assert_eq!(
            fs::read_to_string(scope.join("io.latency")).unwrap(),
            "259:0 target=0\n"
        );
        assert_eq!(
            fs::read_to_string(scope.join("io.max")).unwrap(),
            "259:0 rbps=max wbps=max riops=max wiops=max\n"
        );

        assert_eq!(
            manager
                .set_io_latency("app.slice", ClampSource::Phase, Some(5_000), &devices)
                .unwrap(),
            1
        );
        fs::write(scope.join("io.latency"), "259:0 target=12345\n").unwrap();
        assert_eq!(
            manager
                .set_io_latency("app.slice", ClampSource::Phase, None, &devices)
                .unwrap(),
            0
        );
        manager.restore_dir("app.slice").unwrap();
        assert_eq!(
            fs::read_to_string(scope.join("io.latency")).unwrap(),
            "259:0 target=12345\n"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn io_max_never_relaxes_original_cap() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        write_io_files(&scope);
        fs::write(
            scope.join("io.max"),
            "259:0 rbps=1048576 wbps=max riops=max wiops=max\n",
        )
        .unwrap();
        let devices = vec!["259:0".to_string()];
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        manager
            .set_io_max(
                "app.slice",
                ClampSource::Deferrable,
                Some(IoLimits {
                    rbps: Some(16 * 1024 * 1024),
                    wbps: Some(8 * 1024 * 1024),
                    riops: Some(2_000),
                    wiops: Some(1_000),
                }),
                &devices,
            )
            .unwrap();
        assert_eq!(
            fs::read_to_string(scope.join("io.max")).unwrap(),
            "259:0 rbps=1048576 wbps=8388608 riops=2000 wiops=1000\n"
        );
        manager.clear_source(ClampSource::Deferrable);
        assert_eq!(
            fs::read_to_string(scope.join("io.max")).unwrap(),
            "259:0 rbps=1048576 wbps=max riops=max wiops=max\n"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn freeze_and_cpu_idle_overlays_survive_role_reapply() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        manager
            .set_cpu_idle("app.slice", ClampSource::Deferrable, Some(true))
            .unwrap();
        manager
            .set_freeze("app.slice", ClampSource::Freeze, Some(true))
            .unwrap();
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.idle")).unwrap(), "1");
        assert_eq!(
            fs::read_to_string(scope.join("cgroup.freeze")).unwrap(),
            "1"
        );
        manager.clear_source(ClampSource::Deferrable);
        assert_eq!(fs::read_to_string(scope.join("cpu.idle")).unwrap(), "0");
        assert_eq!(
            fs::read_to_string(scope.join("cgroup.freeze")).unwrap(),
            "1"
        );
        manager.clear_source(ClampSource::Freeze);
        assert_eq!(
            fs::read_to_string(scope.join("cgroup.freeze")).unwrap(),
            "0"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn clear_source_scope_keeps_other_owners() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        manager
            .set_io_weight("app.slice", ClampSource::Deferrable, Some(5))
            .unwrap();
        manager
            .set_io_weight("app.slice", ClampSource::Stutter, Some(10))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "5");
        manager
            .clear_source_scope("app.slice", ClampSource::Deferrable)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "10");
        manager
            .clear_source_scope("app.slice", ClampSource::Stutter)
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("io.weight")).unwrap(), "20");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn missing_io_files_are_fallback_not_failure() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let devices = vec!["259:0".to_string()];
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        assert_eq!(
            manager
                .set_io_latency("app.slice", ClampSource::Deferrable, Some(75_000), &devices)
                .unwrap(),
            0
        );
        assert_eq!(
            manager
                .set_io_max(
                    "app.slice",
                    ClampSource::Deferrable,
                    Some(IoLimits {
                        rbps: Some(1_048_576),
                        ..IoLimits::UNLIMITED
                    }),
                    &devices,
                )
                .unwrap(),
            0
        );
        fs::create_dir(scope.join("io.max")).unwrap();
        assert!(manager
            .set_io_max(
                "app.slice",
                ClampSource::Deferrable,
                Some(IoLimits {
                    rbps: Some(1_048_576),
                    ..IoLimits::UNLIMITED
                }),
                &devices,
            )
            .is_err());
        let _ = fs::remove_dir_all(root);
    }
}
