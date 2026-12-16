use crate::metrics::parse_psi_str;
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
                let uclamp = if thermal_throttled { "7.50" } else { "15.00" };
                writes.push(("cpu.uclamp.min", uclamp.to_string()));
                writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                writes.push(("cpu.weight", "400".to_string()));
                writes.push(("io.weight", "300".to_string()));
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
                let uclamp = if thermal_throttled { "12.50" } else { "25.00" };
                writes.push(("cpu.uclamp.min", uclamp.to_string()));
                writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                writes.push(("cpu.weight", "600".to_string()));
                writes.push(("io.weight", "500".to_string()));
                writes.push(("cpu.idle", "0".to_string()));
                writes.push(("memory.low", low.to_string()));
                writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                writes.push(("cgroup.freeze", "0".to_string()));
            }
            ScopeRole::Background => {
                writes.push(("cpu.uclamp.min", saved_or(&saved.cpu_uclamp_min, "0.00")));
                writes.push(("cpu.idle", "0".to_string()));
                writes.push(("cgroup.freeze", "0".to_string()));
                if gaming_active {
                    writes.push(("cpu.weight", "20".to_string()));
                    writes.push(("io.weight", "20".to_string()));
                    writes.push(("cpu.uclamp.max", "50.00".to_string()));
                    writes.push(("memory.high", (total / 4).to_string()));
                } else {
                    writes.push(("cpu.weight", saved_or(&saved.cpu_weight, "100")));
                    writes.push(("io.weight", saved_or(&saved.io_weight, "100")));
                    writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                    writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                }
            }
            ScopeRole::Indexer => {
                writes.push(("cpu.idle", "1".to_string()));
                writes.push(("io.weight", "10".to_string()));
                writes.push(("cpu.uclamp.min", saved_or(&saved.cpu_uclamp_min, "0.00")));
                writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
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
                if error.kind() == io::ErrorKind::PermissionDenied {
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
                if error.kind() == io::ErrorKind::PermissionDenied {
                    if let Some(entry) = self.saved.get_mut(&dir) {
                        entry.overlay[index][source.index()] = None;
                    }
                }
                Err(error)
            }
        }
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

    pub fn set_cpuset_cpus(&mut self, rel_cgroup: &str, list: Option<&str>) -> io::Result<()> {
        if self.cpuset_disabled {
            return Ok(());
        }
        let dir = self.dir_or_err(rel_cgroup)?;
        if !dir.join("cpuset.cpus").exists() {
            self.cpuset_disabled = true;
            return Ok(());
        }
        let _ = self.ensure_saved(&dir);
        match list {
            Some(val) => {
                let trimmed = val.trim();
                if let Some(entry) = self.saved.get_mut(&dir) {
                    if entry.cpuset_saved.is_none() {
                        let prev = read_trim(&dir, "cpuset.cpus");
                        // Respect non-empty foreign/admin cpusets we did not write
                        if prev.is_some() && prev.as_deref() != entry.cpuset_written.as_deref() {
                            return Ok(());
                        }
                        entry.cpuset_saved = Some(prev);
                    }
                    if entry.cpuset_written.as_deref() == Some(trimmed) {
                        return Ok(());
                    }
                }
                if let Err(e) = fs::write(dir.join("cpuset.cpus"), trimmed) {
                    self.cpuset_disabled = true;
                    return Err(e);
                }
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.cpuset_written = Some(trimmed.to_string());
                }
                Ok(())
            }
            None => {
                if let Some(entry) = self.saved.get_mut(&dir) {
                    restore_cpuset_field(&dir, entry);
                    entry.cpuset_saved = None;
                    entry.cpuset_written = None;
                }
                Ok(())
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
                let should_clear =
                    match self.apply_fields(&dir, &[(FIELD_NAMES[index], desired)], false) {
                        Ok(()) => true,
                        Err(error) => error.kind() == io::ErrorKind::PermissionDenied,
                    };
                if should_clear {
                    if let Some(scope) = self.saved.get_mut(&dir) {
                        scope.overlay[index][source.index()] = None;
                        if source == ClampSource::DynamicMemory {
                            scope.memory_high_dynamic = false;
                        }
                        cleared += 1;
                    }
                }
            }
        }
        cleared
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
                        let denied = error.kind() == io::ErrorKind::PermissionDenied;
                        if !denied && first_error.is_none() {
                            first_error = Some(error);
                        }
                        denied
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
        first_error.map_or(Ok(()), Err)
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
        if !self.saved.contains_key(dir) {
            let saved = SavedScope {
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
            };
            self.saved.insert(dir.to_path_buf(), saved);
        }
        self.saved.get(dir).expect("saved scope was inserted")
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
            return (left - right).abs() < 0.005;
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

fn restore_cpuset_field(dir: &Path, saved: &SavedScope) {
    let Some(ref orig_opt) = saved.cpuset_saved else {
        return;
    };
    let Some(ref written) = saved.cpuset_written else {
        return;
    };
    if read_trim(dir, "cpuset.cpus").as_deref() == Some(written.as_str()) {
        let val = orig_opt.as_deref().unwrap_or("\n");
        let _ = fs::write(dir.join("cpuset.cpus"), val);
    }
}

fn restore_saved(dir: &Path, saved: &SavedScope) {
    // Unfreeze first. Restore only values still exactly as syszen left them;
    // a later systemd/GameMode/administrator change is not ours to erase.
    for index in [7, 3, 4, 0, 1, 2, 5, 6] {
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
    restore_cpuset_field(dir, saved);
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
        fs::create_dir_all(&scope).unwrap();
        fs::create_dir_all(&foreign).unwrap();
        fs::write(scope.join("cpuset.cpus"), "").unwrap();
        fs::write(foreign.join("cpuset.cpus"), "0-3\n").unwrap();

        let mut mgr = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        mgr.set_cpuset_cpus("bg.scope", Some("4-7")).unwrap();
        assert_eq!(
            fs::read_to_string(scope.join("cpuset.cpus")).unwrap(),
            "4-7"
        );
        // Foreign non-empty cpuset must not be overwritten
        mgr.set_cpuset_cpus("pinned.scope", Some("4-7")).unwrap();
        assert_eq!(
            fs::read_to_string(foreign.join("cpuset.cpus")).unwrap(),
            "0-3\n"
        );
        // Restoring previously empty cpuset writes newline so kernel inherits parent
        mgr.set_cpuset_cpus("bg.scope", None).unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpuset.cpus")).unwrap(), "\n");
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
}
