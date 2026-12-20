use crate::config::Aggressiveness;
use crate::metrics::{parse_psi_str, PsiStats};
use crate::sys::{current_uid, now_monotonic_ms, page_size_bytes, O_NOFOLLOW};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
    latency_prev: Option<Option<u64>>,
    latency_foreign: bool,
    latency_unsupported: bool,
    latency_overlay: [Option<u64>; CLAMP_SOURCES],
    max_original: IoLimits,
    max_written: Option<IoLimits>,
    max_prev: Option<IoLimits>,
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
    cpuset_prev: Option<Option<String>>,
    written: [Option<String>; 8],
    journal_prev: [Option<Option<String>>; 8],
    journal_dev: u64,
    journal_ino: u64,
    foreign_mask: u8,
    base: [Option<String>; 8],
    overlay: [[Option<String>; CLAMP_SOURCES]; 8],
    io_devices: HashMap<String, SavedIoDevice>,
}

#[derive(Clone, Debug)]
struct JournalConfig {
    dir: PathBuf,
    boot_id: Option<String>,
    uid: u32,
    active: bool,
}

#[derive(Default)]
struct JournalOverrides {
    fields: [Option<String>; 8],
    cpuset: Option<String>,
    latency: HashMap<String, Option<u64>>,
    max: HashMap<String, IoLimits>,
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

#[derive(Clone)]
struct PlannedWrite<'a> {
    index: usize,
    name: &'static str,
    before: Option<String>,
    desired: &'a str,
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
    /// When the global cpuset controller was judged unavailable, and until when
    /// that judgement holds. A transient absence is re-probed after the TTL
    /// instead of disabling cpuset steering for the whole session.
    cpuset_disabled_until_ms: Option<u64>,
    journal: Option<JournalConfig>,
    journal_cache: HashMap<PathBuf, Vec<u8>>,
    io_weight_effective: bool,
    cpu_controls_effective: bool,
    /// Set when a journal file could not be parsed and was quarantined. The
    /// daemon keeps running (no crash loop) but reports degraded honestly.
    journal_degraded: bool,
}

pub fn default_journal_dir() -> PathBuf {
    if let Some(dir) = crate::config::env_dir("XDG_RUNTIME_DIR") {
        return dir.join("syszen-cgroup-journal");
    }
    let uid = current_uid();
    let run_dir = PathBuf::from(format!("/run/user/{uid}"));
    if run_dir.is_dir() {
        return run_dir.join("syszen-cgroup-journal");
    }
    std::env::temp_dir().join(format!("syszen-{uid}-cgroup-journal"))
}

pub fn read_boot_id() -> Option<String> {
    let value = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let value = value.trim().to_owned();
    valid_boot_id(&value).then_some(value)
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
            cpuset_disabled_until_ms: None,
            journal: None,
            journal_cache: HashMap::new(),
            // Policy overwrites this from detected metrics before any
            // role, governor or stutter write on every tick.
            io_weight_effective: true,
            cpu_controls_effective: true,
            journal_degraded: false,
        }
    }

    pub fn configure_journal(
        &mut self,
        dir: PathBuf,
        boot_id: Option<String>,
        uid: u32,
        active: bool,
    ) -> io::Result<usize> {
        if self.journal.is_some() {
            return Ok(0);
        }
        self.journal = Some(JournalConfig {
            dir,
            boot_id,
            uid,
            active,
        });
        if active {
            self.recover_journal()
        } else {
            Ok(0)
        }
    }

    pub fn activate_journal(&mut self) -> io::Result<usize> {
        let should_recover = match self.journal.as_mut() {
            Some(config) if !config.active => {
                config.active = true;
                true
            }
            _ => false,
        };
        if should_recover {
            self.recover_journal()
        } else {
            Ok(0)
        }
    }

    pub fn deactivate_journal(&mut self) {
        if let Some(config) = self.journal.as_mut() {
            config.active = false;
        }
    }

    fn recover_journal(&mut self) -> io::Result<usize> {
        let Some(config) = self.journal.clone() else {
            return Ok(0);
        };
        if !config.active {
            return Ok(0);
        }
        let boot_id = config
            .boot_id
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "boot_id is unavailable"))?;
        ensure_journal_dir(&config)?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(&config.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "journal") {
                paths.push(path);
            }
        }
        paths.sort();
        if paths.len() > 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many cgroup journal files",
            ));
        }
        let mut processed = 0usize;
        for path in paths {
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !metadata.is_file() || metadata.uid() != config.uid || metadata.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cgroup journal file is not usable",
                ));
            }
            let parsed = read_journal_file(&path).and_then(|text| parse_journal(&text));
            let Some(parsed) = parsed else {
                // RULE fail-closed-without-crashloop: an unparsable file may be
                // a truncated write from a crash mid-transaction, so never guess
                // what the missing fields meant. Quarantine it (rename, keeping
                // the bytes) and keep running with an honest degraded state
                // instead of aborting the whole daemon into a Restart=on-failure
                // crash loop. The clamps it described are left in place.
                let quarantined =
                    path.with_extension(format!("journal.bad.{}", now_monotonic_ms()));
                match fs::rename(&path, &quarantined) {
                    Ok(()) => {
                        eprintln!(
                            "syszen: cgroup journal quarantined at {}; previous clamps left in place (degraded)",
                            quarantined.display()
                        );
                    }
                    Err(_) => {
                        eprintln!(
                            "syszen: cgroup journal at {} is not parsable and could not be quarantined; left in place (degraded)",
                            path.display()
                        );
                    }
                }
                self.journal_degraded = true;
                continue;
            };
            if parsed.boot_id != boot_id
                || parsed.uid != config.uid
                || path.file_stem().and_then(|stem| stem.to_str())
                    != Some(journal_file_stem(&parsed.rel).as_str())
            {
                let _ = fs::remove_file(&path);
                continue;
            }
            let Some(dir) = self.cgroup_dir(&parsed.rel) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            let identity_ok = fs::metadata(&dir).is_ok_and(|metadata| {
                metadata.is_dir()
                    && metadata.dev() == parsed.scope.journal_dev
                    && metadata.ino() == parsed.scope.journal_ino
            });
            if !identity_ok {
                let _ = fs::remove_file(&path);
                self.journal_cache.remove(&dir);
                continue;
            }
            let mut scope = parsed.scope;
            restore_saved(&dir, &mut scope);
            processed += 1;
            if scope_has_pending(&scope, None) {
                self.saved.insert(dir.clone(), scope);
                let _ = self.sync_journal(&dir);
            } else {
                self.saved.remove(&dir);
                self.journal_cache.remove(&dir);
                let _ = fs::remove_file(&path);
            }
        }
        Ok(processed)
    }

    fn rel_for_dir(&self, dir: &Path) -> Option<String> {
        let rel_path = dir.strip_prefix(&self.root).ok()?;
        let mut rel = String::with_capacity(rel_path.as_os_str().len());
        for component in rel_path.components() {
            let Component::Normal(part) = component else {
                return None;
            };
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(part.to_str()?);
        }
        valid_rel_cgroup(&rel).then_some(rel)
    }

    fn sync_journal(&mut self, dir: &Path) -> io::Result<()> {
        self.sync_journal_inner(dir, None)
    }

    fn sync_journal_intent(&mut self, dir: &Path, overrides: &JournalOverrides) -> io::Result<()> {
        self.sync_journal_inner(dir, Some(overrides))
    }

    fn sync_journal_inner(
        &mut self,
        dir: &Path,
        overrides: Option<&JournalOverrides>,
    ) -> io::Result<()> {
        let Some(config) = self.journal.clone() else {
            return Ok(());
        };
        if !config.active {
            return Ok(());
        }
        let boot_id = config
            .boot_id
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "boot_id is unavailable"))?;
        if !valid_boot_id(&boot_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "boot_id is invalid",
            ));
        }
        let rel = self.rel_for_dir(dir).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid cgroup journal path")
        })?;
        let path = config
            .dir
            .join(format!("{}.journal", journal_file_stem(&rel)));
        if self.saved.get(dir).is_some_and(|scope| {
            scope_has_pending(scope, overrides)
                && (scope.journal_dev == 0 || scope.journal_ino == 0)
        }) {
            return Err(io::Error::other("cgroup scope identity is unavailable"));
        }
        let bytes = self
            .saved
            .get(dir)
            .and_then(|scope| serialize_journal(scope, &rel, &boot_id, config.uid, overrides));
        let Some(bytes) = bytes else {
            if !self.journal_cache.contains_key(dir) {
                return Ok(());
            }
            ensure_journal_dir(&config)?;
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            self.journal_cache.remove(dir);
            return Ok(());
        };
        let valid = bytes.len() <= 65_536
            && std::str::from_utf8(&bytes)
                .ok()
                .and_then(parse_journal)
                .is_some_and(|parsed| {
                    parsed.rel == rel && parsed.boot_id == boot_id && parsed.uid == config.uid
                });
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup journal state is not serializable",
            ));
        }
        if self.journal_cache.get(dir) == Some(&bytes) {
            return Ok(());
        }
        ensure_journal_dir(&config)?;
        let tmp = path.with_extension("tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&bytes)?;
        drop(file);
        fs::rename(&tmp, &path)?;
        self.journal_cache.insert(dir.to_path_buf(), bytes);
        Ok(())
    }

    fn delete_journal_for_dir(&mut self, dir: &Path) {
        let Some(config) = self.journal.clone() else {
            return;
        };
        if !config.active {
            return;
        }
        if let Some(rel) = self.rel_for_dir(dir) {
            if ensure_journal_dir(&config).is_ok() {
                let path = config
                    .dir
                    .join(format!("{}.journal", journal_file_stem(&rel)));
                let _ = fs::remove_file(path);
            }
        }
        self.journal_cache.remove(dir);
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
        let io_weight_effective = self.io_weight_effective;
        let cpu_controls_effective = self.cpu_controls_effective;
        let saved = self.ensure_saved(&dir);
        let reserve = (2 * 1024 * 1024 * 1024u64).min(total / 3);
        let max_low_budget = total.saturating_sub(reserve);
        let mut writes: Vec<(&str, String)> = Vec::with_capacity(8);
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
                    let page_size = page_size_bytes();
                    let mem_high_bytes = ((total / memory_divisor) / page_size).max(1) * page_size;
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
        if !io_weight_effective {
            // Restore the pre-syszen value instead of leaving an earlier
            // ineffective dose in place when iocost disappears.
            let original = saved_or(&saved.io_weight, "100");
            for (name, desired) in &mut writes {
                if *name == "io.weight" {
                    *desired = original.clone();
                }
            }
        }
        if !cpu_controls_effective {
            // sched_ext may ignore proportional CPU controls (measured with
            // lavd: weight/idle/uclamp did not change the CPU share). Keep
            // the pre-syszen values instead of recording a fictitious dose;
            // cpuset/freeze remain the effective CPU mechanisms.
            for (name, desired) in &mut writes {
                *desired = match *name {
                    "cpu.weight" => saved_or(&saved.cpu_weight, "100"),
                    "cpu.idle" => saved_or(&saved.cpu_idle, "0"),
                    "cpu.uclamp.min" => saved_or(&saved.cpu_uclamp_min, "0.00"),
                    "cpu.uclamp.max" => saved_or(&saved.cpu_uclamp_max, "max"),
                    _ => continue,
                };
            }
        }
        let mut base_updates = Vec::with_capacity(writes.len());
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

    pub fn set_cpu_controls_effective(&mut self, effective: bool) {
        self.cpu_controls_effective = effective;
    }

    /// True when a journal file could not be parsed at startup and was
    /// quarantined: live clamps are left in place and never guessed, but the
    /// daemon keeps running (audit-2026-12-20 P2-2: aborting here would crash
    /// loop under Restart=on-failure).
    pub fn journal_degraded(&self) -> bool {
        self.journal_degraded
    }

    pub fn cpu_controls_effective(&self) -> bool {
        self.cpu_controls_effective
    }

    pub fn set_cpu_weight(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        weight: Option<u32>,
    ) -> io::Result<()> {
        let weight = if self.cpu_controls_effective {
            weight
        } else {
            None
        };
        self.set_weight_file(rel_cgroup, "cpu.weight", source, weight, |s| &s.cpu_weight)
    }

    pub fn set_io_weight(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
        weight: Option<u32>,
    ) -> io::Result<()> {
        // io.weight is executed by iocost. Without it the write is a
        // no-op dose, so do not record an overlay or a stutter experiment.
        // A dose request instead clears this owner's earlier overlay;
        // clearing and restore (None) always proceed.
        let weight = if weight.is_some() && !self.io_weight_effective {
            None
        } else {
            weight
        };
        self.set_weight_file(rel_cgroup, "io.weight", source, weight, |s| &s.io_weight)
    }

    pub fn set_io_weight_effective(&mut self, effective: bool) {
        self.io_weight_effective = effective;
    }

    pub fn io_weight_effective(&self) -> bool {
        self.io_weight_effective
    }

    pub fn scope_exists(&self, rel_cgroup: &str) -> bool {
        self.cgroup_dir(rel_cgroup).is_some_and(|dir| dir.is_dir())
    }

    /// Kernel-confirmed freeze state from cgroup.events. A frozen
    /// ancestor freezes the whole subtree, so every prefix is checked.
    /// None means the state is not confirmable (missing scope/events).
    pub fn scope_frozen(&self, rel_cgroup: &str) -> Option<bool> {
        self.cgroup_dir(rel_cgroup)?;
        let mut current = self.root.clone();
        let mut confirmed_unfrozen = true;
        let mut seen_component = false;
        for component in Path::new(rel_cgroup).components() {
            seen_component = true;
            let Component::Normal(part) = component else {
                return None;
            };
            current.push(part);
            current.push("cgroup.events");
            let text = fs::read_to_string(&current);
            current.pop();
            let Ok(text) = text else {
                confirmed_unfrozen = false;
                continue;
            };
            let mut value = None;
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                if parts.next() == Some("frozen") {
                    match parts.next() {
                        Some("1") => value = Some(true),
                        Some("0") => value = Some(false),
                        _ => {}
                    }
                }
            }
            match value {
                Some(true) => return Some(true),
                Some(false) => {}
                None => confirmed_unfrozen = false,
            }
        }
        if !seen_component {
            return None;
        }
        confirmed_unfrozen.then_some(false)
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
        let idle = if self.cpu_controls_effective {
            idle
        } else {
            None
        };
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

    /// True while the global cpuset controller is judged unavailable.
    ///
    /// RULE per-scope-error-isolation: the judgement is time-boxed. Once the
    /// TTL elapses the flag clears and the controller is probed again by the
    /// next write, so a transient boot-order absence never disables cpuset
    /// steering for the whole session.
    fn cpuset_unavailable(&mut self) -> bool {
        if !self.cpuset_disabled {
            return false;
        }
        match self.cpuset_disabled_until_ms {
            Some(until) if now_monotonic_ms() >= until => {
                self.cpuset_disabled = false;
                self.cpuset_disabled_until_ms = None;
                false
            }
            _ => true,
        }
    }

    pub fn effective_cpuset_str(&mut self, rel_cgroup: &str) -> Option<String> {
        if self.cpuset_unavailable() {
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
                if let Some(dir) = self.cgroup_dir(rel_cgroup) {
                    self.saved.remove(&dir);
                    self.delete_journal_for_dir(&dir);
                }
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        if !dir.join("cpuset.cpus").exists() {
            if let Some(entry) = self.saved.get_mut(&dir) {
                entry.cpuset_saved = None;
                entry.cpuset_written = None;
                entry.cpuset_prev = None;
            }
            let _ = self.sync_journal(&dir);
            return Ok(false);
        }
        let _ = self.ensure_saved(&dir);
        match list {
            Some(val) => {
                if self.cpuset_unavailable() {
                    return Ok(false);
                }
                let trimmed = val.trim();
                let current = read_trim(&dir, "cpuset.cpus");
                let mut foreign = false;
                let mut already = false;
                let mut journal_dirty = false;
                if let Some(entry) = self.saved.get_mut(&dir) {
                    if entry.cpuset_saved.is_none() {
                        if current.is_some() {
                            foreign = true;
                        } else {
                            entry.cpuset_saved = Some(None);
                        }
                    } else {
                        let ours = entry.cpuset_written.as_deref() == current.as_deref()
                            || entry
                                .cpuset_prev
                                .as_ref()
                                .is_some_and(|prev| prev == &current)
                            || (entry.cpuset_written.is_none()
                                && entry.cpuset_prev.is_none()
                                && entry.cpuset_saved.as_ref() == Some(&current));
                        if !ours {
                            foreign = true;
                            entry.cpuset_saved = None;
                            entry.cpuset_written = None;
                            entry.cpuset_prev = None;
                            journal_dirty = true;
                        }
                    }
                    already = !foreign
                        && current.as_deref() == Some(trimmed)
                        && (entry.cpuset_written.as_deref() == Some(trimmed)
                            || entry
                                .cpuset_prev
                                .as_ref()
                                .is_some_and(|prev| prev.as_deref() == Some(trimmed))
                            || entry
                                .cpuset_saved
                                .as_ref()
                                .is_some_and(|original| original.as_deref() == Some(trimmed)));
                    if already
                        && (entry.cpuset_written.as_deref() != Some(trimmed)
                            || entry.cpuset_prev.is_some())
                    {
                        entry.cpuset_written = Some(trimmed.to_string());
                        entry.cpuset_prev = None;
                        journal_dirty = true;
                    }
                }
                if foreign {
                    if journal_dirty {
                        let _ = self.sync_journal(&dir);
                    }
                    return Ok(false);
                }
                if already {
                    if journal_dirty {
                        let _ = self.sync_journal(&dir);
                    }
                    return Ok(true);
                }
                let previous_prev = self
                    .saved
                    .get(&dir)
                    .and_then(|entry| entry.cpuset_prev.clone());
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.cpuset_prev = Some(current.clone());
                }
                let overrides = JournalOverrides {
                    cpuset: Some(trimmed.to_string()),
                    ..JournalOverrides::default()
                };
                if let Err(error) = self.sync_journal_intent(&dir, &overrides) {
                    if let Some(entry) = self.saved.get_mut(&dir) {
                        entry.cpuset_prev = previous_prev;
                    }
                    return Err(error);
                }
                if let Err(e) = fs::write(dir.join("cpuset.cpus"), trimmed) {
                    // RULE per-scope-error-isolation: a failure while writing
                    // one scope must not disable the subsystem. EACCES during
                    // delegation is per-scope; a missing file on this scope
                    // (ENOENT) means this scope lacks the controller but
                    // others may have it. Only the kernel's global rejection
                    // (EOPNOTSUPP: controller not mounted/unconfigured) is
                    // global, and even that is re-probed after a TTL instead
                    // of standing for the rest of the session.
                    if e.raw_os_error() == Some(95) {
                        // EOPNOTSUPP
                        self.cpuset_disabled = true;
                        self.cpuset_disabled_until_ms =
                            Some(now_monotonic_ms().saturating_add(60_000));
                    }
                    let now = read_trim(&dir, "cpuset.cpus");
                    if let Some(entry) = self.saved.get_mut(&dir) {
                        entry.cpuset_prev = None;
                        if now.as_deref() == Some(trimmed) {
                            entry.cpuset_written = Some(trimmed.to_string());
                        } else if now != current {
                            entry.cpuset_saved = None;
                            entry.cpuset_written = None;
                        }
                    }
                    let _ = self.sync_journal(&dir);
                    return Err(e);
                }
                let actual = read_trim(&dir, "cpuset.cpus").unwrap_or_else(|| trimmed.to_string());
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.cpuset_written = Some(actual);
                    entry.cpuset_prev = None;
                }
                let _ = self.sync_journal(&dir);
                Ok(true)
            }
            None => {
                let restored = {
                    let Some(entry) = self.saved.get_mut(&dir) else {
                        return Ok(true);
                    };
                    match restore_cpuset_field(&dir, entry) {
                        Ok(restored) => {
                            entry.cpuset_saved = None;
                            entry.cpuset_written = None;
                            entry.cpuset_prev = None;
                            Ok(restored)
                        }
                        Err(error) => Err(error),
                    }
                };
                let _ = self.sync_journal(&dir);
                restored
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
            // Kernel reads are plain numbers, but never trust a float:
            // NaN/inf or negatives would truncate to garbage.
            .filter(|f| f.is_finite() && *f >= 0.0)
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
        if let Some(mut saved) = self.saved.remove(&dir) {
            if dir.is_dir() {
                restore_saved(&dir, &mut saved);
                if scope_has_pending(&saved, None) {
                    self.saved.insert(dir.clone(), saved);
                    let _ = self.sync_journal(&dir);
                } else {
                    self.delete_journal_for_dir(&dir);
                }
            } else {
                self.delete_journal_for_dir(&dir);
            }
        }
        Ok(())
    }

    pub fn restore_all(&mut self) {
        let saved = std::mem::take(&mut self.saved);
        let mut retained = HashMap::new();
        for (dir, mut scope) in saved {
            if dir.is_dir() {
                restore_saved(&dir, &mut scope);
                if scope_has_pending(&scope, None) {
                    retained.insert(dir, scope);
                } else {
                    self.delete_journal_for_dir(&dir);
                }
            } else {
                self.delete_journal_for_dir(&dir);
            }
        }
        self.saved = retained;
        for dir in self.saved.keys().cloned().collect::<Vec<_>>() {
            let _ = self.sync_journal(&dir);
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

    /// Whether `source` still owns a nested-keyed IO overlay
    /// (`io.max` or `io.latency`) on this scope.
    pub fn has_source_io_overlay(&self, rel_cgroup: &str, source: ClampSource) -> bool {
        let Some(dir) = self.cgroup_dir(rel_cgroup) else {
            return false;
        };
        self.saved.get(&dir).is_some_and(|scope| {
            scope.io_devices.values().any(|device| {
                device.latency_overlay[source.index()].is_some()
                    || device.max_overlay[source.index()].is_some()
            })
        })
    }

    /// Clear only one owner's nested-keyed IO overlays on one scope.
    /// Field overlays of the same owner (for example a CPU clamp) stay.
    pub fn clear_io_source_scope(
        &mut self,
        rel_cgroup: &str,
        source: ClampSource,
    ) -> io::Result<()> {
        let dir = self.dir_or_err(rel_cgroup)?;
        self.clear_io_source_dir(&dir, source).map(|_| ())
    }

    /// Scopes where a CPU or IO overlay from `source` is still tracked
    /// after a blanket clear, as `[cpu_remaining, io_remaining]`. The IO
    /// side covers `io.weight` and the nested `io.max`/`io.latency`
    /// fallback alike, so a failed fallback clear keeps its retry.
    pub fn source_overlay_scopes(&self, source: ClampSource) -> Vec<(String, [bool; 2])> {
        self.saved
            .iter()
            .filter_map(|(dir, scope)| {
                let remaining = [
                    scope.overlay[0][source.index()].is_some(),
                    scope.overlay[1][source.index()].is_some()
                        || scope.io_devices.values().any(|device| {
                            device.latency_overlay[source.index()].is_some()
                                || device.max_overlay[source.index()].is_some()
                        }),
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
                    entry.latency_prev = None;
                    entry.latency_foreign = false;
                }
            }
            let _ = self.sync_journal(dir);
            return Ok(0);
        };
        let max_map = read_io_max_map(dir).unwrap_or_default();
        let devices = resolve_io_devices(dir, devices);
        if devices.is_empty() {
            return Ok(0);
        }
        let mut planned: Vec<IoLatencyPlan> = Vec::with_capacity(devices.len());
        let mut journal_dirty = false;
        {
            let scope = self.saved.get_mut(dir).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "cgroup scope is not tracked")
            })?;
            for device in devices {
                let current = current_map.get(&device).copied().flatten();
                if !scope.io_devices.contains_key(&device) {
                    scope.io_devices.insert(
                        device.clone(),
                        SavedIoDevice {
                            latency_original: current,
                            max_original: max_map.get(&device).copied().unwrap_or_default(),
                            ..SavedIoDevice::default()
                        },
                    );
                }
                let Some(entry) = scope.io_devices.get_mut(&device) else {
                    continue;
                };
                if entry.latency_unsupported && candidate.is_some() {
                    entry.latency_overlay[source.index()] = None;
                    continue;
                }
                let expected = entry.latency_written.unwrap_or(entry.latency_original);
                if entry.latency_foreign
                    || (current != expected && Some(current) != entry.latency_prev)
                {
                    journal_dirty |= !entry.latency_foreign
                        || entry.latency_written.is_some()
                        || entry.latency_prev.is_some();
                    entry.latency_foreign = true;
                    entry.latency_written = None;
                    entry.latency_prev = None;
                    entry.latency_overlay[source.index()] = None;
                    continue;
                }
                let desired = effective_latency(entry, source, candidate);
                planned.push((device, current, desired));
            }
        }

        let planned_snapshot = planned.clone();
        if planned.iter().any(|(_, before, desired)| before != desired) {
            let mut overrides = JournalOverrides::default();
            let mut previous_prevs = Vec::with_capacity(planned.len());
            if let Some(scope) = self.saved.get_mut(dir) {
                for (device, before, desired) in &planned {
                    if before != desired {
                        overrides.latency.insert(device.clone(), *desired);
                        if let Some(entry) = scope.io_devices.get_mut(device) {
                            previous_prevs.push((device.clone(), entry.latency_prev));
                            entry.latency_prev = Some(*before);
                        }
                    }
                }
            }
            if let Err(error) = self.sync_journal_intent(dir, &overrides) {
                if let Some(scope) = self.saved.get_mut(dir) {
                    for (device, prev) in previous_prevs {
                        if let Some(entry) = scope.io_devices.get_mut(&device) {
                            entry.latency_prev = prev;
                        }
                    }
                }
                return Err(error);
            }
        }
        let mut applied: Vec<IoLatencyApplied> = Vec::with_capacity(planned.len());
        let mut unchanged: Vec<(String, Option<u64>)> = Vec::with_capacity(planned.len());
        for (device, before, desired) in planned {
            if desired == before {
                unchanged.push((device, before));
                continue;
            }
            let line = format!("{} target={}\n", device, desired.unwrap_or(0));
            if let Err(error) = fs::write(dir.join("io.latency"), line) {
                if candidate.is_some() && io_unsupported_error(&error) {
                    if let Some(entry) = self
                        .saved
                        .get_mut(dir)
                        .and_then(|scope| scope.io_devices.get_mut(&device))
                    {
                        entry.latency_unsupported = true;
                        entry.latency_written = None;
                        entry.latency_prev = None;
                        entry.latency_overlay[source.index()] = None;
                    }
                    journal_dirty = true;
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
                let failed = (device.clone(), before, desired, desired);
                if let Some(scope) = self.saved.get_mut(dir) {
                    for (planned_device, _, _) in &planned_snapshot {
                        if let Some(entry) = scope.io_devices.get_mut(planned_device) {
                            entry.latency_prev = None;
                        }
                    }
                    for (done_device, done_before, _, done_actual) in
                        applied.iter().chain(std::iter::once(&failed))
                    {
                        let now = read_io_latency_map(dir)
                            .and_then(|map| map.get(done_device).copied().flatten());
                        if let Some(entry) = scope.io_devices.get_mut(done_device) {
                            if now == *done_actual || now == *done_before {
                                entry.latency_written = Some(now);
                                entry.latency_foreign = false;
                            } else {
                                entry.latency_foreign = true;
                                entry.latency_written = None;
                                entry.latency_overlay[source.index()] = None;
                            }
                            entry.latency_prev = None;
                        }
                    }
                }
                let _ = self.sync_journal(dir);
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
                    entry.latency_prev = None;
                    entry.latency_overlay[source.index()] = None;
                }
                journal_dirty = true;
                continue;
            }
            applied.push((device, before, desired, actual));
        }
        let count = applied.len() + unchanged.len();
        let mut need_sync = journal_dirty
            || planned_snapshot
                .iter()
                .any(|(_, before, desired)| before != desired);
        if let Some(scope) = self.saved.get_mut(dir) {
            for (device, current) in unchanged {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.latency_overlay[source.index()] = candidate;
                    entry.latency_written = Some(current);
                    need_sync |= entry.latency_prev.is_some();
                    entry.latency_prev = None;
                    entry.latency_foreign = false;
                }
            }
            for (device, _, _, actual) in applied {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.latency_overlay[source.index()] = candidate;
                    entry.latency_written = Some(actual);
                    entry.latency_prev = None;
                    entry.latency_foreign = false;
                    entry.latency_unsupported = false;
                }
            }
        }
        if need_sync {
            let _ = self.sync_journal(dir);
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
                    entry.max_prev = None;
                    entry.max_foreign = false;
                }
            }
            let _ = self.sync_journal(dir);
            return Ok(0);
        };
        let latency_map = read_io_latency_map(dir).unwrap_or_default();
        let devices = resolve_io_devices(dir, devices);
        if devices.is_empty() {
            return Ok(0);
        }
        let mut planned: Vec<IoMaxPlan> = Vec::with_capacity(devices.len());
        let mut journal_dirty = false;
        {
            let scope = self.saved.get_mut(dir).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "cgroup scope is not tracked")
            })?;
            for device in devices {
                let current = current_map.get(&device).copied().unwrap_or_default();
                if !scope.io_devices.contains_key(&device) {
                    scope.io_devices.insert(
                        device.clone(),
                        SavedIoDevice {
                            latency_original: latency_map.get(&device).copied().flatten(),
                            max_original: current,
                            ..SavedIoDevice::default()
                        },
                    );
                }
                let Some(entry) = scope.io_devices.get_mut(&device) else {
                    continue;
                };
                if entry.max_unsupported && candidate.is_some() {
                    entry.max_overlay[source.index()] = None;
                    continue;
                }
                let expected = entry.max_written.unwrap_or(entry.max_original);
                if entry.max_foreign || (current != expected && Some(current) != entry.max_prev) {
                    journal_dirty |= !entry.max_foreign
                        || entry.max_written.is_some()
                        || entry.max_prev.is_some();
                    entry.max_foreign = true;
                    entry.max_written = None;
                    entry.max_prev = None;
                    entry.max_overlay[source.index()] = None;
                    continue;
                }
                let desired = effective_io_max(entry, source, candidate);
                planned.push((device, current, desired));
            }
        }

        let planned_snapshot = planned.clone();
        if planned.iter().any(|(_, before, desired)| before != desired) {
            let mut overrides = JournalOverrides::default();
            let mut previous_prevs = Vec::with_capacity(planned.len());
            if let Some(scope) = self.saved.get_mut(dir) {
                for (device, before, desired) in &planned {
                    if before != desired {
                        overrides.max.insert(device.clone(), *desired);
                        if let Some(entry) = scope.io_devices.get_mut(device) {
                            previous_prevs.push((device.clone(), entry.max_prev));
                            entry.max_prev = Some(*before);
                        }
                    }
                }
            }
            if let Err(error) = self.sync_journal_intent(dir, &overrides) {
                if let Some(scope) = self.saved.get_mut(dir) {
                    for (device, prev) in previous_prevs {
                        if let Some(entry) = scope.io_devices.get_mut(&device) {
                            entry.max_prev = prev;
                        }
                    }
                }
                return Err(error);
            }
        }
        let mut applied: Vec<IoMaxApplied> = Vec::with_capacity(planned.len());
        let mut unchanged: Vec<(String, IoLimits)> = Vec::with_capacity(planned.len());
        for (device, before, desired) in planned {
            if desired == before {
                unchanged.push((device, before));
                continue;
            }
            if let Err(error) = fs::write(dir.join("io.max"), io_max_line(&device, desired)) {
                if candidate.is_some() && io_unsupported_error(&error) {
                    if let Some(entry) = self
                        .saved
                        .get_mut(dir)
                        .and_then(|scope| scope.io_devices.get_mut(&device))
                    {
                        entry.max_unsupported = true;
                        entry.max_written = None;
                        entry.max_prev = None;
                        entry.max_overlay[source.index()] = None;
                    }
                    journal_dirty = true;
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
                let failed = (device.clone(), before, desired, desired);
                if let Some(scope) = self.saved.get_mut(dir) {
                    for (planned_device, _, _) in &planned_snapshot {
                        if let Some(entry) = scope.io_devices.get_mut(planned_device) {
                            entry.max_prev = None;
                        }
                    }
                    for (done_device, done_before, _, done_actual) in
                        applied.iter().chain(std::iter::once(&failed))
                    {
                        let now = read_io_max_map(dir)
                            .and_then(|map| map.get(done_device).copied())
                            .unwrap_or_default();
                        if let Some(entry) = scope.io_devices.get_mut(done_device) {
                            if now == *done_actual || now == *done_before {
                                entry.max_written = Some(now);
                                entry.max_foreign = false;
                            } else {
                                entry.max_foreign = true;
                                entry.max_written = None;
                                entry.max_overlay[source.index()] = None;
                            }
                            entry.max_prev = None;
                        }
                    }
                }
                let _ = self.sync_journal(dir);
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
                    entry.max_prev = None;
                    entry.max_overlay[source.index()] = None;
                }
                journal_dirty = true;
                continue;
            }
            applied.push((device, before, desired, actual));
        }
        let count = applied.len() + unchanged.len();
        let mut need_sync = journal_dirty
            || planned_snapshot
                .iter()
                .any(|(_, before, desired)| before != desired);
        if let Some(scope) = self.saved.get_mut(dir) {
            for (device, current) in unchanged {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.max_overlay[source.index()] = candidate;
                    entry.max_written = Some(current);
                    need_sync |= entry.max_prev.is_some();
                    entry.max_prev = None;
                    entry.max_foreign = false;
                }
            }
            for (device, _, _, actual) in applied {
                if let Some(entry) = scope.io_devices.get_mut(&device) {
                    entry.max_overlay[source.index()] = candidate;
                    entry.max_written = Some(actual);
                    entry.max_prev = None;
                    entry.max_foreign = false;
                    entry.max_unsupported = false;
                }
            }
        }
        if need_sync {
            let _ = self.sync_journal(dir);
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
        let mut journal_dirty = false;
        let mut planning_error = None;
        let mut field_path = dir.to_path_buf();
        {
            let scope = self.saved.get_mut(dir).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "cgroup scope is not tracked")
            })?;
            for (name, desired) in writes {
                let Some(index) = FIELD_NAMES.iter().position(|field| field == name) else {
                    planning_error = Some(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unmanaged cgroup field",
                    ));
                    break;
                };
                field_path.push(name);
                let current = match read_trim_path(&field_path) {
                    Ok(current) => current,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        field_path.pop();
                        if require_all {
                            planning_error = Some(io::Error::new(
                                io::ErrorKind::NotFound,
                                "cgroup controller field is missing",
                            ));
                            break;
                        }
                        continue;
                    }
                    Err(_) => None,
                };
                field_path.pop();
                let expected = scope.written[index]
                    .as_deref()
                    .or_else(|| saved_value(scope, index));
                let prev_matches = scope.journal_prev[index].as_ref().is_some_and(|prev| {
                    option_values_equal(name, current.as_deref(), prev.as_deref())
                });
                if scope.foreign_mask & (1 << index) != 0
                    || (!option_values_equal(name, current.as_deref(), expected) && !prev_matches)
                {
                    journal_dirty |= scope.foreign_mask & (1 << index) == 0
                        || scope.written[index].is_some()
                        || scope.journal_prev[index].is_some();
                    scope.foreign_mask |= 1 << index;
                    scope.written[index] = None;
                    scope.journal_prev[index] = None;
                    if require_all {
                        planning_error = Some(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "cgroup field is owned by another controller",
                        ));
                        break;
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
                    desired: desired.as_str(),
                });
            }
        }

        if let Some(error) = planning_error {
            if journal_dirty {
                let _ = self.sync_journal(dir);
            }
            return Err(error);
        }
        if planned.is_empty() {
            if journal_dirty {
                let _ = self.sync_journal(dir);
            }
            return Ok(());
        }
        let mut overrides = JournalOverrides::default();
        let mut previous_prevs = Vec::with_capacity(planned.len());
        if let Some(scope) = self.saved.get_mut(dir) {
            for write in &planned {
                overrides.fields[write.index] = Some(write.desired.to_owned());
                previous_prevs.push((write.index, scope.journal_prev[write.index].clone()));
                scope.journal_prev[write.index] = Some(write.before.clone());
            }
        }
        if let Err(error) = self.sync_journal_intent(dir, &overrides) {
            if let Some(scope) = self.saved.get_mut(dir) {
                for (index, prev) in previous_prevs {
                    scope.journal_prev[index] = prev;
                }
            }
            return Err(error);
        }

        let mut applied: Vec<(usize, String)> = Vec::with_capacity(planned.len());
        for pos in 0..planned.len() {
            let write = &planned[pos];
            field_path.push(write.name);
            let write_result = fs::write(&field_path, write.desired);
            if let Err(error) = write_result {
                field_path.pop();
                for &(done_pos, ref actual) in applied.iter().rev() {
                    let done = &planned[done_pos];
                    if read_trim(dir, done.name)
                        .as_deref()
                        .is_some_and(|value| values_equal(done.name, value, actual))
                    {
                        let _ =
                            fs::write(dir.join(done.name), done.before.as_deref().unwrap_or("\n"));
                    }
                }
                if let Some(scope) = self.saved.get_mut(dir) {
                    for (done_pos, actual) in applied
                        .iter()
                        .map(|(done_pos, actual)| (*done_pos, actual.as_str()))
                        .chain([(pos, write.desired)])
                    {
                        let done = &planned[done_pos];
                        let now = read_trim(dir, done.name);
                        scope.journal_prev[done.index] = None;
                        if now
                            .as_deref()
                            .is_some_and(|value| values_equal(done.name, value, actual))
                        {
                            scope.written[done.index] = now;
                            scope.foreign_mask &= !(1 << done.index);
                        } else if option_values_equal(
                            done.name,
                            now.as_deref(),
                            done.before.as_deref(),
                        ) {
                            // The previous ownership value is current again.
                        } else {
                            scope.foreign_mask |= 1 << done.index;
                            scope.written[done.index] = None;
                        }
                    }
                    for planned_write in &planned {
                        scope.journal_prev[planned_write.index] = None;
                    }
                }
                let _ = self.sync_journal(dir);
                return Err(error);
            }
            let actual = read_trim_path(&field_path)
                .ok()
                .flatten()
                .unwrap_or_else(|| write.desired.to_owned());
            field_path.pop();
            applied.push((pos, actual));
        }
        if let Some(scope) = self.saved.get_mut(dir) {
            for (pos, actual) in applied {
                let index = planned[pos].index;
                scope.written[index] = Some(actual);
                scope.journal_prev[index] = None;
            }
        }
        let _ = self.sync_journal(dir);
        Ok(())
    }

    fn ensure_saved(&mut self, dir: &Path) -> &SavedScope {
        if self.saved.contains_key(dir) {
            let scope = self.saved.get_mut(dir).unwrap();
            if scope.journal_dev == 0 || scope.journal_ino == 0 {
                if let Ok(metadata) = fs::metadata(dir) {
                    scope.journal_dev = metadata.dev();
                    scope.journal_ino = metadata.ino();
                }
            }
            return self.saved.get(dir).unwrap();
        }
        let metadata = fs::metadata(dir).ok();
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
                cpuset_prev: None,
                written: Default::default(),
                journal_prev: Default::default(),
                journal_dev: metadata.as_ref().map_or(0, |metadata| metadata.dev()),
                journal_ino: metadata.as_ref().map_or(0, |metadata| metadata.ino()),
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

fn valid_boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn journal_file_stem(rel: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in rel.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn ensure_journal_dir(config: &JournalConfig) -> io::Result<()> {
    if !config.dir.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cgroup journal directory must be absolute",
        ));
    }
    match fs::symlink_metadata(&config.dir) {
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.uid() != config.uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cgroup journal directory is not owned by this user",
                ));
            }
            if metadata.mode() & 0o077 != 0 {
                fs::set_permissions(&config.dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(&config.dir)?;
            fs::set_permissions(&config.dir, fs::Permissions::from_mode(0o700))?;
            let metadata = fs::symlink_metadata(&config.dir)?;
            if !metadata.is_dir() || metadata.uid() != config.uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cgroup journal directory is not owned by this user",
                ));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn read_journal_file(path: &Path) -> Option<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut bytes = Vec::new();
    file.take(65_537).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 65_536 {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn escape_journal_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(ch),
        }
    }
    out
}

fn decode_journal_value(value: &str) -> Option<String> {
    if value.len() > 512 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = value.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.len() > 512 || decoded.chars().any(|ch| ch.is_control()) {
        None
    } else {
        Some(decoded)
    }
}

fn encode_opt_str(value: Option<&str>) -> String {
    match value {
        None => "-".to_string(),
        Some(value) => format!("+{}", escape_journal_value(value)),
    }
}

fn decode_opt_str(value: &str) -> Option<Option<String>> {
    if value == "-" {
        return Some(None);
    }
    decode_journal_value(value.strip_prefix('+')?).map(Some)
}

fn encode_outer_str(value: Option<&Option<String>>) -> String {
    match value {
        None => "?".to_string(),
        Some(value) => encode_opt_str(value.as_deref()),
    }
}

fn decode_outer_str(value: &str) -> Option<Option<Option<String>>> {
    if value == "?" {
        Some(None)
    } else {
        decode_opt_str(value).map(Some)
    }
}

fn decode_u64_token(value: &str) -> Option<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

fn encode_opt_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}

fn decode_opt_u64(value: &str) -> Option<Option<u64>> {
    if value == "-" {
        Some(None)
    } else {
        decode_u64_token(value).map(Some)
    }
}

fn encode_outer_u64(value: Option<Option<u64>>) -> String {
    match value {
        None => "?".to_string(),
        Some(value) => encode_opt_u64(value),
    }
}

fn decode_outer_u64(value: &str) -> Option<Option<Option<u64>>> {
    if value == "?" {
        Some(None)
    } else {
        decode_opt_u64(value).map(Some)
    }
}

fn encode_limits(value: IoLimits) -> String {
    [value.rbps, value.wbps, value.riops, value.wiops]
        .into_iter()
        .map(encode_opt_u64)
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_limits(value: &str) -> Option<IoLimits> {
    let parts: Vec<&str> = value.split(',').collect();
    if parts.len() != 4 {
        return None;
    }
    Some(IoLimits {
        rbps: decode_opt_u64(parts[0])?,
        wbps: decode_opt_u64(parts[1])?,
        riops: decode_opt_u64(parts[2])?,
        wiops: decode_opt_u64(parts[3])?,
    })
}

fn encode_outer_limits(value: Option<IoLimits>) -> String {
    value.map_or_else(|| "?".to_string(), encode_limits)
}

fn decode_outer_limits(value: &str) -> Option<Option<IoLimits>> {
    if value == "?" {
        Some(None)
    } else {
        decode_limits(value).map(Some)
    }
}

fn decode_bool(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn field_pending(scope: &SavedScope, index: usize, overrides: Option<&JournalOverrides>) -> bool {
    if scope.foreign_mask & (1 << index) != 0 {
        return false;
    }
    let written = overrides
        .and_then(|overrides| overrides.fields[index].as_deref())
        .or(scope.written[index].as_deref());
    let Some(written) = written else {
        return false;
    };
    let original = saved_value(scope, index).unwrap_or(FIELD_DEFAULTS[index]);
    !values_equal(FIELD_NAMES[index], written, original)
        || scope.journal_prev[index].as_ref().is_some_and(|prev| {
            !option_values_equal(FIELD_NAMES[index], prev.as_deref(), Some(original))
        })
}

fn cpuset_pending(scope: &SavedScope, overrides: Option<&JournalOverrides>) -> bool {
    let Some(original) = scope.cpuset_saved.as_ref() else {
        return false;
    };
    let written = overrides
        .and_then(|overrides| overrides.cpuset.as_deref())
        .or(scope.cpuset_written.as_deref());
    let Some(written) = written else {
        return false;
    };
    original.as_deref() != Some(written)
        || scope
            .cpuset_prev
            .as_ref()
            .is_some_and(|prev| prev != original)
}

fn latency_pending(
    device: &str,
    entry: &SavedIoDevice,
    overrides: Option<&JournalOverrides>,
) -> bool {
    if entry.latency_foreign {
        return false;
    }
    let written = match overrides.and_then(|overrides| overrides.latency.get(device)) {
        Some(value) => Some(*value),
        None => entry.latency_written,
    };
    let Some(written) = written else {
        return false;
    };
    written != entry.latency_original
        || entry
            .latency_prev
            .is_some_and(|prev| prev != entry.latency_original)
}

fn max_pending(device: &str, entry: &SavedIoDevice, overrides: Option<&JournalOverrides>) -> bool {
    if entry.max_foreign {
        return false;
    }
    let written = match overrides.and_then(|overrides| overrides.max.get(device)) {
        Some(value) => Some(*value),
        None => entry.max_written,
    };
    let Some(written) = written else {
        return false;
    };
    written != entry.max_original
        || entry
            .max_prev
            .is_some_and(|prev| prev != entry.max_original)
}

fn scope_has_pending(scope: &SavedScope, overrides: Option<&JournalOverrides>) -> bool {
    (0..8).any(|index| field_pending(scope, index, overrides))
        || cpuset_pending(scope, overrides)
        || scope.io_devices.iter().any(|(device, entry)| {
            latency_pending(device, entry, overrides) || max_pending(device, entry, overrides)
        })
}

fn serialize_journal(
    scope: &SavedScope,
    rel: &str,
    boot_id: &str,
    uid: u32,
    overrides: Option<&JournalOverrides>,
) -> Option<Vec<u8>> {
    if scope.journal_dev == 0 || scope.journal_ino == 0 || !scope_has_pending(scope, overrides) {
        return None;
    }
    let mut lines = vec![format!(
        "syszen-cgroup-journal\t1\t{boot_id}\t{uid}\t{rel}\t{}\t{}",
        scope.journal_dev, scope.journal_ino
    )];
    for index in 0..8 {
        let written = overrides
            .and_then(|overrides| overrides.fields[index].as_deref())
            .or(scope.written[index].as_deref());
        lines.push(format!(
            "F\t{index}\t{}\t{}\t{}\t{}",
            encode_opt_str(saved_value(scope, index)),
            encode_outer_str(scope.journal_prev[index].as_ref()),
            encode_opt_str(written),
            u8::from(scope.foreign_mask & (1 << index) != 0)
        ));
    }
    let cpuset_written = overrides
        .and_then(|overrides| overrides.cpuset.as_deref())
        .or(scope.cpuset_written.as_deref());
    lines.push(format!(
        "C\t{}\t{}\t{}",
        encode_outer_str(scope.cpuset_saved.as_ref()),
        encode_outer_str(scope.cpuset_prev.as_ref()),
        encode_opt_str(cpuset_written)
    ));
    let mut devices: Vec<(&String, &SavedIoDevice)> = scope.io_devices.iter().collect();
    devices.sort_by(|left, right| left.0.cmp(right.0));
    for (device, entry) in &devices {
        if latency_pending(device, entry, overrides) || max_pending(device, entry, overrides) {
            let written = match overrides.and_then(|overrides| overrides.latency.get(*device)) {
                Some(value) => Some(*value),
                None => entry.latency_written,
            };
            lines.push(format!(
                "L\t{device}\t{}\t{}\t{}\t{}\t{}",
                encode_opt_u64(entry.latency_original),
                encode_outer_u64(entry.latency_prev),
                encode_outer_u64(written),
                u8::from(entry.latency_foreign),
                u8::from(entry.latency_unsupported)
            ));
        }
    }
    for (device, entry) in &devices {
        if latency_pending(device, entry, overrides) || max_pending(device, entry, overrides) {
            let written = match overrides.and_then(|overrides| overrides.max.get(*device)) {
                Some(value) => Some(*value),
                None => entry.max_written,
            };
            lines.push(format!(
                "M\t{device}\t{}\t{}\t{}\t{}\t{}",
                encode_limits(entry.max_original),
                encode_outer_limits(entry.max_prev),
                encode_outer_limits(written),
                u8::from(entry.max_foreign),
                u8::from(entry.max_unsupported)
            ));
        }
    }
    Some(format!("{}\n", lines.join("\n")).into_bytes())
}

struct ParsedJournal {
    boot_id: String,
    uid: u32,
    rel: String,
    scope: SavedScope,
}

fn parse_journal(text: &str) -> Option<ParsedJournal> {
    if text.len() > 65_536
        || !text.ends_with('\n')
        || text.contains('\r')
        || text.contains(char::from(0))
    {
        return None;
    }
    let lines: Vec<&str> = text.lines().collect();
    if !(10..=512).contains(&lines.len())
        || lines
            .iter()
            .any(|line| line.is_empty() || line.len() > 1024)
    {
        return None;
    }
    let header: Vec<&str> = lines[0].split('\t').collect();
    if header.len() != 7
        || header[0] != "syszen-cgroup-journal"
        || header[1] != "1"
        || !valid_boot_id(header[2])
        || !valid_rel_cgroup(header[4])
    {
        return None;
    }
    let uid = u32::try_from(decode_u64_token(header[3])?).ok()?;
    let dev = decode_u64_token(header[5])?;
    let ino = decode_u64_token(header[6])?;
    if dev == 0 || ino == 0 {
        return None;
    }
    let mut scope = SavedScope {
        journal_dev: dev,
        journal_ino: ino,
        ..SavedScope::default()
    };
    for index in 0..8 {
        let parts: Vec<&str> = lines[index + 1].split('\t').collect();
        if parts.len() != 6 || parts[0] != "F" || decode_u64_token(parts[1])? != index as u64 {
            return None;
        }
        let original = decode_opt_str(parts[2])?;
        scope.journal_prev[index] = decode_outer_str(parts[3])?;
        scope.written[index] = decode_opt_str(parts[4])?;
        if decode_bool(parts[5])? {
            scope.foreign_mask |= 1 << index;
        }
        match index {
            0 => scope.cpu_weight = original,
            1 => scope.io_weight = original,
            2 => scope.cpu_idle = original,
            3 => scope.cpu_uclamp_min = original,
            4 => scope.cpu_uclamp_max = original,
            5 => scope.memory_low = original,
            6 => scope.memory_high = original,
            _ => scope.cgroup_freeze = original,
        }
    }
    let parts: Vec<&str> = lines[9].split('\t').collect();
    if parts.len() != 4 || parts[0] != "C" {
        return None;
    }
    scope.cpuset_saved = decode_outer_str(parts[1])?;
    scope.cpuset_prev = decode_outer_str(parts[2])?;
    scope.cpuset_written = decode_opt_str(parts[3])?;
    let mut seen_max = false;
    let mut last_latency: Option<&str> = None;
    let mut last_max: Option<&str> = None;
    for line in &lines[10..] {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 7 || !valid_io_device(parts[1]) {
            return None;
        }
        let device = parts[1];
        match parts[0] {
            "L" if !seen_max => {
                if last_latency.is_some_and(|last| device <= last) {
                    return None;
                }
                last_latency = Some(device);
                let entry = scope.io_devices.entry(device.to_owned()).or_default();
                entry.latency_original = decode_opt_u64(parts[2])?;
                entry.latency_prev = decode_outer_u64(parts[3])?;
                entry.latency_written = decode_outer_u64(parts[4])?;
                entry.latency_foreign = decode_bool(parts[5])?;
                entry.latency_unsupported = decode_bool(parts[6])?;
            }
            "M" => {
                seen_max = true;
                if last_max.is_some_and(|last| device <= last) {
                    return None;
                }
                last_max = Some(device);
                let entry = scope.io_devices.entry(device.to_owned()).or_default();
                entry.max_original = decode_limits(parts[2])?;
                entry.max_prev = decode_outer_limits(parts[3])?;
                entry.max_written = decode_outer_limits(parts[4])?;
                entry.max_foreign = decode_bool(parts[5])?;
                entry.max_unsupported = decode_bool(parts[6])?;
            }
            _ => return None,
        }
    }
    Some(ParsedJournal {
        boot_id: header[2].to_owned(),
        uid,
        rel: header[4].to_owned(),
        scope,
    })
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
    read_trim_path(&dir.join(name)).ok().flatten()
}

fn read_trim_path(path: &Path) -> io::Result<Option<String>> {
    let mut text = fs::read_to_string(path)?;
    let start = text.len() - text.trim_start().len();
    let end = text.trim_end().len();
    if start >= end {
        return Ok(None);
    }
    text.truncate(end);
    text.drain(..start);
    Ok(Some(text))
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
            // The kernel rounds memory.low/high down to a page boundary.
            return left.abs_diff(right) < page_size_bytes();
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
    // PermissionDenied is not proof that the controller is unsupported:
    // it can be transient delegation or a read-only test fixture, and
    // treating it as unsupported would forget a dose that is still
    // installed in the kernel. Callers only consult this for a new dose;
    // clearing an installed dose always preserves its overlay on error
    // so the bounded retry can finish the rollback.
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
    )
}

fn restore_io_saved(dir: &Path, saved: &mut SavedScope) {
    let latency_map = read_io_latency_map(dir);
    let max_map = read_io_max_map(dir);
    for (device, entry) in &mut saved.io_devices {
        if entry.latency_foreign || entry.latency_unsupported {
            entry.latency_written = None;
            entry.latency_prev = None;
        } else if entry.latency_written.is_some() || entry.latency_prev.is_some() {
            match latency_map
                .as_ref()
                .map(|map| map.get(device).copied().flatten())
            {
                None => {
                    entry.latency_written = None;
                    entry.latency_prev = None;
                }
                Some(current) if current == entry.latency_original => {
                    entry.latency_written = None;
                    entry.latency_prev = None;
                }
                Some(current)
                    if Some(current) == entry.latency_written
                        || Some(current) == entry.latency_prev =>
                {
                    let path = dir.join("io.latency");
                    if fs::write(
                        &path,
                        format!("{} target={}", device, entry.latency_original.unwrap_or(0)),
                    )
                    .is_ok()
                        || !path.exists()
                    {
                        entry.latency_written = None;
                        entry.latency_prev = None;
                    }
                }
                Some(_) => {
                    entry.latency_foreign = true;
                    entry.latency_written = None;
                    entry.latency_prev = None;
                }
            }
        }
        if entry.max_foreign || entry.max_unsupported {
            entry.max_written = None;
            entry.max_prev = None;
        } else if entry.max_written.is_some() || entry.max_prev.is_some() {
            match max_map
                .as_ref()
                .map(|map| map.get(device).copied().unwrap_or_default())
            {
                None => {
                    entry.max_written = None;
                    entry.max_prev = None;
                }
                Some(current) if current == entry.max_original => {
                    entry.max_written = None;
                    entry.max_prev = None;
                }
                Some(current)
                    if Some(current) == entry.max_written || Some(current) == entry.max_prev =>
                {
                    let path = dir.join("io.max");
                    if fs::write(&path, io_max_line(device, entry.max_original)).is_ok()
                        || !path.exists()
                    {
                        entry.max_written = None;
                        entry.max_prev = None;
                    }
                }
                Some(_) => {
                    entry.max_foreign = true;
                    entry.max_written = None;
                    entry.max_prev = None;
                }
            }
        }
    }
}

fn restore_cpuset_field(dir: &Path, saved: &mut SavedScope) -> io::Result<bool> {
    let Some(original) = saved.cpuset_saved.clone() else {
        saved.cpuset_written = None;
        saved.cpuset_prev = None;
        return Ok(true);
    };
    if saved.cpuset_written.is_none() && saved.cpuset_prev.is_none() {
        return Ok(true);
    }
    if !dir.join("cpuset.cpus").exists() {
        saved.cpuset_written = None;
        saved.cpuset_prev = None;
        return Ok(false);
    }
    let current = read_trim(dir, "cpuset.cpus");
    if current == original {
        saved.cpuset_written = None;
        saved.cpuset_prev = None;
        return Ok(true);
    }
    let ours = (saved.cpuset_written.is_some()
        && saved.cpuset_written.as_deref() == current.as_deref())
        || saved
            .cpuset_prev
            .as_ref()
            .is_some_and(|prev| prev == &current);
    if !ours {
        saved.cpuset_written = None;
        saved.cpuset_prev = None;
        return Ok(false);
    }
    fs::write(dir.join("cpuset.cpus"), original.as_deref().unwrap_or("\n"))?;
    saved.cpuset_written = None;
    saved.cpuset_prev = None;
    Ok(true)
}

fn restore_saved(dir: &Path, saved: &mut SavedScope) {
    // Unfreeze first. Restore only values still exactly as syszen left them;
    // a later systemd/GameMode/administrator change is not ours to erase.
    // Failed writes keep written/prev so the journal remains pending.
    for index in [7, 3, 4, 0, 1, 2, 5, 6] {
        if index == 3 {
            restore_io_saved(dir, saved);
        }
        if saved.foreign_mask & (1 << index) != 0 {
            saved.written[index] = None;
            saved.journal_prev[index] = None;
            continue;
        }
        if saved.written[index].is_none() && saved.journal_prev[index].is_none() {
            continue;
        }
        let name = FIELD_NAMES[index];
        if !dir.join(name).exists() {
            saved.written[index] = None;
            saved.journal_prev[index] = None;
            continue;
        }
        let Some(current) = read_trim(dir, name) else {
            continue;
        };
        let original = saved_value(saved, index)
            .unwrap_or(FIELD_DEFAULTS[index])
            .to_owned();
        if values_equal(name, &current, &original) {
            saved.written[index] = None;
            saved.journal_prev[index] = None;
            continue;
        }
        let ours = saved.written[index]
            .as_deref()
            .is_some_and(|written| values_equal(name, &current, written))
            || saved.journal_prev[index]
                .as_ref()
                .is_some_and(|prev| option_values_equal(name, Some(&current), prev.as_deref()));
        if !ours {
            saved.foreign_mask |= 1 << index;
            saved.written[index] = None;
            saved.journal_prev[index] = None;
            continue;
        }
        match fs::write(dir.join(name), &original) {
            Ok(()) => match read_trim(dir, name) {
                Some(actual) if values_equal(name, &actual, &original) => {
                    saved.written[index] = None;
                    saved.journal_prev[index] = None;
                }
                Some(actual) => {
                    saved.written[index] = Some(actual);
                    saved.journal_prev[index] = None;
                }
                None => {}
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                saved.written[index] = None;
                saved.journal_prev[index] = None;
            }
            Err(_) => {}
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
    use std::os::unix::fs::PermissionsExt;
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

    const TEST_BOOT_ID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const OTHER_BOOT_ID: &str = "123e4567-e89b-12d3-a456-426614174001";

    fn manager_with_journal(
        root: &Path,
        journal_dir: &Path,
        boot_id: &str,
        active: bool,
    ) -> CgroupManager {
        let mut manager =
            CgroupManager::with_root_and_ram(root.to_path_buf(), 8 * 1024 * 1024 * 1024);
        manager
            .configure_journal(
                journal_dir.to_path_buf(),
                Some(boot_id.to_string()),
                crate::sys::current_uid(),
                active,
            )
            .unwrap();
        manager
    }

    fn journal_files(journal_dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(journal_dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.path())
                    .filter(|path| path.extension().is_some_and(|ext| ext == "journal"))
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        files
    }

    fn apply_background_aggressive(manager: &mut CgroupManager, rel: &str) {
        manager
            .apply_role_tuned(
                rel,
                ScopeRole::Background,
                true,
                false,
                0,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .unwrap();
    }

    #[test]
    fn journal_value_codecs_roundtrip_and_reject_hostile_input() {
        // Basic escaping survives a full round trip.
        for raw in [
            "plain",
            "user.slice/user-1000.slice",
            "percent%25encoded",
            "",
        ] {
            assert_eq!(
                decode_journal_value(&escape_journal_value(raw)).as_deref(),
                Some(raw),
                "round trip of {raw:?}"
            );
        }
        // Invalid escapes and hostile payloads are refused.
        assert_eq!(decode_journal_value("%zz"), None);
        assert_eq!(decode_journal_value("%2"), None);
        assert_eq!(decode_journal_value("%"), None);
        assert_eq!(decode_journal_value("bad\u{0}nul"), None);
        // Control characters are escaped on write but refused on read, so a
        // newline never round trips: the decoder keeps a strict ASCII-only
        // namespace for journal fields.
        assert_eq!(
            decode_journal_value(&escape_journal_value("tab\there")),
            None
        );
        let long = "x".repeat(600);
        assert_eq!(decode_journal_value(&long), None, "over the size cap");
        // Inner (option) layer: "-" is None, "+"-prefixed is a value.
        assert_eq!(decode_opt_str("-"), Some(None));
        assert_eq!(decode_opt_str(""), None);
        assert_eq!(
            decode_opt_str(&encode_opt_str(Some("v"))),
            Some(Some("v".to_string()))
        );
        // Outer layer distinguishes an unknown field ("?").
        assert_eq!(decode_outer_str("?"), Some(None));
        assert_eq!(
            decode_outer_str(&encode_outer_str(Some(&Some("v".to_string())))),
            Some(Some(Some("v".to_string())))
        );
        assert_eq!(
            decode_outer_str(&encode_outer_str(Some(&None))),
            Some(Some(None))
        );
    }

    #[test]
    fn journal_numeric_and_bool_codecs_reject_leading_zeroes_and_garbage() {
        // Numeric tokens: no leading zeroes, no signs, no garbage.
        assert_eq!(decode_u64_token("0"), Some(0));
        assert_eq!(decode_u64_token("12345"), Some(12345));
        assert_eq!(decode_u64_token("007"), None);
        assert_eq!(decode_u64_token(""), None);
        assert_eq!(decode_u64_token("-1"), None);
        assert_eq!(decode_u64_token("12x"), None);
        assert_eq!(decode_opt_u64(&encode_opt_u64(None)), Some(None));
        assert_eq!(decode_opt_u64(&encode_opt_u64(Some(9))), Some(Some(9)));
        assert_eq!(decode_outer_u64("?"), Some(None));
        assert_eq!(
            decode_outer_u64(&encode_outer_u64(Some(None))),
            Some(Some(None))
        );
        assert_eq!(
            decode_outer_u64(&encode_outer_u64(Some(Some(4)))),
            Some(Some(Some(4)))
        );
        // Limits round trip in the fixed four-field order.
        let limits = IoLimits {
            rbps: Some(1000),
            wbps: None,
            riops: Some(5),
            wiops: None,
        };
        assert_eq!(encode_limits(limits), "1000,-,5,-");
        assert_eq!(decode_limits(&encode_limits(limits)), Some(limits));
        assert_eq!(decode_limits("1000,-"), None, "wrong field count");
        assert_eq!(decode_outer_limits("?"), Some(None));
        assert_eq!(decode_outer_limits(&encode_outer_limits(None)), Some(None));
        assert_eq!(
            decode_outer_limits(&encode_outer_limits(Some(limits))),
            Some(Some(limits))
        );
        assert_eq!(decode_bool("1"), Some(true));
        assert_eq!(decode_bool("0"), Some(false));
        assert_eq!(decode_bool("true"), None);
    }

    #[test]
    fn boot_id_stem_and_rel_cgroup_validators_are_strict() {
        let boot = "0123456789abcdef0123456789abcdef";
        let dash = "-";
        let good = format!(
            "{}{dash}{}{dash}{}{dash}{}{dash}{}",
            &boot[..8],
            &boot[8..12],
            &boot[12..16],
            &boot[16..20],
            &boot[20..]
        );
        assert!(valid_boot_id(&good));
        assert!(!valid_boot_id(&good.replace('-', "0")), "dashes are fixed");
        assert!(!valid_boot_id(&good[..35]));
        // FNV-1a stem is deterministic and separates scopes.
        let a = journal_file_stem("user.slice/app-a.scope");
        let b = journal_file_stem("user.slice/app-b.scope");
        assert_eq!(a, journal_file_stem("user.slice/app-a.scope"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 16);
        // Relative cgroup paths: only normal ASCII components survive.
        assert!(valid_rel_cgroup(
            "user.slice/user-1000.slice/app@1000.service"
        ));
        assert!(valid_rel_cgroup(
            "user.slice/user-1000.slice/app\x2dweird.scope"
        ));
        assert!(!valid_rel_cgroup(""));
        assert!(!valid_rel_cgroup("/absolute"));
        assert!(!valid_rel_cgroup("../escape"));
        assert!(!valid_rel_cgroup("./dot"));
        assert!(!valid_rel_cgroup("sp ace"));
        // A trailing slash is normalised away by Path::components, so it
        // names the same valid relative cgroup.
        assert!(valid_rel_cgroup("trailing/"));
    }

    #[test]
    fn io_parsers_rebuild_kernel_lines_and_drop_garbage() {
        let latency =
            parse_io_latency("254:1 target=8000\n254:2 target=0\ngarbage target=5\n254:3");
        assert_eq!(latency.get("254:1"), Some(&Some(8000)));
        assert_eq!(latency.get("254:2"), Some(&None), "0 clears the target");
        assert_eq!(latency.get("garbage"), None, "invalid device dropped");
        assert_eq!(latency.get("254:3"), None, "no target token");

        let text = "8:16 rbps=1000 wbps=max riops=50 wiops=max\n1:2 riops=9\nnoise";
        let max = parse_io_max(text);
        assert_eq!(
            max.get("8:16"),
            Some(&IoLimits {
                rbps: Some(1000),
                wbps: None,
                riops: Some(50),
                wiops: None
            })
        );
        assert_eq!(
            max.get("1:2"),
            Some(&IoLimits {
                rbps: None,
                wbps: None,
                riops: Some(9),
                wiops: None
            })
        );
        assert_eq!(max.get("noise"), None);
        assert_eq!(max.get("8"), None);
        // The writer reproduces the kernel "max" spelling for None fields.
        assert_eq!(
            io_max_line(
                "8:16",
                IoLimits {
                    rbps: Some(1000),
                    wbps: None,
                    riops: Some(50),
                    wiops: None
                }
            ),
            "8:16 rbps=1000 wbps=max riops=50 wiops=max\n"
        );
        // Device names must be numeric major:minor pairs.
        assert!(valid_io_device("254:1"));
        assert!(valid_io_device("8:16"));
        assert!(!valid_io_device("8:"));
        assert!(!valid_io_device(":1"));
        assert!(!valid_io_device("a:1"));
        assert!(!valid_io_device("8:1x"));
        assert!(!valid_io_device("8"));
    }

    #[test]
    fn value_comparison_accounts_for_kernel_quantization_and_caps() {
        // io.weight compares only the numeric tail after "default".
        assert!(!values_equal("io.weight", "default 100", "default 200"));
        assert!(values_equal("io.weight", "default 100", "100"));
        // cpu.uclamp is quantized into ~1024 buckets by the kernel.
        assert!(values_equal("cpu.uclamp.min", "50.00", "50.05"));
        assert!(!values_equal("cpu.uclamp.min", "50.00", "50.20"));
        // memory.high/low are rounded down to page boundaries.
        assert!(values_equal("memory.high", "4096", "7000"));
        assert!(!values_equal("memory.high", "4096", "20000"));
        // Everything else is an exact string match.
        assert!(values_equal("cpu.idle", "0", "0"));
        assert!(!values_equal("cpu.idle", "0", "1"));
        assert!(option_values_equal("cpu.idle", None, None));
        assert!(!option_values_equal("cpu.idle", Some("0"), None));
        assert_eq!(field_index("cpu.weight"), Some(0));
        assert_eq!(field_index("cgroup.freeze"), Some(7));
        assert_eq!(field_index("memory.swap.high"), None);
        // Protective fields take the max, restrictive the min, "max" is
        // infinity for the numeric comparisons.
        assert!(overlay_wins(7, "1", "0"));
        assert!(!overlay_wins(7, "0", "1"));
        assert!(overlay_wins(6, "4096", "8192"));
        assert!(!overlay_wins(6, "8192", "4096"));
        assert_eq!(saved_or(&None, "fallback"), "fallback");
        assert_eq!(saved_or(&Some("v".to_string()), "fallback"), "v");
        // Unsupported/absent controller errors are the only ones treated
        // as "no dose possible"; permissions keep the overlay installed.
        assert!(io_unsupported_error(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        assert!(io_unsupported_error(&io::Error::from(
            io::ErrorKind::NotFound
        )));
        assert!(io_unsupported_error(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
        assert!(!io_unsupported_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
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
        let page_size = page_size_bytes();
        let expected_memory_high = ((8 * 1024 * 1024 * 1024 / 6) / page_size) * page_size;
        assert_eq!(
            fs::read_to_string(aggressive.join("memory.high")).unwrap(),
            expected_memory_high.to_string()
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
        assert!(values_equal(
            "memory.high",
            "1048576",
            &(1048576 + page_size - 1).to_string()
        ));
        assert!(!values_equal(
            "memory.high",
            "1048576",
            &(1048576 + page_size).to_string()
        ));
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

    // RULE per-scope-error-isolation / audit-2026-12-20 P1-5: an EACCES while
    // writing one scope's cpuset.cpus must not disable cpuset steering for
    // every other scope, and a global EOPNOTSUPP judgement must be re-probed
    // after its TTL rather than standing for the whole session.
    #[test]
    fn cpuset_eaccess_on_one_scope_does_not_disable_the_rest() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_root();
        let writable = root.join("writable.scope");
        let denied = root.join("denied.scope");
        fs::create_dir_all(&writable).unwrap();
        fs::create_dir_all(&denied).unwrap();
        fs::write(writable.join("cpuset.cpus"), "").unwrap();
        fs::write(denied.join("cpuset.cpus"), "").unwrap();
        // EACCES for this scope only: read-only file.
        let mut perms = fs::metadata(denied.join("cpuset.cpus"))
            .unwrap()
            .permissions();
        perms.set_mode(0o444);
        fs::set_permissions(denied.join("cpuset.cpus"), perms).unwrap();

        let mut mgr = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        assert!(
            mgr.set_cpuset_cpus("denied.scope", Some("4-7")).is_err(),
            "the read-only scope must fail"
        );
        assert!(
            mgr.set_cpuset_cpus("writable.scope", Some("4-7")).unwrap(),
            "a per-scope EACCES must not disable steering for other scopes"
        );
        assert_eq!(
            fs::read_to_string(writable.join("cpuset.cpus")).unwrap(),
            "4-7"
        );
        assert!(
            !mgr.cpuset_disabled,
            "no global flag from a per-scope error"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn cpuset_global_unavailable_is_reprobed_after_ttl() {
        let root = temp_root();
        let scope = root.join("bg.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::write(scope.join("cpuset.cpus"), "").unwrap();

        let mut mgr = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        // Simulate the kernel's global rejection: the flag plus an elapsed TTL.
        mgr.cpuset_disabled = true;
        mgr.cpuset_disabled_until_ms = Some(now_monotonic_ms().saturating_sub(1));
        assert!(
            mgr.set_cpuset_cpus("bg.scope", Some("4-7")).unwrap(),
            "an expired global judgement must be re-probed, not permanent"
        );
        assert_eq!(
            fs::read_to_string(scope.join("cpuset.cpus")).unwrap(),
            "4-7"
        );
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

    // RULE overlay-floor-precedence / audit-2026-12-20 P1-2: two restrictive
    // owners writing cpu.weight must not drop an ordinary Background scope
    // below the interactive floor. Phase is the contextual base and Thermal is
    // a cap, so before the fix `min(phase, thermal)` produced 5 even though the
    // thermal path meant 20 to be a floor.
    #[test]
    fn phase_overlay_cannot_drop_ordinary_background_below_floor() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let mut manager = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        manager
            .apply_role("app.slice", ScopeRole::Background, true, false, 0)
            .unwrap();
        // Extreme MenuIdle phase dose is 5; Thermal would ask for 25 (tier 1).
        // The policy layer now floors both writes at 20, so the effective value
        // must be 20, not min(5, 25) = 5.
        manager
            .set_cpu_weight("app.slice", ClampSource::Phase, Some(20))
            .unwrap();
        manager
            .set_cpu_weight("app.slice", ClampSource::Thermal, Some(25))
            .unwrap();
        assert_eq!(
            fs::read_to_string(scope.join("cpu.weight")).unwrap(),
            "20",
            "the ordinary-background floor must survive the restrictive min"
        );
        // A deferrable scope is allowed all the way down.
        manager
            .set_cpu_weight("app.slice", ClampSource::Phase, Some(5))
            .unwrap();
        manager.clear_source(ClampSource::Thermal);
        manager.clear_source(ClampSource::Phase);
        manager
            .set_cpu_weight("app.slice", ClampSource::Phase, Some(5))
            .unwrap();
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        manager.restore_dir("app.slice").unwrap();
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

    #[test]
    fn journal_recovers_fields_io_and_cpuset_after_crash() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        write_io_files(&scope);
        fs::write(scope.join("cpuset.cpus"), "").unwrap();
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        apply_background_aggressive(&mut manager, "app.slice");
        let devices = vec!["259:0".to_string()];
        assert_eq!(
            manager
                .set_io_latency("app.slice", ClampSource::Deferrable, Some(75_000), &devices)
                .unwrap(),
            1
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
            1
        );
        assert!(manager.set_cpuset_cpus("app.slice", Some("4-7")).unwrap());
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        let files = journal_files(&journal_dir);
        assert_eq!(files.len(), 1);
        assert_eq!(
            fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::mem::forget(manager);

        let recovery = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "100");
        assert_eq!(
            fs::read_to_string(scope.join("io.weight")).unwrap(),
            "default 100"
        );
        assert_eq!(
            fs::read_to_string(scope.join("cpu.uclamp.max")).unwrap(),
            "max"
        );
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap(),
            "max"
        );
        assert!(fs::read_to_string(scope.join("io.latency"))
            .unwrap()
            .contains("target=0"));
        assert!(fs::read_to_string(scope.join("io.max"))
            .unwrap()
            .contains("rbps=max"));
        assert!(fs::read_to_string(scope.join("cpuset.cpus"))
            .unwrap()
            .trim()
            .is_empty());
        assert!(journal_files(&journal_dir).is_empty());
        drop(recovery);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_recovery_respects_foreign_values() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        apply_background_aggressive(&mut manager, "app.slice");
        std::mem::forget(manager);
        fs::write(scope.join("cpu.weight"), "777").unwrap();

        let recovery = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "777");
        assert_eq!(
            fs::read_to_string(scope.join("io.weight")).unwrap(),
            "default 100"
        );
        assert!(journal_files(&journal_dir).is_empty());
        drop(recovery);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_recovery_rejects_recreated_scope() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        apply_background_aggressive(&mut manager, "app.slice");
        std::mem::forget(manager);
        let replacement = root.join("replacement.scope");
        write_scope_files(&replacement);
        fs::write(replacement.join("cpu.weight"), "5").unwrap();
        fs::write(replacement.join("io.weight"), "5").unwrap();
        fs::remove_dir_all(&scope).unwrap();
        fs::rename(&replacement, &scope).unwrap();

        let recovery = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        assert!(journal_files(&journal_dir).is_empty());
        drop(recovery);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_pending_restore_retries_after_write_failure() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        apply_background_aggressive(&mut manager, "app.slice");
        std::mem::forget(manager);
        fs::set_permissions(scope.join("cpu.weight"), fs::Permissions::from_mode(0o444)).unwrap();
        {
            let recovery = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
            assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
            assert_eq!(
                fs::read_to_string(scope.join("io.weight")).unwrap(),
                "default 100"
            );
            assert_eq!(journal_files(&journal_dir).len(), 1);
            drop(recovery);
        }
        fs::set_permissions(scope.join("cpu.weight"), fs::Permissions::from_mode(0o644)).unwrap();
        let recovery = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "100");
        assert!(journal_files(&journal_dir).is_empty());
        drop(recovery);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_stale_boot_is_discarded_without_writes() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        apply_background_aggressive(&mut manager, "app.slice");
        std::mem::forget(manager);

        let recovery = manager_with_journal(&root, &journal_dir, OTHER_BOOT_ID, true);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        assert!(journal_files(&journal_dir).is_empty());
        drop(recovery);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_inactive_until_activated() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        apply_background_aggressive(&mut manager, "app.slice");
        std::mem::forget(manager);

        let mut inactive = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, false);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        assert_eq!(journal_files(&journal_dir).len(), 1);
        assert_eq!(inactive.activate_journal().unwrap(), 1);
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "100");
        assert!(journal_files(&journal_dir).is_empty());
        drop(inactive);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_write_ahead_failure_blocks_mutation() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        fs::remove_dir_all(&journal_dir).unwrap();
        fs::write(&journal_dir, "blocked").unwrap();
        assert!(manager
            .apply_role_tuned(
                "app.slice",
                ScopeRole::Background,
                true,
                false,
                0,
                None,
                false,
                Aggressiveness::Aggressive,
            )
            .is_err());
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "100");
        assert_eq!(
            fs::read_to_string(scope.join("io.weight")).unwrap(),
            "default 100"
        );
        fs::remove_file(&journal_dir).unwrap();
        drop(manager);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn unchanged_apply_does_not_touch_journal() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
        apply_background_aggressive(&mut manager, "app.slice");
        let file = journal_files(&journal_dir).pop().unwrap();
        let bytes = fs::read(&file).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o500)).unwrap();
        apply_background_aggressive(&mut manager, "app.slice");
        assert_eq!(fs::read(&file).unwrap(), bytes);
        fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        drop(manager);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_format_roundtrip_and_rejects_malformed() {
        let mut scope = SavedScope {
            journal_dev: 1,
            journal_ino: 2,
            ..SavedScope::default()
        };
        scope.cpu_weight = Some("100".to_string());
        scope.written[0] = Some("5".to_string());
        scope.journal_prev[0] = Some(Some("100".to_string()));
        scope.cpuset_saved = Some(None);
        scope.cpuset_written = Some("4-7".to_string());
        scope.io_devices.insert(
            "259:0".to_string(),
            SavedIoDevice {
                latency_written: Some(Some(75_000)),
                max_written: Some(IoLimits {
                    rbps: Some(1_048_576),
                    ..IoLimits::UNLIMITED
                }),
                ..SavedIoDevice::default()
            },
        );
        let text = String::from_utf8(
            serialize_journal(&scope, "app.slice", TEST_BOOT_ID, 1000, None).unwrap(),
        )
        .unwrap();
        let parsed = parse_journal(&text).unwrap();
        assert_eq!(parsed.rel, "app.slice");
        assert_eq!(parsed.scope.written[0].as_deref(), Some("5"));
        assert_eq!(
            parsed.scope.io_devices["259:0"].latency_written,
            Some(Some(75_000))
        );
        assert_eq!(
            parsed.scope.io_devices["259:0"].max_written.unwrap().rbps,
            Some(1_048_576)
        );
        assert!(parse_journal(&text.replace("app.slice", "../etc")).is_none());
        assert!(parse_journal(&text.replace(TEST_BOOT_ID, "not-a-boot-id")).is_none());
        assert!(parse_journal(&format!("{text}L\t259:0\t-\t?\t75000\t0\t0\n")).is_none());
    }

    #[test]
    fn unparsable_journal_file_blocks_recovery_instead_of_silence() {
        let root = temp_root();
        let scope = root.join("app.slice");
        write_scope_files(&scope);
        let journal_dir = root.join("journal");
        {
            let mut manager = manager_with_journal(&root, &journal_dir, TEST_BOOT_ID, true);
            apply_background_aggressive(&mut manager, "app.slice");
            std::mem::forget(manager);
        }
        let files = journal_files(&journal_dir);
        assert_eq!(files.len(), 1);
        fs::write(&files[0], "corrupted\n").unwrap();

        // configure_journal (active=true) already runs recovery. RULE
        // fail-closed-without-crashloop (audit-2026-12-20 P2-2): a bad journal
        // must NOT abort the daemon into a Restart=on-failure loop. Recovery
        // succeeds, reports degraded, quarantines the bytes and leaves the
        // clamp in place.
        let mut recovery = CgroupManager::with_root_and_ram(root.clone(), 8 * 1024 * 1024 * 1024);
        let recovered = recovery
            .configure_journal(
                journal_dir.clone(),
                Some(TEST_BOOT_ID.to_string()),
                crate::sys::current_uid(),
                true,
            )
            .expect("a corrupt journal must not abort startup");
        assert_eq!(recovered, 0, "no scope restored from a corrupt journal");
        assert!(recovery.journal_degraded(), "the daemon reports degraded");
        // The undecodable bytes survive under a quarantine name: recovery may
        // not guess which clamps it was about to roll back.
        let quarantined: Vec<_> = std::fs::read_dir(&journal_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains("journal.bad."))
            .collect();
        assert_eq!(quarantined.len(), 1, "exactly one quarantined journal");
        // The clamp from the crashed session stays in place until the file
        // is resolved by a human.
        assert_eq!(fs::read_to_string(scope.join("cpu.weight")).unwrap(), "5");
        drop(recovery);
        let _ = fs::remove_dir_all(root);
    }
}
