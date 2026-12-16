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
        let saved = self.ensure_saved(&dir);
        let total = if self.total_ram == 0 {
            8 * 1024 * 1024 * 1024
        } else {
            self.total_ram
        };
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
                if !saved.memory_high_dynamic {
                    writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                }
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
                if !saved.memory_high_dynamic {
                    writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                }
                writes.push(("cgroup.freeze", "0".to_string()));
            }
            ScopeRole::Background => {
                writes.push(("cpu.uclamp.min", saved_or(&saved.cpu_uclamp_min, "0.00")));
                writes.push(("cpu.idle", "0".to_string()));
                writes.push(("cgroup.freeze", "0".to_string()));
                if gaming_active {
                    if let Some(entry) = self.saved.get_mut(&dir) {
                        entry.memory_high_dynamic = false;
                    }
                    writes.push(("cpu.weight", "20".to_string()));
                    writes.push(("io.weight", "20".to_string()));
                    writes.push(("cpu.uclamp.max", "50.00".to_string()));
                    writes.push(("memory.high", (total / 4).to_string()));
                } else {
                    writes.push(("cpu.weight", saved_or(&saved.cpu_weight, "100")));
                    writes.push(("io.weight", saved_or(&saved.io_weight, "100")));
                    writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                    if !saved.memory_high_dynamic {
                        writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                    }
                }
            }
            ScopeRole::Indexer => {
                writes.push(("cpu.idle", "1".to_string()));
                writes.push(("io.weight", "10".to_string()));
                writes.push(("cpu.uclamp.min", saved_or(&saved.cpu_uclamp_min, "0.00")));
                writes.push(("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")));
                if !saved.memory_high_dynamic {
                    writes.push(("memory.high", saved_or(&saved.memory_high, "max")));
                }
                let freeze = if gaming_active && allow_freeze_indexer {
                    "1"
                } else {
                    "0"
                };
                writes.push(("cgroup.freeze", freeze.to_string()));
            }
        }
        write_many(&dir, &writes)
    }

    pub fn set_memory_high(&mut self, rel_cgroup: &str, bytes: Option<u64>) -> io::Result<()> {
        let dir = self.dir_or_err(rel_cgroup)?;
        let saved = self.ensure_saved(&dir);
        match bytes {
            Some(value) => {
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.memory_high_dynamic = true;
                }
                let clamped = value.max(16 * 1024 * 1024);
                write_opt(&dir, "memory.high", &clamped.to_string())
            }
            None => {
                if let Some(entry) = self.saved.get_mut(&dir) {
                    entry.memory_high_dynamic = false;
                }
                write_opt(&dir, "memory.high", &saved_or(&saved.memory_high, "max"))
            }
        }
    }

    pub fn set_cpu_weight(&mut self, rel_cgroup: &str, weight: Option<u32>) -> io::Result<()> {
        self.set_weight_file(rel_cgroup, "cpu.weight", weight, |s| &s.cpu_weight)
    }

    pub fn set_io_weight(&mut self, rel_cgroup: &str, weight: Option<u32>) -> io::Result<()> {
        self.set_weight_file(rel_cgroup, "io.weight", weight, |s| &s.io_weight)
    }

    fn set_weight_file(
        &mut self,
        rel_cgroup: &str,
        file: &str,
        weight: Option<u32>,
        saved_field: fn(&SavedScope) -> &Option<String>,
    ) -> io::Result<()> {
        let dir = self.dir_or_err(rel_cgroup)?;
        let saved = self.ensure_saved(&dir);
        match weight {
            Some(w) => write_opt(&dir, file, &w.clamp(1, 10_000).to_string()),
            None => write_opt(&dir, file, &saved_or(saved_field(&saved), "100")),
        }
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
        let dir = self.dir_or_err(rel_cgroup)?;
        if let Some(saved) = self.saved.remove(&dir) {
            restore_saved(&dir, &saved);
        }
        Ok(())
    }

    pub fn restore_all(&mut self) {
        let saved = std::mem::take(&mut self.saved);
        for (dir, scope) in saved {
            restore_saved(&dir, &scope);
        }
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

    fn ensure_saved(&mut self, dir: &Path) -> SavedScope {
        if let Some(existing) = self.saved.get(dir) {
            return existing.clone();
        }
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
        };
        self.saved.insert(dir.to_path_buf(), saved.clone());
        saved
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

fn write_opt(dir: &Path, name: &str, value: &str) -> io::Result<()> {
    match fs::write(dir.join(name), value) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn write_many(dir: &Path, writes: &[(&str, String)]) -> io::Result<()> {
    let mut first_error: Option<io::Error> = None;
    for (name, value) in writes {
        if let Err(error) = write_opt(dir, name, value) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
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
    let writes: Vec<(&str, String)> = vec![
        ("cgroup.freeze", saved_or(&saved.cgroup_freeze, "0")),
        ("cpu.uclamp.min", saved_or(&saved.cpu_uclamp_min, "0.00")),
        ("cpu.uclamp.max", saved_or(&saved.cpu_uclamp_max, "max")),
        ("cpu.weight", saved_or(&saved.cpu_weight, "100")),
        ("io.weight", saved_or(&saved.io_weight, "100")),
        ("cpu.idle", saved_or(&saved.cpu_idle, "0")),
        ("memory.low", saved_or(&saved.memory_low, "0")),
        ("memory.high", saved_or(&saved.memory_high, "max")),
    ];
    let _ = write_many(dir, &writes);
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
            .set_memory_high("app.slice", Some(1024 * 1024 * 1024))
            .is_ok());
        assert!(manager
            .apply_role("app.slice", ScopeRole::Background, false, false, 0)
            .is_ok());
        assert_eq!(
            fs::read_to_string(scope.join("memory.high")).unwrap_or_default(),
            "1073741824"
        );
        assert!(manager.set_memory_high("app.slice", None).is_ok());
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
}
