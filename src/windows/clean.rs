use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Debug, Default, Clone, Copy)]
pub struct CleanStats {
    pub files_removed: u64,
    pub bytes_freed: u64,
    pub dirs_removed: u64,
    pub skipped: u64,
    pub errors: u64,
    pub truncated: bool,
}

impl CleanStats {
    pub fn absorb(&mut self, other: Self) {
        self.files_removed = self.files_removed.saturating_add(other.files_removed);
        self.bytes_freed = self.bytes_freed.saturating_add(other.bytes_freed);
        self.dirs_removed = self.dirs_removed.saturating_add(other.dirs_removed);
        self.skipped = self.skipped.saturating_add(other.skipped);
        self.errors = self.errors.saturating_add(other.errors);
        self.truncated |= other.truncated;
    }
}

pub const DEFAULT_CLEAN_ENTRIES: usize = 250_000;
pub const DEFAULT_CLEAN_DELETES: usize = 50_000;
const MAX_CLEAN_DEPTH: usize = 64;

/// Hard bound on one Windows maintenance pass, mirroring the Linux
/// Janitor: scanned entries and deletion attempts are both capped.
#[derive(Clone, Debug)]
pub struct CleanBudget {
    entries_left: usize,
    deletes_left: usize,
    truncated: bool,
}

impl CleanBudget {
    pub const fn new(entries: usize, deletes: usize) -> Self {
        Self {
            entries_left: entries,
            deletes_left: deletes,
            truncated: false,
        }
    }
    pub fn truncated(&self) -> bool {
        self.truncated
    }
    pub fn slice(&mut self, entries: usize, deletes: usize) -> Self {
        let entries = entries.min(self.entries_left);
        let deletes = deletes.min(self.deletes_left);
        self.entries_left -= entries;
        self.deletes_left -= deletes;
        Self::new(entries, deletes)
    }
    pub fn merge_slice(&mut self, slice: Self) {
        self.entries_left = self.entries_left.saturating_add(slice.entries_left);
        self.deletes_left = self.deletes_left.saturating_add(slice.deletes_left);
        self.truncated |= slice.truncated;
    }
    fn take_entry(&mut self) -> bool {
        if self.entries_left == 0 {
            self.truncated = true;
            false
        } else {
            self.entries_left -= 1;
            true
        }
    }
    fn take_delete(&mut self) -> bool {
        if self.deletes_left == 0 {
            self.truncated = true;
            false
        } else {
            self.deletes_left -= 1;
            true
        }
    }
}

fn validated_local_appdata(value: Option<String>) -> Option<PathBuf> {
    let path = PathBuf::from(value?);
    if !path.is_absolute() || path.parent().is_none() {
        return None;
    }
    let canonical = fs::canonicalize(path).ok()?;
    (canonical.is_dir() && canonical.parent().is_some()).then_some(canonical)
}

pub fn candidate_roots() -> Vec<(&'static str, PathBuf)> {
    let mut roots = Vec::new();
    if let Some(base) = validated_local_appdata(std::env::var("LOCALAPPDATA").ok()) {
        roots.push(("temp", base.join("Temp")));
        roots.push(("crashdumps", base.join("CrashDumps")));
        roots.push((
            "wer",
            base.join("Microsoft")
                .join("Windows")
                .join("WER")
                .join("ReportArchive"),
        ));
    }
    roots
}

struct CollectedEntry {
    path: PathBuf,
    is_dir: bool,
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    depth: usize,
}

fn collect(path: &Path, budget: &mut CleanBudget, stats: &mut CleanStats) -> Vec<CollectedEntry> {
    let mut collected = Vec::new();
    let mut stack = vec![(path.to_path_buf(), 0usize)];
    'outer: while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            stats.errors = stats.errors.saturating_add(1);
            continue;
        };
        for entry in rd {
            if !budget.take_entry() {
                stats.truncated = true;
                break 'outer;
            }
            let Ok(entry) = entry else {
                stats.errors = stats.errors.saturating_add(1);
                continue;
            };
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                stats.skipped = stats.skipped.saturating_add(1);
                continue;
            };
            if meta.file_type().is_symlink() {
                stats.skipped = stats.skipped.saturating_add(1);
                continue;
            }
            if meta.is_dir() {
                collected.push(CollectedEntry {
                    path: p.clone(),
                    is_dir: true,
                    len: 0,
                    modified: meta.modified().ok(),
                    created: meta.created().ok(),
                    depth: depth + 1,
                });
                if depth + 1 >= MAX_CLEAN_DEPTH {
                    stats.truncated = true;
                    budget.truncated = true;
                } else {
                    stack.push((p, depth + 1));
                }
            } else if meta.is_file() {
                collected.push(CollectedEntry {
                    path: p,
                    is_dir: false,
                    len: meta.len(),
                    modified: meta.modified().ok(),
                    created: meta.created().ok(),
                    depth: depth + 1,
                });
            } else {
                stats.skipped = stats.skipped.saturating_add(1);
            }
        }
    }
    collected
}

fn same_identity(entry: &CollectedEntry) -> bool {
    let Ok(meta) = fs::symlink_metadata(&entry.path) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && meta.is_dir() == entry.is_dir
        && (entry.is_dir || meta.len() == entry.len)
        && meta.modified().ok() == entry.modified
        && meta.created().ok() == entry.created
}

pub fn dir_usage_bytes(path: &Path) -> u64 {
    let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
    dir_usage_bytes_budgeted(path, &mut budget).0
}

pub fn dir_usage_bytes_budgeted(path: &Path, budget: &mut CleanBudget) -> (u64, bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, budget.truncated());
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return (0, budget.truncated());
    }
    let mut stats = CleanStats::default();
    let sum = collect(path, budget, &mut stats)
        .iter()
        .filter(|e| !e.is_dir)
        .fold(0u64, |sum, e| sum.saturating_add(e.len));
    (sum, stats.truncated || budget.truncated())
}

pub fn clean_dir_safe(path: &Path, max_age_sec: u64, dry_run: bool) -> io::Result<CleanStats> {
    let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
    clean_dir_safe_budgeted(path, max_age_sec, dry_run, &mut budget)
}

pub fn clean_dir_safe_budgeted(
    path: &Path,
    max_age_sec: u64,
    dry_run: bool,
    budget: &mut CleanBudget,
) -> io::Result<CleanStats> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a real directory",
        ));
    }
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(max_age_sec))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut stats = CleanStats::default();
    let collected = collect(path, budget, &mut stats);
    for entry in collected.iter().filter(|e| !e.is_dir) {
        if !entry.modified.is_some_and(|m| m < cutoff) {
            continue;
        }
        if !budget.take_delete() {
            stats.truncated = true;
            break;
        }
        if !same_identity(entry) {
            stats.skipped = stats.skipped.saturating_add(1);
            continue;
        }
        if dry_run || fs::remove_file(&entry.path).is_ok() {
            stats.files_removed = stats.files_removed.saturating_add(1);
            stats.bytes_freed = stats.bytes_freed.saturating_add(entry.len);
        } else {
            stats.skipped = stats.skipped.saturating_add(1);
        }
    }
    if !dry_run {
        let mut dirs: Vec<&CollectedEntry> = collected.iter().filter(|e| e.is_dir).collect();
        dirs.sort_by_key(|e| std::cmp::Reverse(e.depth));
        for entry in dirs {
            if !budget.take_delete() {
                stats.truncated = true;
                break;
            }
            if same_identity(entry) && fs::remove_dir(&entry.path).is_ok() {
                stats.dirs_removed = stats.dirs_removed.saturating_add(1);
            }
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "syszen-win-clean-test-{}-{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(dir.join("nested")).is_ok());
        dir
    }

    #[test]
    fn budget_bounds_scan_and_deletes() {
        let dir = temp_dir();
        for i in 0..8 {
            assert!(fs::write(dir.join(format!("f{i}.bin")), b"x").is_ok());
        }
        let mut budget = CleanBudget::new(3, 1);
        let stats = clean_dir_safe_budgeted(&dir, 0, false, &mut budget).unwrap_or_default();
        assert!(stats.truncated);
        assert!(stats.files_removed <= 1);
        let mut usage_budget = CleanBudget::new(2, 0);
        assert!(dir_usage_bytes_budgeted(&dir, &mut usage_budget).1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn local_appdata_must_be_absolute_existing_and_non_root() {
        assert_eq!(validated_local_appdata(None), None);
        assert_eq!(validated_local_appdata(Some(String::new())), None);
        assert_eq!(validated_local_appdata(Some("relative".into())), None);
    }
}
