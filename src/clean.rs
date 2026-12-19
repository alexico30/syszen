use crate::sys::{
    current_uid, fstatat_nofollow, now_unix_secs, open_raw_fd, openat2_beneath, unlinkat_name,
    O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW, O_RDONLY,
};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CleanStats {
    pub files_removed: u64,
    pub bytes_freed: u64,
    pub dirs_removed: u64,
    pub errors: u64,
    pub truncated: bool,
}

impl CleanStats {
    pub fn absorb(&mut self, other: Self) {
        self.files_removed = self.files_removed.saturating_add(other.files_removed);
        self.bytes_freed = self.bytes_freed.saturating_add(other.bytes_freed);
        self.dirs_removed = self.dirs_removed.saturating_add(other.dirs_removed);
        self.errors = self.errors.saturating_add(other.errors);
        self.truncated |= other.truncated;
    }
}

#[derive(Clone, Debug)]
struct FileEntry {
    rel: PathBuf,
    size: u64,
    mtime: u64,
    mtime_nsec: i64,
    dev: u64,
    ino: u64,
}

#[derive(Clone, Debug)]
struct DirEntry {
    rel: PathBuf,
    mtime: u64,
    dev: u64,
    ino: u64,
}

struct Collected {
    root_fd: OwnedFd,
    files: Vec<FileEntry>,
    dirs: Vec<DirEntry>,
    errors: u64,
    truncated: bool,
}

pub const DEFAULT_CLEAN_ENTRIES: usize = 250_000;
pub const DEFAULT_CLEAN_DELETES: usize = 50_000;
const MAX_CLEAN_DEPTH: usize = 64;

/// Hard bound on one maintenance pass: entries scanned and deletions
/// attempted. Exhaustion is reported as truncation instead of letting a
/// pathological cache tree block the daemon or grow memory without limit.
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

    pub fn take_scan_entry(&mut self) -> bool {
        self.take_entry()
    }

    pub fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    /// Reserve a per-root slice of a shared budget. The caller must return
    /// it with `merge_slice` so unused capacity reaches later roots.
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

    #[cfg(test)]
    pub fn entries_left_for_test(&self) -> usize {
        self.entries_left
    }

    #[cfg(test)]
    pub fn deletes_left_for_test(&self) -> usize {
        self.deletes_left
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

const DIR_FLAGS: i32 = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;

fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    let s = path
        .to_str()
        .ok_or_else(|| io::Error::from_raw_os_error(22))?;
    open_raw_fd(s, DIR_FLAGS, 0)
}

fn open_rel_dir(root_fd: &OwnedFd, rel: &Path) -> io::Result<OwnedFd> {
    if rel.as_os_str().is_empty() {
        openat2_beneath(root_fd.as_raw_fd(), ".", DIR_FLAGS)
    } else {
        let s = rel
            .to_str()
            .ok_or_else(|| io::Error::from_raw_os_error(22))?;
        openat2_beneath(root_fd.as_raw_fd(), s, DIR_FLAGS)
    }
}

fn collect(root: &Path, budget: &mut CleanBudget) -> io::Result<Collected> {
    let root_fd = open_dir(root)?;
    // Pending directories are paths plus identity, not open fds: a wide
    // tree must not exhaust the descriptor limit before the entry budget.
    let mut stack: Vec<(PathBuf, Option<(u64, u64)>)> = vec![(PathBuf::new(), None)];
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut errors = 0u64;
    let mut truncated = false;
    'outer: while let Some((rel_dir, identity)) = stack.pop() {
        let dir_fd = match open_rel_dir(&root_fd, &rel_dir) {
            Ok(fd) => fd,
            Err(_) => {
                errors = errors.saturating_add(1);
                continue;
            }
        };
        if let Some((dev, ino)) = identity {
            match fstatat_nofollow(dir_fd.as_raw_fd(), ".") {
                Ok(metadata) if metadata.dev() == dev && metadata.ino() == ino => {}
                _ => {
                    errors = errors.saturating_add(1);
                    continue;
                }
            }
        }
        let proc_path = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
        let entries = match fs::read_dir(proc_path) {
            Ok(entries) => entries,
            Err(_) => {
                errors = errors.saturating_add(1);
                continue;
            }
        };
        for item in entries {
            if !budget.take_entry() {
                truncated = true;
                break 'outer;
            }
            let entry = match item {
                Ok(entry) => entry,
                Err(_) => {
                    errors = errors.saturating_add(1);
                    continue;
                }
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let metadata = match fstatat_nofollow(dir_fd.as_raw_fd(), name_str) {
                Ok(metadata) => metadata,
                Err(_) => {
                    errors = errors.saturating_add(1);
                    continue;
                }
            };
            let rel = rel_dir.join(&name);
            let kind = metadata.mode() & 0o170000;
            let mtime = if metadata.mtime_sec() < 0 {
                0
            } else {
                metadata.mtime_sec() as u64
            };
            let size = metadata.size().max(0) as u64;
            if kind == 0o040000 {
                dirs.push(DirEntry {
                    rel: rel.clone(),
                    mtime,
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                });
                if rel.components().count() >= MAX_CLEAN_DEPTH {
                    truncated = true;
                    budget.truncated = true;
                } else {
                    stack.push((rel, Some((metadata.dev(), metadata.ino()))));
                }
            } else if kind == 0o100000 {
                files.push(FileEntry {
                    rel,
                    size,
                    mtime,
                    mtime_nsec: metadata.mtime_nsec(),
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                });
            }
        }
    }
    Ok(Collected {
        root_fd,
        files,
        dirs,
        errors,
        truncated,
    })
}

fn parent_fd(root_fd: &OwnedFd, rel: &Path) -> io::Result<OwnedFd> {
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    if parent.as_os_str().is_empty() {
        openat2_beneath(root_fd.as_raw_fd(), ".", DIR_FLAGS)
    } else {
        let ps = parent
            .to_str()
            .ok_or_else(|| io::Error::from_raw_os_error(22))?;
        openat2_beneath(root_fd.as_raw_fd(), ps, DIR_FLAGS)
    }
}

fn delete_file(root_fd: &OwnedFd, entry: &FileEntry, dry_run: bool) -> io::Result<bool> {
    let Some(name_str) = entry.rel.file_name().and_then(|s| s.to_str()) else {
        return Ok(false);
    };
    let parent = parent_fd(root_fd, &entry.rel)?;
    let metadata = fstatat_nofollow(parent.as_raw_fd(), name_str)?;
    let size = metadata.size().max(0) as u64;
    if metadata.mode() & 0o170000 != 0o100000
        || metadata.dev() != entry.dev
        || metadata.ino() != entry.ino
        || size != entry.size
    {
        return Ok(false);
    }
    let mtime = if metadata.mtime_sec() < 0 {
        0
    } else {
        metadata.mtime_sec() as u64
    };
    if mtime != entry.mtime || metadata.mtime_nsec() != entry.mtime_nsec {
        return Ok(false);
    }
    if dry_run {
        return Ok(true);
    }
    unlinkat_name(parent.as_raw_fd(), name_str, 0)?;
    Ok(true)
}

fn delete_dir(root_fd: &OwnedFd, entry: &DirEntry) -> io::Result<bool> {
    let Some(name_str) = entry.rel.file_name().and_then(|s| s.to_str()) else {
        return Ok(false);
    };
    let parent = parent_fd(root_fd, &entry.rel)?;
    let metadata = fstatat_nofollow(parent.as_raw_fd(), name_str)?;
    if metadata.mode() & 0o170000 != 0o040000
        || metadata.dev() != entry.dev
        || metadata.ino() != entry.ino
    {
        return Ok(false);
    }
    match unlinkat_name(parent.as_raw_fd(), name_str, 0x200) {
        // AT_REMOVEDIR
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

pub fn dir_usage_bytes(path: &Path) -> u64 {
    let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
    dir_usage_bytes_budgeted(path, &mut budget).0
}

pub fn dir_usage_bytes_budgeted(path: &Path, budget: &mut CleanBudget) -> (u64, bool) {
    match collect(path, budget) {
        Ok(collected) => (
            collected
                .files
                .iter()
                .fold(0u64, |sum, file| sum.saturating_add(file.size)),
            collected.truncated,
        ),
        Err(_) => (0, budget.truncated()),
    }
}

pub fn clean_dir_safe(path: &Path, max_age_sec: u64, dry_run: bool) -> io::Result<CleanStats> {
    let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
    clean_dir_safe_budgeted(path, max_age_sec, dry_run, &mut budget)
}

/// Cleans stale Chromium-family profile caches that applications drop in
/// /tmp (`.org.chromium.Chromium.*`, `*-cache` directories of Chromium
/// derivatives). These are a common root-filesystem hog on long sessions.
/// Only directories owned by the current user are considered, and the
/// caller supplies the deletion budget.
pub fn clean_chromium_tmp_caches(
    max_age_sec: u64,
    dry_run: bool,
    budget: &mut CleanBudget,
) -> io::Result<CleanStats> {
    let mut stats = CleanStats::default();
    let entries = match fs::read_dir("/tmp") {
        Ok(entries) => entries,
        Err(_) => return Ok(stats),
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let lower = name.to_ascii_lowercase();
        let chromium_style = lower.starts_with(".org.chromium.chromium.")
            || lower.starts_with("chromium-")
            || (lower.ends_with("-cache")
                && (lower.contains("chromium") || lower.contains("chrome")));
        if !chromium_style {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        // Never follow symlinks and never touch another user's files.
        if !meta.file_type().is_dir() || meta.uid() != current_uid() {
            continue;
        }
        if budget.truncated() {
            break;
        }
        if let Ok(slice) = clean_dir_safe_budgeted(&path, max_age_sec, dry_run, budget) {
            stats.absorb(slice);
        }
        if budget.truncated() {
            break;
        }
    }
    Ok(stats)
}

pub fn clean_dir_safe_budgeted(
    path: &Path,
    max_age_sec: u64,
    dry_run: bool,
    budget: &mut CleanBudget,
) -> io::Result<CleanStats> {
    let collected = collect(path, budget)?;
    let now = now_unix_secs();
    let mut stats = CleanStats {
        errors: collected.errors,
        truncated: collected.truncated,
        ..CleanStats::default()
    };
    for file in &collected.files {
        if now.saturating_sub(file.mtime) < max_age_sec {
            continue;
        }
        if !budget.take_delete() {
            stats.truncated = true;
            break;
        }
        match delete_file(&collected.root_fd, file, dry_run) {
            Ok(true) => {
                stats.files_removed = stats.files_removed.saturating_add(1);
                stats.bytes_freed = stats.bytes_freed.saturating_add(file.size);
            }
            Ok(false) => {}
            Err(_) => stats.errors = stats.errors.saturating_add(1),
        }
    }
    if !dry_run {
        let mut dirs = collected.dirs.clone();
        dirs.sort_by_key(|a| std::cmp::Reverse(a.rel.components().count()));
        for dir in &dirs {
            if now.saturating_sub(dir.mtime) < max_age_sec {
                continue;
            }
            if !budget.take_delete() {
                stats.truncated = true;
                break;
            }
            match delete_dir(&collected.root_fd, dir) {
                Ok(true) => stats.dirs_removed = stats.dirs_removed.saturating_add(1),
                Ok(false) => {}
                Err(_) => stats.errors = stats.errors.saturating_add(1),
            }
        }
    }
    Ok(stats)
}

pub fn clean_dir_max_bytes(
    path: &Path,
    max_bytes: u64,
    min_age_sec: u64,
    dry_run: bool,
) -> io::Result<CleanStats> {
    let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
    clean_dir_max_bytes_budgeted(path, max_bytes, min_age_sec, dry_run, &mut budget)
}

pub fn clean_dir_max_bytes_budgeted(
    path: &Path,
    max_bytes: u64,
    min_age_sec: u64,
    dry_run: bool,
    budget: &mut CleanBudget,
) -> io::Result<CleanStats> {
    let collected = collect(path, budget)?;
    let now = now_unix_secs();
    let mut total = collected
        .files
        .iter()
        .fold(0u64, |sum, file| sum.saturating_add(file.size));
    let mut stats = CleanStats {
        errors: collected.errors,
        truncated: collected.truncated,
        ..CleanStats::default()
    };
    if total <= max_bytes {
        return Ok(stats);
    }
    let mut files = collected.files.clone();
    files.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.rel.cmp(&b.rel)));
    for file in &files {
        if total <= max_bytes {
            break;
        }
        if now.saturating_sub(file.mtime) < min_age_sec {
            continue;
        }
        if !budget.take_delete() {
            stats.truncated = true;
            break;
        }
        match delete_file(&collected.root_fd, file, dry_run) {
            Ok(true) => {
                total = total.saturating_sub(file.size);
                stats.files_removed = stats.files_removed.saturating_add(1);
                stats.bytes_freed = stats.bytes_freed.saturating_add(file.size);
            }
            Ok(false) => {}
            Err(_) => stats.errors = stats.errors.saturating_add(1),
        }
    }
    Ok(stats)
}

pub fn clean_user_tmp_top(uid: u32, max_age_sec: u64, dry_run: bool) -> CleanStats {
    let mut budget = CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES);
    clean_user_tmp_top_budgeted(uid, max_age_sec, dry_run, &mut budget)
}

pub fn clean_user_tmp_top_budgeted(
    uid: u32,
    max_age_sec: u64,
    dry_run: bool,
    budget: &mut CleanBudget,
) -> CleanStats {
    let mut stats = CleanStats::default();
    let root = Path::new("/tmp");
    let Ok(root_fd) = open_dir(root) else {
        return stats;
    };
    let now = now_unix_secs();
    let Ok(entries) = fs::read_dir(format!("/proc/self/fd/{}", root_fd.as_raw_fd())) else {
        return stats;
    };
    for item in entries {
        if !budget.take_entry() {
            stats.truncated = true;
            break;
        }
        let Ok(item) = item else {
            continue;
        };
        let name = item.file_name();
        let Some(nm) = name.to_str() else { continue };
        if nm.starts_with('.')
            || nm.starts_with("ssh-")
            || nm.starts_with("systemd-")
            || nm.starts_with("pulse-")
            || nm.starts_with("tmux-")
            || nm.starts_with("runtime-")
            || nm.starts_with("syszen")
        {
            continue;
        }
        let Ok(metadata) = fstatat_nofollow(root_fd.as_raw_fd(), nm) else {
            continue;
        };
        if metadata.uid() != uid || metadata.mode() & 0o170000 != 0o100000 {
            continue;
        }
        let mtime = if metadata.mtime_sec() < 0 {
            0
        } else {
            metadata.mtime_sec() as u64
        };
        if now.saturating_sub(mtime) < max_age_sec {
            continue;
        }
        let size = metadata.size().max(0) as u64;
        let file = FileEntry {
            rel: PathBuf::from(&name),
            size,
            mtime,
            mtime_nsec: metadata.mtime_nsec(),
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        if !budget.take_delete() {
            stats.truncated = true;
            break;
        }
        match delete_file(&root_fd, &file, dry_run) {
            Ok(true) => {
                stats.files_removed = stats.files_removed.saturating_add(1);
                stats.bytes_freed = stats.bytes_freed.saturating_add(size);
            }
            Ok(false) => {}
            Err(_) => stats.errors = stats.errors.saturating_add(1),
        }
    }
    stats
}

pub fn same_filesystem(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev(),
        _ => false,
    }
}

/// A home directory is usable for cleanup only when it is an existing,
/// absolute, non-root directory. Canonicalizing also rejects paths such
/// as `/tmp/..` that would otherwise resolve back to `/`.
pub fn validated_home_dir(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let path = PathBuf::from(value?);
    if !path.is_absolute() {
        return None;
    }
    let canonical = fs::canonicalize(path).ok()?;
    (canonical.is_dir() && canonical.parent().is_some()).then_some(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn budget_slices_share_capacity_and_report_truncation() {
        let mut outer = CleanBudget::new(5, 2);
        let mut slice = outer.slice(3, 1);
        assert_eq!(outer.slice(0, 0).entries_left_for_test(), 0);
        // The outer budget loses exactly what the slice reserved.
        assert!(!outer.truncated());
        assert!(slice.take_scan_entry());
        assert!(slice.take_scan_entry());
        assert!(slice.take_scan_entry());
        assert!(!slice.take_scan_entry());
        assert!(slice.truncated());
        // Returning the slice gives unused capacity back to later roots.
        outer.merge_slice(slice);
        assert!(outer.truncated());
        let deletes = outer.slice(0, 5);
        assert_eq!(deletes.deletes_left_for_test(), 2);
        outer.mark_truncated();
        assert!(outer.truncated());
    }

    #[test]
    fn clean_dir_safe_respects_age_and_removes_nested_dirs() {
        let dir = temp_dir();
        assert!(fs::write(dir.join("old.bin"), vec![b'o'; 10]).is_ok());
        assert!(fs::write(dir.join("nested/old.bin"), vec![b'n'; 20]).is_ok());
        // max_age_sec = 0 means everything is old enough to delete.
        let stats = clean_dir_safe_budgeted(
            &dir,
            0,
            false,
            &mut CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES),
        )
        .unwrap();
        assert_eq!(stats.files_removed, 2);
        assert_eq!(stats.bytes_freed, 30);
        assert_eq!(stats.dirs_removed, 1);
        assert!(!dir.join("old.bin").exists());
        // A fresh file is left alone when max_age_sec is large.
        assert!(fs::write(dir.join("fresh.bin"), b"x").is_ok());
        let kept = clean_dir_safe_budgeted(
            &dir,
            3_600,
            false,
            &mut CleanBudget::new(DEFAULT_CLEAN_ENTRIES, DEFAULT_CLEAN_DELETES),
        )
        .unwrap();
        assert_eq!(kept.files_removed, 0);
        assert!(dir.join("fresh.bin").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn usage_of_a_missing_directory_is_zero() {
        let missing = std::env::temp_dir().join(format!(
            "syszen-clean-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        assert_eq!(dir_usage_bytes(&missing), 0);
        assert!(!same_filesystem(&missing, &missing));
    }

    #[test]
    fn validated_home_dir_rejects_empty_relative_and_root() {
        assert_eq!(validated_home_dir(None), None);
        assert_eq!(validated_home_dir(Some("".into())), None);
        assert_eq!(validated_home_dir(Some("relative/home".into())), None);
        assert_eq!(validated_home_dir(Some("/".into())), None);
        assert_eq!(validated_home_dir(Some("/tmp/..".into())), None);
        let temp = std::env::temp_dir();
        assert_eq!(
            validated_home_dir(Some(temp.clone().into_os_string())),
            fs::canonicalize(temp).ok()
        );
    }

    fn temp_dir() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("syszen-clean-test-{}-{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(dir.join("nested")).is_ok());
        dir
    }

    #[test]
    fn clean_stats_absorb_saturates() {
        let mut stats = CleanStats {
            files_removed: u64::MAX,
            bytes_freed: 10,
            dirs_removed: 1,
            errors: 2,
            truncated: false,
        };
        stats.absorb(CleanStats {
            files_removed: 1,
            bytes_freed: 5,
            dirs_removed: 3,
            errors: 4,
            truncated: true,
        });
        assert_eq!(stats.files_removed, u64::MAX);
        assert_eq!(stats.bytes_freed, 15);
        assert_eq!(stats.dirs_removed, 4);
        assert_eq!(stats.errors, 6);
        assert!(stats.truncated);
    }

    #[test]
    fn usage_and_max_bytes() {
        let dir = temp_dir();
        assert!(fs::write(dir.join("a.bin"), vec![b'a'; 100]).is_ok());
        assert!(fs::write(dir.join("b.bin"), vec![b'b'; 200]).is_ok());
        assert!(fs::write(dir.join("nested/c.bin"), vec![b'c'; 300]).is_ok());
        assert_eq!(dir_usage_bytes(&dir), 600);
        assert!(same_filesystem(&dir, &dir));
        let stats = clean_dir_max_bytes(&dir, 300, 0, false).unwrap_or_default();
        assert!(stats.files_removed >= 1);
        assert!(dir_usage_bytes(&dir) <= 300);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn max_bytes_dry_run_keeps_files() {
        let dir = temp_dir();
        assert!(fs::write(dir.join("a.bin"), vec![b'a'; 100]).is_ok());
        let stats = clean_dir_max_bytes(&dir, 10, 0, true).unwrap_or_default();
        assert_eq!(stats.files_removed, 1);
        assert_eq!(dir_usage_bytes(&dir), 100);
        let _ = fs::remove_dir_all(dir);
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
        assert!(budget.truncated());
        assert!(stats.files_removed <= 1);
        assert!(dir_usage_bytes(&dir) > 0);
        let mut usage_budget = CleanBudget::new(2, 0);
        let (_, truncated) = dir_usage_bytes_budgeted(&dir, &mut usage_budget);
        assert!(truncated);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn delete_rejects_replaced_file_identity() {
        let dir = temp_dir();
        assert!(fs::write(dir.join("a.bin"), b"data").is_ok());
        let mut budget = CleanBudget::new(100, 10);
        let collected = collect(&dir, &mut budget).unwrap();
        let mut entry = collected
            .files
            .iter()
            .find(|file| file.rel == Path::new("a.bin"))
            .unwrap()
            .clone();
        entry.ino ^= 1;
        assert!(!delete_file(&collected.root_fd, &entry, false).unwrap());
        assert!(dir.join("a.bin").exists());
        let _ = fs::remove_dir_all(dir);
    }
}
