use crate::sys::{
    fstatat_nofollow, now_unix_secs, open_raw_fd, openat2_beneath, unlinkat_name, O_CLOEXEC,
    O_DIRECTORY, O_NOFOLLOW, O_RDONLY,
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
}

impl CleanStats {
    pub fn absorb(&mut self, other: Self) {
        self.files_removed = self.files_removed.saturating_add(other.files_removed);
        self.bytes_freed = self.bytes_freed.saturating_add(other.bytes_freed);
        self.dirs_removed = self.dirs_removed.saturating_add(other.dirs_removed);
        self.errors = self.errors.saturating_add(other.errors);
    }
}

#[derive(Clone, Debug)]
struct FileEntry {
    rel: PathBuf,
    size: u64,
    mtime: u64,
}

#[derive(Clone, Debug)]
struct DirEntry {
    rel: PathBuf,
    mtime: u64,
}

struct Collected {
    root_fd: OwnedFd,
    files: Vec<FileEntry>,
    dirs: Vec<DirEntry>,
    errors: u64,
}

const DIR_FLAGS: i32 = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;

fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    let s = path
        .to_str()
        .ok_or_else(|| io::Error::from_raw_os_error(22))?;
    open_raw_fd(s, DIR_FLAGS, 0)
}

fn collect(root: &Path) -> io::Result<Collected> {
    let root_fd = open_dir(root)?;
    let first = open_dir(root)?;
    let mut stack: Vec<(OwnedFd, PathBuf)> = vec![(first, PathBuf::new())];
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut errors = 0u64;
    while let Some((dir_fd, rel_dir)) = stack.pop() {
        let proc_path = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
        let entries = match fs::read_dir(proc_path) {
            Ok(entries) => entries,
            Err(_) => {
                errors = errors.saturating_add(1);
                continue;
            }
        };
        for item in entries {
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
                });
                match openat2_beneath(dir_fd.as_raw_fd(), name_str, DIR_FLAGS) {
                    Ok(child) => stack.push((child, rel)),
                    Err(_) => errors = errors.saturating_add(1),
                }
            } else if kind == 0o100000 {
                files.push(FileEntry { rel, size, mtime });
            }
        }
    }
    Ok(Collected {
        root_fd,
        files,
        dirs,
        errors,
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
    if metadata.mode() & 0o170000 != 0o100000 || size != entry.size {
        return Ok(false);
    }
    let mtime = if metadata.mtime_sec() < 0 {
        0
    } else {
        metadata.mtime_sec() as u64
    };
    if mtime != entry.mtime {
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
    if metadata.mode() & 0o170000 != 0o040000 {
        return Ok(false);
    }
    match unlinkat_name(parent.as_raw_fd(), name_str, 0x200) {
        // AT_REMOVEDIR
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

pub fn dir_usage_bytes(path: &Path) -> u64 {
    match collect(path) {
        Ok(collected) => collected
            .files
            .iter()
            .fold(0u64, |sum, file| sum.saturating_add(file.size)),
        Err(_) => 0,
    }
}

pub fn clean_dir_safe(path: &Path, max_age_sec: u64, dry_run: bool) -> io::Result<CleanStats> {
    let collected = collect(path)?;
    let now = now_unix_secs();
    let mut stats = CleanStats {
        errors: collected.errors,
        ..CleanStats::default()
    };
    for file in &collected.files {
        if now.saturating_sub(file.mtime) < max_age_sec {
            continue;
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
    let collected = collect(path)?;
    let now = now_unix_secs();
    let mut total = collected
        .files
        .iter()
        .fold(0u64, |sum, file| sum.saturating_add(file.size));
    let mut stats = CleanStats {
        errors: collected.errors,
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
    let mut stats = CleanStats::default();
    let root = Path::new("/tmp");
    let Ok(root_fd) = open_dir(root) else {
        return stats;
    };
    let now = now_unix_secs();
    let Ok(entries) = fs::read_dir(format!("/proc/self/fd/{}", root_fd.as_raw_fd())) else {
        return stats;
    };
    for item in entries.flatten() {
        let name = item.file_name();
        let Some(nm) = name.to_str() else { continue };
        if nm.starts_with('.')
            || nm.starts_with("helium-cache")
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
        };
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
        };
        stats.absorb(CleanStats {
            files_removed: 1,
            bytes_freed: 5,
            dirs_removed: 3,
            errors: 4,
        });
        assert_eq!(stats.files_removed, u64::MAX);
        assert_eq!(stats.bytes_freed, 15);
        assert_eq!(stats.dirs_removed, 4);
        assert_eq!(stats.errors, 6);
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
}
