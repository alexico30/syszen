use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Debug, Default, Clone, Copy)]
pub struct CleanStats {
    pub files_removed: u64,
    pub bytes_freed: u64,
    pub skipped: u64,
    pub errors: u64,
}

pub fn candidate_roots() -> Vec<(&'static str, PathBuf)> {
    let mut roots = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            let base = PathBuf::from(&local);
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
    }
    roots
}

pub fn dir_usage_bytes(path: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in rd.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            sum = sum.saturating_add(meta.len());
        } else if meta.is_dir() {
            sum = sum.saturating_add(dir_usage_bytes(&entry.path()));
        }
    }
    sum
}

pub fn clean_dir_safe(path: &Path, max_age_sec: u64, dry_run: bool) -> io::Result<CleanStats> {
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
    walk_clean(path, cutoff, dry_run, &mut stats);
    Ok(stats)
}

fn walk_clean(dir: &Path, cutoff: SystemTime, dry_run: bool, stats: &mut CleanStats) {
    let Ok(rd) = fs::read_dir(dir) else {
        stats.errors += 1;
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            stats.skipped += 1;
            continue;
        };
        if meta.file_type().is_symlink() {
            stats.skipped += 1;
            continue;
        }
        if meta.is_dir() {
            walk_clean(&p, cutoff, dry_run, stats);
            if !dry_run {
                let _ = fs::remove_dir(&p);
            }
        } else if meta.is_file() {
            let old = meta.modified().is_ok_and(|m| m < cutoff);
            if !old {
                continue;
            }
            let len = meta.len();
            if dry_run {
                stats.files_removed += 1;
                stats.bytes_freed = stats.bytes_freed.saturating_add(len);
            } else {
                match fs::remove_file(&p) {
                    Ok(()) => {
                        stats.files_removed += 1;
                        stats.bytes_freed = stats.bytes_freed.saturating_add(len);
                    }
                    Err(_) => stats.skipped += 1,
                }
            }
        }
    }
}
