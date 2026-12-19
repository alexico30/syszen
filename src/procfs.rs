use std::fmt::Write as FmtWrite;
use std::fs::{self, File};
use std::io::{Read, Write as IoWrite};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::sys::page_size_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcKey {
    pub pid: i32,
    pub starttime: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ProcEntry {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub starttime: u64,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    pub cgroup: String,
    pub state: char,
    pub rss_kb: u64,
    pub pss_kb: u64,
    pub pss_anon_kb: u64,
    pub pss_file_kb: u64,
    pub pss_shmem_kb: u64,
    pub swap_pss_kb: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub ctxt_switches: u64,
    pub majflt: u64,
    pub num_threads: u32,
    pub oom_score_adj: i32,
    pub enriched: bool,
}

impl ProcEntry {
    pub fn key(&self) -> ProcKey {
        ProcKey {
            pid: self.pid,
            starttime: self.starttime,
        }
    }
}

/// Reusable buffers for periodic /proc reads. Keeping these in the policy
/// engine avoids allocating a path string and a file-content buffer for
/// every executable/PSS refresh and every indexer TID scan.
#[derive(Debug)]
pub struct ProcfsScratch {
    path: String,
    bytes: Vec<u8>,
    tids: Vec<i32>,
}

impl Default for ProcfsScratch {
    fn default() -> Self {
        Self {
            path: String::with_capacity(64),
            bytes: Vec::with_capacity(4096),
            tids: Vec::with_capacity(64),
        }
    }
}

impl ProcfsScratch {
    fn set_proc_path(&mut self, pid: i32, suffix: &str) {
        self.path.clear();
        let _ = write!(self.path, "/proc/{pid}");
        if !suffix.is_empty() {
            self.path.push('/');
            self.path.push_str(suffix);
        }
    }
}

type StatFields = (char, i32, u64, u64, u64, u32, u64, u64, u32);

fn parse_after_comm(stat_text: &str) -> Option<StatFields> {
    let rparen = stat_text.rfind(')')?;
    let after = stat_text.get(rparen + 2..)?;
    let mut it = after.split_ascii_whitespace();
    let state = it.next()?.chars().next().unwrap_or('?');
    let ppid = it.next()?.parse::<i32>().ok()?;
    let mut majflt = 0u64;
    let mut utime = 0u64;
    let mut stime = 0u64;
    let mut num_threads = 1u32;
    let mut starttime: Option<u64> = None;
    let mut rss_pages = 0u64;
    let mut session_id = 0u32;
    for (idx, tok) in it.enumerate() {
        let f_idx = idx + 2;
        match f_idx {
            // Field numbering here follows the file's own convention
            // (f_idx = real stat field - 3), so session (field 6) is 3.
            3 => session_id = tok.parse().unwrap_or(0),
            9 => majflt = tok.parse().unwrap_or(0),
            11 => utime = tok.parse().unwrap_or(0),
            12 => stime = tok.parse().unwrap_or(0),
            17 => num_threads = tok.parse().unwrap_or(1),
            19 => starttime = tok.parse::<u64>().ok(),
            21 => {
                rss_pages = tok.parse().unwrap_or(0);
                break;
            }
            _ => {}
        }
    }
    Some((
        state,
        ppid,
        majflt,
        utime,
        stime,
        num_threads,
        starttime?,
        rss_pages,
        session_id,
    ))
}

pub fn parse_proc_stat(stat_text: &str) -> Option<(char, i32, u64, u64, u64, u32, u64)> {
    let (st, ppid, maj, ut, stime, thr, start, _, _) = parse_after_comm(stat_text)?;
    Some((st, ppid, maj, ut, stime, thr, start))
}

fn parse_proc_comm_into(stat_text: &str, out: &mut String) {
    out.clear();
    let Some(lp) = stat_text.find('(') else {
        return;
    };
    let Some(rp) = stat_text.rfind(')') else {
        return;
    };
    if rp <= lp + 1 {
        return;
    }
    out.push_str(stat_text[lp + 1..rp].trim());
}

fn read_small_file(path: &Path, buf: &mut Vec<u8>) -> bool {
    buf.clear();
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut limited = Read::by_ref(&mut f).take(8192);
    limited.read_to_end(buf).is_ok()
}

fn read_file_into(path: &Path, buf: &mut Vec<u8>) -> bool {
    buf.clear();
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    f.read_to_end(buf).is_ok()
}

/// Build a short /proc path on the stack for one-off identity checks.
/// All callers use fixed short suffixes, so 48 bytes is ample.
fn with_proc_path<R>(pid: i32, suffix: &str, f: impl for<'a> FnOnce(&'a Path) -> R) -> R {
    let mut buf = [0u8; 48];
    let len = {
        let mut cursor = std::io::Cursor::new(&mut buf[..]);
        if suffix.is_empty() {
            let _ = write!(cursor, "/proc/{pid}");
        } else {
            let _ = write!(cursor, "/proc/{pid}/{suffix}");
        }
        cursor.position() as usize
    };
    debug_assert!(len < buf.len());
    match std::str::from_utf8(&buf[..len]) {
        Ok(path) => f(Path::new(path)),
        Err(_) => f(Path::new("/proc")),
    }
}

fn extract_cgroup_from_bytes_into(buf: &[u8], out: &mut String) {
    out.clear();
    let Ok(text) = std::str::from_utf8(buf) else {
        return;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            out.push_str(rest.trim());
            return;
        }
    }
}

fn extract_cmdline_from_bytes_into(buf: &[u8], out: &mut String) {
    out.clear();
    if buf.is_empty() {
        return;
    }
    let slice = &buf[..buf.len().min(256)];
    let mut start = 0;
    while start < slice.len() && matches!(slice[start], 0 | b' ') {
        start += 1;
    }
    let mut end = slice.len();
    while end > start && matches!(slice[end - 1], 0 | b' ') {
        end -= 1;
    }
    if let Ok(text) = std::str::from_utf8(&slice[start..end]) {
        for c in text.chars() {
            out.push(if c == '\0' { ' ' } else { c });
        }
        return;
    }
    for &b in &slice[start..end] {
        out.push(if b == 0 { ' ' } else { b as char });
    }
}

pub fn read_pid_starttime(pid: i32) -> Option<u64> {
    let text = with_proc_path(pid, "stat", |path| fs::read_to_string(path)).ok()?;
    parse_proc_stat(&text).map(|v| v.6)
}

pub fn read_pid_uid(pid: i32) -> Option<u32> {
    with_proc_path(pid, "", |path| fs::metadata(path))
        .ok()
        .map(|m| m.uid())
}

/// Session id (field 6 of `/proc/<pid>/stat`). Zero means "cannot determine",
/// which callers must treat as authorization failure.
pub fn read_pid_session_id(pid: i32) -> Option<u32> {
    let text = with_proc_path(pid, "stat", |path| fs::read_to_string(path)).ok()?;
    parse_after_comm(&text).map(|fields| fields.8)
}

pub fn collect_procs_light(filter_uid: Option<u32>) -> Vec<ProcEntry> {
    let mut out = Vec::with_capacity(256);
    collect_procs_light_into(filter_uid, &mut out);
    out
}

/// Fill `out` with the current process list, reusing the capacity of the
/// vector and of each retained entry's strings. Entries beyond the new
/// length are dropped, so no stale process can survive into the next tick.
pub fn collect_procs_light_into(filter_uid: Option<u32>, out: &mut Vec<ProcEntry>) {
    if out.capacity() < 256 {
        out.reserve(256 - out.len());
    }
    let page_kb = (page_size_bytes() / 1024).max(1);
    let Ok(rd) = fs::read_dir("/proc") else {
        out.clear();
        return;
    };
    let mut dir_buf = PathBuf::with_capacity(64);
    let mut scratch = Vec::with_capacity(4096);
    let mut count = 0usize;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let mut pid = 0i32;
        let mut valid_pid = !s.is_empty();
        for b in s.bytes() {
            if !b.is_ascii_digit() {
                valid_pid = false;
                break;
            }
            let Some(next) = pid
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as i32))
            else {
                valid_pid = false;
                break;
            };
            pid = next;
        }
        if !valid_pid || pid <= 1 {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let uid = meta.uid();
        if let Some(target_uid) = filter_uid {
            if uid != target_uid {
                continue;
            }
        }
        dir_buf.clear();
        dir_buf.push("/proc");
        dir_buf.push(s);
        dir_buf.push("stat");
        if !read_small_file(&dir_buf, &mut scratch) {
            continue;
        }
        let Ok(stat_raw) = std::str::from_utf8(&scratch) else {
            continue;
        };
        let Some((state, ppid, majflt, utime, stime, num_threads, starttime, rss_pages, _)) =
            parse_after_comm(stat_raw)
        else {
            continue;
        };
        let rss_kb = rss_pages.saturating_mul(page_kb);

        if count == out.len() {
            out.push(ProcEntry::default());
        }
        let slot = &mut out[count];
        slot.pid = pid;
        slot.ppid = ppid;
        slot.uid = uid;
        slot.starttime = starttime;
        parse_proc_comm_into(stat_raw, &mut slot.comm);
        slot.exe.clear();
        slot.state = state;
        slot.rss_kb = rss_kb;
        slot.pss_kb = rss_kb;
        slot.pss_anon_kb = rss_kb;
        slot.pss_file_kb = 0;
        slot.pss_shmem_kb = 0;
        slot.swap_pss_kb = 0;
        slot.read_bytes = 0;
        slot.write_bytes = 0;
        slot.utime_ticks = utime;
        slot.stime_ticks = stime;
        slot.ctxt_switches = 0;
        slot.majflt = majflt;
        slot.num_threads = num_threads;
        slot.oom_score_adj = 0;
        slot.enriched = false;

        dir_buf.pop();
        dir_buf.push("cgroup");
        if read_small_file(&dir_buf, &mut scratch) {
            extract_cgroup_from_bytes_into(&scratch, &mut slot.cgroup);
        } else {
            slot.cgroup.clear();
        }

        dir_buf.pop();
        dir_buf.push("cmdline");
        if read_small_file(&dir_buf, &mut scratch) {
            extract_cmdline_from_bytes_into(&scratch, &mut slot.cmdline);
        } else {
            slot.cmdline.clear();
        }
        count += 1;
    }
    out.truncate(count);
}

pub fn read_proc_cgroup(pid: i32) -> Option<String> {
    let raw = with_proc_path(pid, "cgroup", |path| fs::read_to_string(path)).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

pub fn read_proc_cmdline(pid: i32) -> Option<String> {
    let bytes = with_proc_path(pid, "cmdline", |path| fs::read(path)).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let mut s = String::with_capacity(bytes.len().min(256));
    for &b in bytes.iter().take(256) {
        s.push(if b == 0 { ' ' } else { b as char });
    }
    Some(s.trim().to_string())
}

fn apply_smaps_rollup(p: &mut ProcEntry, text: &str) -> bool {
    let mut seen_pss = false;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(k) = it.next() else {
            continue;
        };
        let Some(v) = it.next().and_then(|x| x.parse::<u64>().ok()) else {
            continue;
        };
        match k {
            "Pss:" => {
                p.pss_kb = v;
                seen_pss = true;
            }
            "Pss_Anon:" => p.pss_anon_kb = v,
            "Pss_File:" => p.pss_file_kb = v,
            "Pss_Shmem:" => p.pss_shmem_kb = v,
            "SwapPss:" => p.swap_pss_kb = v,
            _ => {}
        }
    }
    seen_pss
}

/// Refresh only the executable path. This is cheap enough for the policy
/// hot path and keeps whitelist/game classification current across execve,
/// which preserves both the PID and its starttime.
pub fn read_proc_exe_into(p: &mut ProcEntry, scratch: &mut ProcfsScratch) -> bool {
    scratch.set_proc_path(p.pid, "exe");
    match fs::read_link(Path::new(&scratch.path)) {
        Ok(exe) => {
            p.exe.clear();
            match exe.to_str() {
                Some(path) => p.exe.push_str(path),
                None => p.exe.push_str(&exe.to_string_lossy()),
            }
            true
        }
        Err(_) => false,
    }
}

pub fn read_proc_exe(p: &mut ProcEntry) -> bool {
    read_proc_exe_into(p, &mut ProcfsScratch::default())
}

/// Refresh only PSS attribution from smaps_rollup. Reading that file walks
/// the target's page tables, so callers on a periodic path should bound how
/// many processes they refresh at once.
pub fn read_proc_pss_into(p: &mut ProcEntry, scratch: &mut ProcfsScratch) -> bool {
    scratch.set_proc_path(p.pid, "smaps_rollup");
    if !read_file_into(Path::new(&scratch.path), &mut scratch.bytes) {
        return false;
    }
    match std::str::from_utf8(&scratch.bytes) {
        Ok(smaps) => apply_smaps_rollup(p, smaps),
        Err(_) => false,
    }
}

pub fn read_proc_pss(p: &mut ProcEntry) -> bool {
    read_proc_pss_into(p, &mut ProcfsScratch::default())
}

pub fn enrich_proc_with_scratch(p: &mut ProcEntry, scratch: &mut ProcfsScratch) {
    if p.enriched {
        return;
    }
    read_proc_exe_into(p, scratch);
    read_proc_pss_into(p, scratch);
    scratch.set_proc_path(p.pid, "io");
    if read_file_into(Path::new(&scratch.path), &mut scratch.bytes) {
        if let Ok(io_raw) = std::str::from_utf8(&scratch.bytes) {
            for line in io_raw.lines() {
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let val = v.trim().parse::<u64>().unwrap_or(0);
                match k.trim() {
                    "read_bytes" => p.read_bytes = val,
                    "write_bytes" => p.write_bytes = val,
                    _ => {}
                }
            }
        }
    }
    scratch.set_proc_path(p.pid, "status");
    if read_file_into(Path::new(&scratch.path), &mut scratch.bytes) {
        if let Ok(status_raw) = std::str::from_utf8(&scratch.bytes) {
            let mut ctxt = 0u64;
            for line in status_raw.lines() {
                if let Some((_, v)) = line.split_once(':') {
                    if line.starts_with("voluntary_ctxt_switches:")
                        || line.starts_with("nonvoluntary_ctxt_switches:")
                    {
                        ctxt += v.trim().parse::<u64>().unwrap_or(0);
                    }
                }
            }
            p.ctxt_switches = ctxt;
        }
    }
    scratch.set_proc_path(p.pid, "oom_score_adj");
    if read_file_into(Path::new(&scratch.path), &mut scratch.bytes) {
        if let Ok(oom) = std::str::from_utf8(&scratch.bytes) {
            p.oom_score_adj = oom.trim().parse::<i32>().unwrap_or(0);
        }
    }
    p.enriched = true;
}

pub fn enrich_proc(p: &mut ProcEntry) {
    enrich_proc_with_scratch(p, &mut ProcfsScratch::default())
}

pub fn list_tids_into(pid: i32, scratch: &mut ProcfsScratch) -> &[i32] {
    scratch.tids.clear();
    scratch.set_proc_path(pid, "task");
    let Ok(rd) = fs::read_dir(Path::new(&scratch.path)) else {
        return &scratch.tids;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        if let Some(tid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) {
            scratch.tids.push(tid);
        }
    }
    &scratch.tids
}

pub fn list_tids(pid: i32) -> Vec<i32> {
    let mut scratch = ProcfsScratch::default();
    list_tids_into(pid, &mut scratch);
    scratch.tids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_stat_with_spaces_and_parens() {
        let line = "1234 (Web Content (1)) S 100 100 100 0 -1 4194304 10 0 5 0 250 120 0 0 20 0 12 0 987654 1024 50";
        let (st, ppid, majflt, ut, stime, thr, start) = parse_proc_stat(line).unwrap();
        assert_eq!(st, 'S');
        assert_eq!(ppid, 100);
        assert_eq!(majflt, 5);
        assert_eq!(ut, 250);
        assert_eq!(stime, 120);
        assert_eq!(thr, 12);
        assert_eq!(start, 987654);
    }

    #[test]
    fn parse_proc_stat_reads_session_id() {
        // field 6 (session) is 4242 here; field 4 (ppid) is 100.
        let line = "1234 (bash) S 100 4242 4242 0 -1 4194304 10 0 5 0 250 120 0 0 20 0 12 0 987654 1024 50";
        let (st, ppid, _, _, _, _, _) = parse_proc_stat(line).unwrap();
        assert_eq!(st, 'S');
        assert_eq!(ppid, 100);
        assert_eq!(parse_after_comm(line).unwrap().8, 4242);
        assert_eq!(read_pid_session_id(std::process::id() as i32), {
            let own = parse_after_comm(
                &std::fs::read_to_string(format!("/proc/{}/stat", std::process::id())).unwrap(),
            )
            .unwrap();
            Some(own.8)
        });
        assert_eq!(read_pid_session_id(-1), None);
    }

    #[test]
    fn smaps_rollup_splits_anon_file_and_shmem() {
        let mut proc_entry = ProcEntry::default();
        apply_smaps_rollup(
            &mut proc_entry,
            "Pss: 900 kB\nPss_Anon: 300 kB\nPss_File: 550 kB\nPss_Shmem: 50 kB\nSwapPss: 20 kB\n",
        );
        assert_eq!(proc_entry.pss_kb, 900);
        assert_eq!(proc_entry.pss_anon_kb, 300);
        assert_eq!(proc_entry.pss_file_kb, 550);
        assert_eq!(proc_entry.pss_shmem_kb, 50);
        assert_eq!(proc_entry.swap_pss_kb, 20);
    }

    #[test]
    fn cgroup_extraction_takes_the_v2_line_only() {
        let mut out = String::from("stale");
        extract_cgroup_from_bytes_into(
            b"12:cpu:/legacy\n0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n",
            &mut out,
        );
        assert_eq!(
            out,
            "/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope"
        );
        // No v2 line: the buffer is cleared rather than left holding stale text.
        extract_cgroup_from_bytes_into(b"12:cpu:/legacy\n", &mut out);
        assert!(out.is_empty());
        // Invalid UTF-8 must not panic and must leave an empty value.
        extract_cgroup_from_bytes_into(&[0xff, 0xfe, b'\n'], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn cmdline_extraction_strips_nul_padding_and_caps_length() {
        let mut out = String::new();
        extract_cmdline_from_bytes_into(b"\0\0/usr/bin/sober\0--flag\0\0", &mut out);
        assert_eq!(out, "/usr/bin/sober --flag");
        // Empty input yields an empty string, not a panic.
        extract_cmdline_from_bytes_into(b"", &mut out);
        assert!(out.is_empty());
        // Over-long command lines are truncated to the first 256 bytes and the
        // truncated tail is still valid UTF-8 text.
        let long = vec![b'a'; 400];
        extract_cmdline_from_bytes_into(&long, &mut out);
        assert_eq!(out.len(), 256);
        // Non-UTF-8 bytes fall back to a byte-wise conversion instead of failing.
        extract_cmdline_from_bytes_into(&[b'x', 0xff, b'y'], &mut out);
        assert!(out.starts_with('x') && out.ends_with('y'));
    }

    #[test]
    fn stat_parser_rejects_malformed_lines() {
        assert_eq!(parse_proc_stat(""), None);
        assert_eq!(parse_proc_stat("1234 no-comm-here S 1 2"), None);
        // A comm with a closing paren is still split on the LAST paren.
        let line = "9 (odd ) name) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 0 0 987 1 1";
        let parsed = parse_proc_stat(line).expect("valid stat line");
        assert_eq!(parsed.0, 'R');
        assert_eq!(parsed.1, 1);
        assert_eq!(parsed.6, 987);
    }

    #[test]
    fn scratch_reuses_proc_path_buffer() {
        let mut scratch = ProcfsScratch::default();
        scratch.set_proc_path(1234, "smaps_rollup");
        assert_eq!(scratch.path, "/proc/1234/smaps_rollup");
        let capacity = scratch.path.capacity();
        scratch.set_proc_path(42, "exe");
        assert_eq!(scratch.path, "/proc/42/exe");
        assert_eq!(scratch.path.capacity(), capacity);
    }
}
