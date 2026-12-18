use std::fs::{self, File};
use std::io::Read;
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

type StatFields = (char, i32, u64, u64, u64, u32, u64, u64);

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
    for (idx, tok) in it.enumerate() {
        let f_idx = idx + 2;
        match f_idx {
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
    ))
}

pub fn parse_proc_stat(stat_text: &str) -> Option<(char, i32, u64, u64, u64, u32, u64)> {
    let (st, ppid, maj, ut, stime, thr, start, _) = parse_after_comm(stat_text)?;
    Some((st, ppid, maj, ut, stime, thr, start))
}

fn parse_proc_comm(stat_text: &str) -> String {
    let Some(lp) = stat_text.find('(') else {
        return String::new();
    };
    let Some(rp) = stat_text.rfind(')') else {
        return String::new();
    };
    if rp <= lp + 1 {
        return String::new();
    }
    stat_text[lp + 1..rp].trim().to_string()
}

fn read_small_file(path: &Path, buf: &mut Vec<u8>) -> bool {
    buf.clear();
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut limited = f.by_ref().take(8192);
    limited.read_to_end(buf).is_ok()
}

fn extract_cgroup_from_bytes(buf: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(buf) else {
        return String::new();
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return rest.trim().to_string();
        }
    }
    String::new()
}

fn extract_cmdline_from_bytes(buf: &[u8]) -> String {
    if buf.is_empty() {
        return String::new();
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
    let mut bytes = slice[start..end].to_vec();
    for b in &mut bytes {
        if *b == 0 {
            *b = b' ';
        }
    }
    if let Ok(s) = String::from_utf8(bytes) {
        return s;
    }
    let mut s = String::with_capacity(end - start);
    for &b in &slice[start..end] {
        s.push(if b == 0 { ' ' } else { b as char });
    }
    s
}

pub fn read_pid_starttime(pid: i32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat(&text).map(|v| v.6)
}

pub fn read_pid_uid(pid: i32) -> Option<u32> {
    fs::metadata(format!("/proc/{pid}")).ok().map(|m| m.uid())
}

pub fn collect_procs_light(filter_uid: Option<u32>) -> Vec<ProcEntry> {
    let mut out = Vec::with_capacity(256);
    let page_kb = (page_size_bytes() / 1024).max(1);
    let Ok(rd) = fs::read_dir("/proc") else {
        return out;
    };
    let mut dir_buf = PathBuf::with_capacity(64);
    let mut scratch = Vec::with_capacity(4096);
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
        let Some((state, ppid, majflt, utime, stime, num_threads, starttime, rss_pages)) =
            parse_after_comm(stat_raw)
        else {
            continue;
        };
        let comm = parse_proc_comm(stat_raw);
        let rss_kb = rss_pages.saturating_mul(page_kb);

        dir_buf.pop();
        dir_buf.push("cgroup");
        let cgroup = if read_small_file(&dir_buf, &mut scratch) {
            extract_cgroup_from_bytes(&scratch)
        } else {
            String::new()
        };

        dir_buf.pop();
        dir_buf.push("cmdline");
        let cmdline = if read_small_file(&dir_buf, &mut scratch) {
            extract_cmdline_from_bytes(&scratch)
        } else {
            String::new()
        };

        out.push(ProcEntry {
            pid,
            ppid,
            uid,
            starttime,
            comm,
            exe: String::new(),
            cmdline,
            cgroup,
            state,
            rss_kb,
            pss_kb: rss_kb,
            pss_anon_kb: rss_kb,
            pss_file_kb: 0,
            pss_shmem_kb: 0,
            swap_pss_kb: 0,
            read_bytes: 0,
            write_bytes: 0,
            utime_ticks: utime,
            stime_ticks: stime,
            ctxt_switches: 0,
            majflt,
            num_threads,
            oom_score_adj: 0,
            enriched: false,
        });
    }
    out
}

pub fn read_proc_cgroup(pid: i32) -> Option<String> {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

pub fn read_proc_cmdline(pid: i32) -> Option<String> {
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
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
pub fn read_proc_exe(p: &mut ProcEntry) -> bool {
    match fs::read_link(format!("/proc/{}/exe", p.pid)) {
        Ok(exe) => {
            p.exe = exe.to_string_lossy().to_string();
            true
        }
        Err(_) => false,
    }
}

/// Refresh only PSS attribution from smaps_rollup. Reading that file walks
/// the target's page tables, so callers on a periodic path should bound how
/// many processes they refresh at once.
pub fn read_proc_pss(p: &mut ProcEntry) -> bool {
    fs::read_to_string(format!("/proc/{}/smaps_rollup", p.pid))
        .is_ok_and(|smaps| apply_smaps_rollup(p, &smaps))
}

pub fn enrich_proc(p: &mut ProcEntry) {
    if p.enriched {
        return;
    }
    read_proc_exe(p);
    read_proc_pss(p);
    let base = Path::new("/proc").join(p.pid.to_string());
    if let Ok(io_raw) = fs::read_to_string(base.join("io")) {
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
    if let Ok(status_raw) = fs::read_to_string(base.join("status")) {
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
    if let Ok(oom) = fs::read_to_string(base.join("oom_score_adj")) {
        p.oom_score_adj = oom.trim().parse::<i32>().unwrap_or(0);
    }
    p.enriched = true;
}

pub fn list_tids(pid: i32) -> Vec<i32> {
    let mut tids = Vec::new();
    let Ok(rd) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return tids;
    };
    for entry in rd.flatten() {
        if let Ok(tid) = entry.file_name().to_string_lossy().parse::<i32>() {
            tids.push(tid);
        }
    }
    tids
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
}
