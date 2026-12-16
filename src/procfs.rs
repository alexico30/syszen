use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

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

pub fn parse_proc_stat(stat_text: &str) -> Option<(char, i32, u64, u64, u64, u32, u64)> {
    let rparen = stat_text.rfind(')')?;
    let after = stat_text.get(rparen + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    if fields.len() <= 19 {
        return None;
    }
    let state = fields[0].chars().next().unwrap_or('?');
    let ppid = fields[1].parse::<i32>().ok()?;
    let majflt = fields[9].parse::<u64>().unwrap_or(0);
    let utime = fields[11].parse::<u64>().unwrap_or(0);
    let stime = fields[12].parse::<u64>().unwrap_or(0);
    let num_threads = fields[17].parse::<u32>().unwrap_or(1);
    let starttime = fields[19].parse::<u64>().ok()?;
    Some((state, ppid, majflt, utime, stime, num_threads, starttime))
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
    let page_kb = 4u64;
    let Ok(rd) = fs::read_dir("/proc") else { return out; };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = s.parse::<i32>() else { continue; };
        if pid <= 1 {
            continue;
        }
        let Ok(meta) = fs::metadata(entry.path()) else { continue; };
        let uid = meta.uid();
        if let Some(target_uid) = filter_uid {
            if uid != target_uid {
                continue;
            }
        }
        let Ok(stat_raw) = fs::read_to_string(entry.path().join("stat")) else { continue; };
        let Some((state, ppid, majflt, utime, stime, num_threads, starttime)) =
            parse_proc_stat(&stat_raw)
        else {
            continue;
        };
        let comm = fs::read_to_string(entry.path().join("comm"))
            .map(|c| c.trim().to_string())
            .unwrap_or_default();
        let rss_kb = fs::read_to_string(entry.path().join("statm"))
            .ok()
            .and_then(|sm| sm.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
            .map(|pg| pg * page_kb)
            .unwrap_or(0);
        let cgroup = read_proc_cgroup(pid).unwrap_or_default();
        let cmdline = read_proc_cmdline(pid).unwrap_or_default();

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

pub fn enrich_proc(p: &mut ProcEntry) {
    if p.enriched {
        return;
    }
    let base = Path::new("/proc").join(p.pid.to_string());
    if let Ok(exe) = fs::read_link(base.join("exe")) {
        p.exe = exe.to_string_lossy().to_string();
    }
    if let Ok(smaps) = fs::read_to_string(base.join("smaps_rollup")) {
        for line in smaps.lines() {
            let mut it = line.split_whitespace();
            let Some(k) = it.next() else { continue; };
            let Some(v) = it.next().and_then(|x| x.parse::<u64>().ok()) else { continue; };
            match k {
                "Pss:" => p.pss_kb = v,
                "SwapPss:" => p.swap_pss_kb = v,
                _ => {}
            }
        }
    }
    if let Ok(io_raw) = fs::read_to_string(base.join("io")) {
        for line in io_raw.lines() {
            let Some((k, v)) = line.split_once(':') else { continue; };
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
    let Ok(rd) = fs::read_dir(format!("/proc/{pid}/task")) else { return tids; };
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
}
