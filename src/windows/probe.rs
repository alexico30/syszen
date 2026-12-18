use super::ffi::*;
use std::collections::HashSet;
use std::io;
use std::ptr;

#[derive(Debug, Clone, Default)]
pub struct WinMemInfo {
    pub memory_load_pct: u32,
    pub total_phys_bytes: u64,
    pub avail_phys_bytes: u64,
    pub total_page_bytes: u64,
    pub avail_page_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct WinProc {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub exe_path: String,
    pub working_set_kb: u64,
    pub private_kb: u64,
    pub cpu_100ns: u64,
    pub creation_100ns: u64,
    pub session_id: u32,
    pub visible_window: bool,
    pub is_foreground: bool,
    pub threads: u32,
    pub priority_class: u32,
}

#[derive(Debug, Clone, Default)]
pub struct WinSystemMetrics {
    pub mem: WinMemInfo,
    pub cpu_count: u32,
    pub cpu_times: (u64, u64, u64), // idle, kernel, user (100ns)
    pub power_scheme_name: String,
    pub power_scheme_guid: Option<GUID>,
    pub has_battery: bool,
    pub on_battery: bool,
    pub battery_pct: Option<u8>,
    pub elevated: bool,
    pub foreground_pid: u32,
}

pub fn read_mem_info() -> io::Result<WinMemInfo> {
    let mut ms = MEMORYSTATUSEX::default();
    let ok = unsafe { GlobalMemoryStatusEx(&mut ms) };
    if ok == 0 {
        return Err(last_os_error());
    }
    Ok(WinMemInfo {
        memory_load_pct: ms.dwMemoryLoad,
        total_phys_bytes: ms.ullTotalPhys,
        avail_phys_bytes: ms.ullAvailPhys,
        total_page_bytes: ms.ullTotalPageFile,
        avail_page_bytes: ms.ullAvailPageFile,
    })
}

pub fn read_system_times() -> io::Result<(u64, u64, u64)> {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok == 0 {
        return Err(last_os_error());
    }
    Ok((idle.as_u64(), kernel.as_u64(), user.as_u64()))
}

pub fn compute_cpu_pct(prev: (u64, u64, u64), cur: (u64, u64, u64)) -> f64 {
    let idle = cur.0.saturating_sub(prev.0);
    // Note: kernel includes idle time on Windows
    let kernel = cur.1.saturating_sub(prev.1);
    let user = cur.2.saturating_sub(prev.2);
    let total = kernel.saturating_add(user);
    if total == 0 {
        return 0.0;
    }
    let busy = total.saturating_sub(idle);
    (busy as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
}

pub fn active_power_scheme() -> Option<GUID> {
    let mut ptr_guid: *mut GUID = ptr::null_mut();
    let rc = unsafe { PowerGetActiveScheme(ptr::null_mut(), &mut ptr_guid) };
    if rc != 0 || ptr_guid.is_null() {
        return None;
    }
    let guid = unsafe { *ptr_guid };
    unsafe { LocalFree(ptr_guid as *mut _) };
    Some(guid)
}

fn assign_str(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

pub fn scheme_label(g: &GUID) -> String {
    let mut label = String::new();
    scheme_label_into(g, &mut label);
    label
}

pub fn scheme_label_into(g: &GUID, dst: &mut String) {
    if *g == GUID_BALANCED {
        assign_str(dst, "Balanced");
    } else if *g == GUID_HIGH_PERFORMANCE {
        assign_str(dst, "High performance");
    } else if *g == GUID_ULTIMATE_PERFORMANCE {
        assign_str(dst, "Ultimate Performance");
    } else {
        use std::fmt::Write as _;
        dst.clear();
        let _ = write!(
            dst,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            g.Data1,
            g.Data2,
            g.Data3,
            g.Data4[0],
            g.Data4[1],
            g.Data4[2],
            g.Data4[3],
            g.Data4[4],
            g.Data4[5],
            g.Data4[6],
            g.Data4[7]
        );
    }
}

pub fn is_elevated() -> bool {
    static ELEVATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ELEVATED.get_or_init(is_elevated_uncached)
}

fn is_elevated_uncached() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return false;
    }
    let Some(tok) = OwnedHandle::from_raw(token) else {
        return false;
    };
    let mut elev = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            tok.as_raw(),
            TOKEN_ELEVATION_CLASS,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            core::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok != 0 && elev.TokenIsElevated != 0
}

unsafe extern "system" fn enum_window_cb(hwnd: HWND, lparam: isize) -> BOOL {
    if IsWindowVisible(hwnd) != 0 {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid > 0 {
            let set = &mut *(lparam as *mut HashSet<u32>);
            set.insert(pid);
        }
    }
    1
}

pub fn foreground_pid() -> u32 {
    let mut fg_pid = 0u32;
    let fg = unsafe { GetForegroundWindow() };
    if !fg.is_null() {
        unsafe { GetWindowThreadProcessId(fg, &mut fg_pid) };
    }
    fg_pid
}

pub fn visible_window_pids_into(visible: &mut HashSet<u32>) -> u32 {
    visible.clear();
    let fg_pid = foreground_pid();
    let ptr = (visible as *mut HashSet<u32>) as isize;
    unsafe { EnumWindows(Some(enum_window_cb), ptr) };
    fg_pid
}

pub fn visible_window_pids() -> (u32, HashSet<u32>) {
    let mut visible = HashSet::with_capacity(64);
    let fg_pid = visible_window_pids_into(&mut visible);
    (fg_pid, visible)
}

pub fn collect_metrics() -> WinSystemMetrics {
    let mut metrics = WinSystemMetrics::default();
    collect_metrics_into(&mut metrics, foreground_pid());
    metrics
}

pub fn collect_metrics_into(metrics: &mut WinSystemMetrics, foreground_pid: u32) {
    let mut sys_info = SYSTEM_INFO::default();
    unsafe { GetNativeSystemInfo(&mut sys_info) };
    let mem = read_mem_info().unwrap_or_default();
    let cpu_times = read_system_times().unwrap_or((0, 0, 0));
    let power_scheme_guid = active_power_scheme();
    let mut sps = SYSTEM_POWER_STATUS::default();
    let (has_battery, on_battery, battery_pct) = if unsafe { GetSystemPowerStatus(&mut sps) } != 0 {
        let has = (sps.BatteryFlag & 128) == 0 && sps.BatteryFlag != 255;
        let on_bat = has && sps.ACLineStatus == 0;
        let pct = if sps.BatteryLifePercent <= 100 {
            Some(sps.BatteryLifePercent)
        } else {
            None
        };
        (has, on_bat, pct)
    } else {
        (false, false, None)
    };
    metrics.mem = mem;
    metrics.cpu_count = sys_info.dwNumberOfProcessors.max(1);
    metrics.cpu_times = cpu_times;
    match power_scheme_guid.as_ref() {
        Some(guid) => scheme_label_into(guid, &mut metrics.power_scheme_name),
        None => assign_str(&mut metrics.power_scheme_name, "unknown"),
    }
    metrics.power_scheme_guid = power_scheme_guid;
    metrics.has_battery = has_battery;
    metrics.on_battery = on_battery;
    metrics.battery_pct = battery_pct;
    metrics.elevated = is_elevated();
    metrics.foreground_pid = foreground_pid;
}

pub fn collect_procs() -> Vec<WinProc> {
    let mut procs = Vec::with_capacity(256);
    let mut visible = HashSet::with_capacity(64);
    let fg_pid = visible_window_pids_into(&mut visible);
    let count = collect_procs_into(&mut procs, &visible, fg_pid);
    procs.truncate(count);
    procs
}

pub fn collect_procs_into(procs: &mut Vec<WinProc>, visible: &HashSet<u32>, fg_pid: u32) -> usize {
    let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let Some(snap) = OwnedHandle::from_raw(snap_raw) else {
        return 0;
    };
    let mut entry = PROCESSENTRY32W::default();
    if unsafe { Process32FirstW(snap.as_raw(), &mut entry) } == 0 {
        return 0;
    }
    let mut count = 0usize;
    loop {
        let pid = entry.th32ProcessID;
        if pid > 0 {
            if count == procs.len() {
                procs.push(WinProc::default());
            }
            let proc_item = &mut procs[count];
            proc_item.pid = pid;
            proc_item.parent_pid = entry.th32ParentProcessID;
            utf16_slice_to_string_into(&entry.szExeFile, &mut proc_item.name);
            proc_item.exe_path.clear();
            proc_item.working_set_kb = 0;
            proc_item.private_kb = 0;
            proc_item.cpu_100ns = 0;
            proc_item.creation_100ns = 0;
            proc_item.session_id = 0;
            proc_item.visible_window = visible.contains(&pid);
            proc_item.is_foreground = pid == fg_pid;
            proc_item.threads = entry.cntThreads;
            proc_item.priority_class = 0;
            unsafe {
                let mut sid = 0u32;
                if ProcessIdToSessionId(pid, &mut sid) != 0 {
                    proc_item.session_id = sid;
                }
            }
            let h_raw =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
            let h_opt = OwnedHandle::from_raw(h_raw).or_else(|| {
                OwnedHandle::from_raw(unsafe {
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
                })
            });
            if let Some(h) = h_opt {
                let mut buf = [0u16; 512];
                let mut len = buf.len() as u32;
                if unsafe { QueryFullProcessImageNameW(h.as_raw(), 0, buf.as_mut_ptr(), &mut len) }
                    != 0
                {
                    utf16_slice_to_string_into(&buf[..len as usize], &mut proc_item.exe_path);
                }
                let mut memc = PROCESS_MEMORY_COUNTERS_EX {
                    cb: core::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                    ..Default::default()
                };
                if unsafe { GetProcessMemoryInfo(h.as_raw(), &mut memc, memc.cb) } != 0 {
                    proc_item.working_set_kb = (memc.WorkingSetSize / 1024) as u64;
                    proc_item.private_kb = (memc.PrivateUsage / 1024) as u64;
                }
                let mut create = FILETIME::default();
                let mut exit = FILETIME::default();
                let mut kern = FILETIME::default();
                let mut user = FILETIME::default();
                if unsafe {
                    GetProcessTimes(h.as_raw(), &mut create, &mut exit, &mut kern, &mut user)
                } != 0
                {
                    proc_item.creation_100ns = create.as_u64();
                    proc_item.cpu_100ns = kern.as_u64().saturating_add(user.as_u64());
                }
                proc_item.priority_class = unsafe { GetPriorityClass(h.as_raw()) };
            }
            count += 1;
        }
        if unsafe { Process32NextW(snap.as_raw(), &mut entry) } == 0 {
            break;
        }
    }
    propagate_active_descendants(&mut procs[..count]);
    count
}

fn eq_lower_ascii(value: &str, lower: &str) -> bool {
    value.len() == lower.len()
        && value
            .bytes()
            .zip(lower.bytes())
            .all(|(value_byte, lower_byte)| value_byte.to_ascii_lowercase() == lower_byte)
}

fn contains_lower_ascii(value: &str, lower: &str) -> bool {
    if lower.is_empty() {
        return true;
    }
    if lower.len() > value.len() {
        return false;
    }
    value.as_bytes().windows(lower.len()).any(|window| {
        window
            .iter()
            .zip(lower.bytes())
            .all(|(value_byte, lower_byte)| value_byte.to_ascii_lowercase() == lower_byte)
    })
}

fn ends_lower_ascii(value: &str, lower: &str) -> bool {
    value.len() >= lower.len()
        && value.as_bytes()[value.len() - lower.len()..]
            .iter()
            .zip(lower.bytes())
            .all(|(value_byte, lower_byte)| value_byte.to_ascii_lowercase() == lower_byte)
}

macro_rules! matches_lower_ascii {
    ($value:expr, $($expected:literal)|+) => {
        [$($expected),+]
            .iter()
            .any(|expected| eq_lower_ascii($value, expected))
    };
}

fn is_shell_launcher_name(name: &str) -> bool {
    matches_lower_ascii!(
        name,
        "explorer.exe"
            | "svchost.exe"
            | "services.exe"
            | "sihost.exe"
            | "taskmgr.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "conhost.exe"
            | "windowsterminal.exe"
            | "runtimebroker.exe"
            | "applicationframehost.exe"
    )
}

fn is_multiprocess_browser_name(name: &str) -> bool {
    matches_lower_ascii!(
        name,
        "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "opera_gx.exe"
            | "vivaldi.exe"
            | "zen.exe"
            | "librewolf.exe"
            | "waterfox.exe"
    )
}

/// Propagates foreground/visible window state from non-shell parent apps to their
/// helper/renderer/audio child processes, and across same-binary processes of an
/// active multi-process browser in the same session so GPU/audio tabs are not throttled.
pub fn propagate_active_descendants(procs: &mut [WinProc]) {
    if procs.is_empty() {
        return;
    }
    #[derive(Clone, Copy)]
    struct AsciiKey<'a>(&'a str);
    impl PartialEq for AsciiKey<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.0.eq_ignore_ascii_case(other.0)
        }
    }
    impl Eq for AsciiKey<'_> {}
    impl std::hash::Hash for AsciiKey<'_> {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            state.write_usize(self.0.len());
            for byte in self.0.bytes() {
                state.write_u8(byte.to_ascii_lowercase());
            }
        }
    }
    let mut browser_keys: Vec<(usize, u32, &str)> = Vec::new();
    for (idx, p) in procs.iter().enumerate() {
        if is_multiprocess_browser_name(&p.name) {
            browser_keys.push((
                idx,
                p.session_id,
                if p.exe_path.is_empty() {
                    p.name.as_str()
                } else {
                    p.exe_path.as_str()
                },
            ));
        }
    }
    let mut fg_exes: HashSet<(u32, AsciiKey<'_>)> =
        HashSet::with_capacity(browser_keys.len().min(16));
    let mut vis_exes: HashSet<(u32, AsciiKey<'_>)> =
        HashSet::with_capacity(browser_keys.len().min(16));
    for (idx, session_id, exe) in &browser_keys {
        let p = &procs[*idx];
        if p.is_foreground {
            fg_exes.insert((*session_id, AsciiKey(exe)));
        }
        if p.visible_window {
            vis_exes.insert((*session_id, AsciiKey(exe)));
        }
    }
    let mut browser_flags: Vec<(usize, bool, bool)> = Vec::with_capacity(browser_keys.len());
    for (idx, session_id, exe) in &browser_keys {
        browser_flags.push((
            *idx,
            fg_exes.contains(&(*session_id, AsciiKey(exe))),
            vis_exes.contains(&(*session_id, AsciiKey(exe))),
        ));
    }
    for (idx, foreground, visible) in browser_flags {
        if foreground {
            procs[idx].is_foreground = true;
        }
        if visible {
            procs[idx].visible_window = true;
        }
    }

    let mut fg_parents: HashSet<u32> = HashSet::with_capacity(procs.len().min(64));
    let mut vis_parents: HashSet<u32> = HashSet::with_capacity(procs.len().min(64));
    let max_hops = procs.len().min(6);
    for _ in 0..max_hops {
        fg_parents.clear();
        vis_parents.clear();
        for p in procs.iter() {
            if !(p.is_foreground || p.visible_window) || is_shell_launcher_name(&p.name) {
                continue;
            }
            if p.is_foreground {
                fg_parents.insert(p.pid);
            }
            if p.visible_window {
                vis_parents.insert(p.pid);
            }
        }
        let mut changed = false;
        for p in procs.iter_mut() {
            if !p.is_foreground && fg_parents.contains(&p.parent_pid) {
                p.is_foreground = true;
                changed = true;
            }
            if !p.visible_window && vis_parents.contains(&p.parent_pid) {
                p.visible_window = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

pub fn is_protected_process(p: &WinProc, self_pid: u32) -> bool {
    is_protected_process_cfg(p, self_pid, &[])
}

pub fn is_protected_process_cfg(p: &WinProc, self_pid: u32, extra: &[String]) -> bool {
    if p.pid <= 4 || p.pid == self_pid || p.session_id == 0 || p.is_foreground || p.visible_window {
        return true;
    }
    if extra.iter().any(|w| {
        !w.is_empty() && (contains_lower_ascii(&p.name, w) || contains_lower_ascii(&p.exe_path, w))
    }) {
        return true;
    }
    matches_lower_ascii!(
        &p.name,
        "system"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "dwm.exe"
            | "audiodg.exe"
            | "fontdrvhost.exe"
            | "msmpeng.exe"
            | "nissrv.exe"
            | "securityhealthservice.exe"
            | "explorer.exe"
            | "sihost.exe"
            | "taskmgr.exe"
            | "syszen.exe"
            | "discord.exe"
            | "spotify.exe"
            | "tidal.exe"
            | "applemusic.exe"
            | "vlc.exe"
            | "mpv.exe"
            | "foobar2000.exe"
            | "musicbee.exe"
            | "telegram.exe"
            | "whatsapp.exe"
            | "signal.exe"
            | "slack.exe"
            | "teams.exe"
            | "ms-teams.exe"
            | "zoom.exe"
            | "ts3client_win64.exe"
            | "teamspeak.exe"
            | "mumble.exe"
            | "obs64.exe"
            | "obs32.exe"
            | "voicemeeter.exe"
            | "voicemeeterpro.exe"
            | "voicemeeter8.exe"
            | "voicemeeter8x64.exe"
            | "easyanticheat.exe"
            | "easyanticheat_eos.exe"
            | "beservice.exe"
            | "vgc.exe"
            | "vgtray.exe"
    )
}

pub fn is_indexer_process(p: &WinProc) -> bool {
    matches_lower_ascii!(
        &p.name,
        "searchindexer.exe"
            | "searchprotocolhost.exe"
            | "searchfilterhost.exe"
            | "tiworker.exe"
            | "trustedinstaller.exe"
            | "compattelrunner.exe"
            | "mousocoreworker.exe"
            | "onedrive.exe"
            | "googledrivefs.exe"
            | "drivefs.exe"
            | "dropbox.exe"
            | "boxdrive.exe"
            | "pcloud.exe"
            | "mega.exe"
            | "megasync.exe"
            | "syncthing.exe"
            | "resilio sync.exe"
            | "nextcloud.exe"
            | "owncloud.exe"
            | "seafile.exe"
            | "insync.exe"
            | "tresorit.exe"
            | "rclone.exe"
            | "restic.exe"
            | "borg.exe"
            | "kopia.exe"
            | "duplicati.exe"
            | "backblaze.exe"
            | "bzserv.exe"
            | "crashplan.exe"
            | "carbonite.exe"
            | "idrive.exe"
            | "acronis.exe"
            | "veeam.exe"
            | "qbittorrent.exe"
            | "transmission-qt.exe"
            | "transmission-daemon.exe"
            | "aria2c.exe"
            | "yt-dlp.exe"
            | "youtube-dl.exe"
            | "usoclient.exe"
            | "dismhost.exe"
            | "mpsigstub.exe"
            | "setuphost.exe"
            | "windows10upgraderapp.exe"
    )
}

pub fn is_deferrable_process_cfg(p: &WinProc, extra: &[String]) -> bool {
    if is_indexer_process(p) {
        return true;
    }
    extra.iter().any(|w| {
        !w.is_empty() && (contains_lower_ascii(&p.name, w) || contains_lower_ascii(&p.exe_path, w))
    })
}

pub fn is_game_process(p: &WinProc) -> bool {
    is_game_process_cfg(p, &[])
}

pub fn is_game_process_cfg(p: &WinProc, whitelist: &[String]) -> bool {
    if p.session_id == 0 || is_protected_only_name(&p.name) {
        return false;
    }
    if whitelist.iter().any(|w| {
        !w.is_empty() && (eq_lower_ascii(&p.name, w) || contains_lower_ascii(&p.exe_path, w))
    }) {
        return true;
    }
    if matches_lower_ascii!(
        &p.name,
        "steam.exe"
            | "steamwebhelper.exe"
            | "epicgameslauncher.exe"
            | "epicwebhelper.exe"
            | "battle.net.exe"
            | "discord.exe"
            | "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
    ) {
        return false;
    }
    contains_lower_ascii(&p.exe_path, r"\steamapps\common\")
        || contains_lower_ascii(&p.exe_path, r"\epic games\")
        || ends_lower_ascii(&p.name, "-win64-shipping.exe")
        || eq_lower_ascii(&p.name, "robloxplayerbeta.exe")
}

fn is_protected_only_name(name: &str) -> bool {
    matches_lower_ascii!(
        name,
        "system" | "svchost.exe" | "dwm.exe" | "audiodg.exe" | "explorer.exe"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(pid: u32, ppid: u32, name: &str, fg: bool, vis: bool) -> WinProc {
        WinProc {
            pid,
            parent_pid: ppid,
            name: name.to_string(),
            exe_path: format!(r"C:\Apps\{name}"),
            working_set_kb: 10_000,
            private_kb: 8_000,
            cpu_100ns: 0,
            creation_100ns: 1,
            session_id: 1,
            visible_window: vis,
            is_foreground: fg,
            threads: 4,
            priority_class: 0,
        }
    }

    #[test]
    fn browser_children_and_siblings_inherit_active_protection() {
        let mut procs = vec![
            mk_proc(100, 1, "explorer.exe", false, true),
            mk_proc(200, 100, "chrome.exe", true, true),
            mk_proc(201, 200, "chrome.exe", false, false),
            mk_proc(202, 1, "chrome.exe", false, false),
            mk_proc(300, 100, "background.exe", false, false),
        ];
        propagate_active_descendants(&mut procs);
        assert!(procs[1].is_foreground);
        assert!(procs[2].is_foreground && procs[2].visible_window);
        assert!(procs[3].is_foreground && procs[3].visible_window);
        // explorer.exe must not propagate visible_window to unrelated children.
        assert!(!procs[4].visible_window && !procs[4].is_foreground);
    }

    #[test]
    fn protected_whitelist_matches_substrings_and_media_apps() {
        let vlc = mk_proc(10, 1, "vlc.exe", false, false);
        assert!(is_protected_process_cfg(&vlc, 999, &[]));

        let custom = mk_proc(11, 1, "my-audio-daw.exe", false, false);
        assert!(is_protected_process_cfg(
            &custom,
            999,
            &["audio-daw".to_string()]
        ));
    }
}
