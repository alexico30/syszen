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

#[derive(Debug, Clone)]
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

pub fn scheme_label(g: &GUID) -> String {
    if *g == GUID_BALANCED {
        "Balanced".to_string()
    } else if *g == GUID_HIGH_PERFORMANCE {
        "High performance".to_string()
    } else if *g == GUID_ULTIMATE_PERFORMANCE {
        "Ultimate Performance".to_string()
    } else {
        g.format_hyphenated()
    }
}

pub fn is_elevated() -> bool {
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

pub fn visible_window_pids() -> (u32, HashSet<u32>) {
    let mut fg_pid = 0u32;
    let fg = unsafe { GetForegroundWindow() };
    if !fg.is_null() {
        unsafe { GetWindowThreadProcessId(fg, &mut fg_pid) };
    }
    let mut visible = HashSet::new();
    let ptr = (&mut visible as *mut HashSet<u32>) as isize;
    unsafe { EnumWindows(Some(enum_window_cb), ptr) };
    (fg_pid, visible)
}

pub fn collect_metrics() -> WinSystemMetrics {
    let mut sys_info = SYSTEM_INFO::default();
    unsafe { GetNativeSystemInfo(&mut sys_info) };
    let mem = read_mem_info().unwrap_or_default();
    let cpu_times = read_system_times().unwrap_or((0, 0, 0));
    let power_scheme_guid = active_power_scheme();
    let power_scheme_name = power_scheme_guid
        .as_ref()
        .map(scheme_label)
        .unwrap_or_else(|| "unknown".to_string());
    let (foreground_pid, _) = visible_window_pids();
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
    WinSystemMetrics {
        mem,
        cpu_count: sys_info.dwNumberOfProcessors.max(1),
        cpu_times,
        power_scheme_name,
        power_scheme_guid,
        has_battery,
        on_battery,
        battery_pct,
        elevated: is_elevated(),
        foreground_pid,
    }
}

pub fn collect_procs() -> Vec<WinProc> {
    let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let Some(snap) = OwnedHandle::from_raw(snap_raw) else {
        return Vec::new();
    };
    let (fg_pid, visible) = visible_window_pids();
    let mut entry = PROCESSENTRY32W::default();
    let mut procs = Vec::new();
    if unsafe { Process32FirstW(snap.as_raw(), &mut entry) } == 0 {
        return procs;
    }
    loop {
        let pid = entry.th32ProcessID;
        if pid > 0 {
            let name = utf16_slice_to_string(&entry.szExeFile);
            let mut proc_item = WinProc {
                pid,
                parent_pid: entry.th32ParentProcessID,
                name,
                exe_path: String::new(),
                working_set_kb: 0,
                private_kb: 0,
                cpu_100ns: 0,
                creation_100ns: 0,
                session_id: 0,
                visible_window: visible.contains(&pid),
                is_foreground: pid == fg_pid,
                threads: entry.cntThreads,
                priority_class: 0,
            };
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
                    proc_item.exe_path = utf16_slice_to_string(&buf[..len as usize]);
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
            procs.push(proc_item);
        }
        if unsafe { Process32NextW(snap.as_raw(), &mut entry) } == 0 {
            break;
        }
    }
    procs
}

pub fn is_protected_process(p: &WinProc, self_pid: u32) -> bool {
    is_protected_process_cfg(p, self_pid, &[])
}

pub fn is_protected_process_cfg(p: &WinProc, self_pid: u32, extra: &[String]) -> bool {
    let lower = p.name.to_ascii_lowercase();
    if extra.iter().any(|w| {
        w == &lower || (!w.is_empty() && p.exe_path.to_ascii_lowercase().contains(w.as_str()))
    }) {
        return true;
    }
    if p.pid <= 4 || p.pid == self_pid || p.session_id == 0 || p.is_foreground || p.visible_window {
        return true;
    }
    matches!(
        lower.as_str(),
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
            | "telegram.exe"
            | "slack.exe"
            | "teams.exe"
            | "ms-teams.exe"
            | "zoom.exe"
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
    let lower = p.name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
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
    let lower_name = p.name.to_ascii_lowercase();
    let lower_path = p.exe_path.to_ascii_lowercase();
    extra.iter().any(|w| {
        !w.is_empty()
            && (lower_name == *w
                || lower_name.contains(w.as_str())
                || lower_path.contains(w.as_str()))
    })
}

pub fn is_game_process(p: &WinProc) -> bool {
    is_game_process_cfg(p, &[])
}

pub fn is_game_process_cfg(p: &WinProc, whitelist: &[String]) -> bool {
    if p.session_id == 0 || is_protected_only_name(&p.name) {
        return false;
    }
    let lower_path = p.exe_path.to_ascii_lowercase();
    let lower_name = p.name.to_ascii_lowercase();
    if whitelist
        .iter()
        .any(|w| !w.is_empty() && (lower_name == *w || lower_path.contains(w.as_str())))
    {
        return true;
    }
    if matches!(
        lower_name.as_str(),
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
    lower_path.contains("\\steamapps\\common\\")
        || lower_path.contains("\\epic games\\")
        || lower_name.ends_with("-win64-shipping.exe")
        || matches!(lower_name.as_str(), "robloxplayerbeta.exe")
}

fn is_protected_only_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "system" | "svchost.exe" | "dwm.exe" | "audiodg.exe" | "explorer.exe"
    )
}
