#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use std::ffi::c_void;
use std::io;

pub type BOOL = i32;
pub type DWORD = u32;
pub type HANDLE = *mut c_void;
pub type HWND = *mut c_void;

pub const INVALID_HANDLE_VALUE: isize = -1;

pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x0000_1000;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0000_0400;
pub const PROCESS_VM_READ: u32 = 0x0000_0010;
pub const PROCESS_SET_INFORMATION: u32 = 0x0000_0200;
pub const PROCESS_SET_QUOTA: u32 = 0x0000_0100;

pub const IDLE_PRIORITY_CLASS: u32 = 0x0000_0040;
pub const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
pub const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
pub const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
pub const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
pub const REALTIME_PRIORITY_CLASS: u32 = 0x0000_0100;
pub const THREAD_PRIORITY_LOWEST: i32 = -2;
pub const THREAD_PRIORITY_NORMAL: i32 = 0;
pub const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;

pub const PROCESS_POWER_THROTTLING: i32 = 4;
pub const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
pub const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
pub const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;

pub const CREATE_WAITABLE_TIMER_HIGH_RESOLUTION: u32 = 0x0000_0002;
pub const TIMER_ALL_ACCESS: u32 = 0x001F_0003;
pub const INFINITE: u32 = 0xFFFF_FFFF;

pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_ELEVATION_CLASS: u32 = 20;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const EVENT_MODIFY_STATE: u32 = 0x0002;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_TIMEOUT: u32 = 258;

pub const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // -10
pub const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // -11
pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
pub const KEY_EVENT: u16 = 0x0001;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SYSTEM_POWER_STATUS {
    pub ACLineStatus: u8,
    pub BatteryFlag: u8,
    pub BatteryLifePercent: u8,
    pub SystemStatusFlag: u8,
    pub BatteryLifeTime: u32,
    pub BatteryFullLifeTime: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KEY_EVENT_RECORD {
    pub bKeyDown: BOOL,
    pub wRepeatCount: u16,
    pub wVirtualKeyCode: u16,
    pub wVirtualScanCode: u16,
    pub UnicodeChar: u16,
    pub dwControlKeyState: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union INPUT_EVENT_UNION {
    pub KeyEvent: KEY_EVENT_RECORD,
    pub _pad: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct INPUT_RECORD {
    pub EventType: u16,
    pub _pad: u16,
    pub Event: INPUT_EVENT_UNION,
}

const _: () = {
    assert!(core::mem::size_of::<SYSTEM_POWER_STATUS>() == 12);
    assert!(core::mem::size_of::<INPUT_RECORD>() == 20);
};

pub struct OwnedHandle(pub HANDLE);

impl OwnedHandle {
    pub fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle as isize == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 as isize != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILETIME {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

impl FILETIME {
    pub fn as_u64(self) -> u64 {
        (u64::from(self.dwHighDateTime) << 32) | u64::from(self.dwLowDateTime)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MEMORYSTATUSEX {
    pub dwLength: u32,
    pub dwMemoryLoad: u32,
    pub ullTotalPhys: u64,
    pub ullAvailPhys: u64,
    pub ullTotalPageFile: u64,
    pub ullAvailPageFile: u64,
    pub ullTotalVirtual: u64,
    pub ullAvailVirtual: u64,
    pub ullAvailExtendedVirtual: u64,
}

impl Default for MEMORYSTATUSEX {
    fn default() -> Self {
        Self {
            dwLength: core::mem::size_of::<Self>() as u32,
            dwMemoryLoad: 0,
            ullTotalPhys: 0,
            ullAvailPhys: 0,
            ullTotalPageFile: 0,
            ullAvailPageFile: 0,
            ullTotalVirtual: 0,
            ullAvailVirtual: 0,
            ullAvailExtendedVirtual: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PROCESS_MEMORY_COUNTERS_EX {
    pub cb: u32,
    pub PageFaultCount: u32,
    pub PeakWorkingSetSize: usize,
    pub WorkingSetSize: usize,
    pub QuotaPeakPagedPoolUsage: usize,
    pub QuotaPagedPoolUsage: usize,
    pub QuotaPeakNonPagedPoolUsage: usize,
    pub QuotaNonPagedPoolUsage: usize,
    pub PagefileUsage: usize,
    pub PeakPagefileUsage: usize,
    pub PrivateUsage: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROCESSENTRY32W {
    pub dwSize: u32,
    pub cntUsage: u32,
    pub th32ProcessID: u32,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: u32,
    pub cntThreads: u32,
    pub th32ParentProcessID: u32,
    pub pcPriClassBase: i32,
    pub dwFlags: u32,
    pub szExeFile: [u16; 260],
}

impl Default for PROCESSENTRY32W {
    fn default() -> Self {
        Self {
            dwSize: core::mem::size_of::<Self>() as u32,
            cntUsage: 0,
            th32ProcessID: 0,
            th32DefaultHeapID: 0,
            th32ModuleID: 0,
            cntThreads: 0,
            th32ParentProcessID: 0,
            pcPriClassBase: 0,
            dwFlags: 0,
            szExeFile: [0; 260],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SYSTEM_INFO {
    pub wProcessorArchitecture: u16,
    pub wReserved: u16,
    pub dwPageSize: u32,
    pub lpMinimumApplicationAddress: *mut c_void,
    pub lpMaximumApplicationAddress: *mut c_void,
    pub dwActiveProcessorMask: usize,
    pub dwNumberOfProcessors: u32,
    pub dwProcessorType: u32,
    pub dwAllocationGranularity: u32,
    pub wProcessorLevel: u16,
    pub wProcessorRevision: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct PROCESS_POWER_THROTTLING_STATE {
    pub Version: u32,
    pub ControlMask: u32,
    pub StateMask: u32,
}

const _: () = assert!(core::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() == 12);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GUID {
    pub Data1: u32,
    pub Data2: u16,
    pub Data3: u16,
    pub Data4: [u8; 8],
}

impl GUID {
    pub fn format_hyphenated(&self) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.Data1,
            self.Data2,
            self.Data3,
            self.Data4[0],
            self.Data4[1],
            self.Data4[2],
            self.Data4[3],
            self.Data4[4],
            self.Data4[5],
            self.Data4[6],
            self.Data4[7]
        )
    }
}

pub const GUID_BALANCED: GUID = GUID {
    Data1: 0x381b_4222,
    Data2: 0xf694,
    Data3: 0x41f0,
    Data4: [0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e],
};

pub const GUID_HIGH_PERFORMANCE: GUID = GUID {
    Data1: 0x8c5e_7fda,
    Data2: 0xe8bf,
    Data3: 0x4a96,
    Data4: [0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c],
};

pub const GUID_ULTIMATE_PERFORMANCE: GUID = GUID {
    Data1: 0xe9a4_2b02,
    Data2: 0xd5df,
    Data3: 0x448d,
    Data4: [0xaa, 0x00, 0x03, 0xf1, 0x47, 0x49, 0xeb, 0x61],
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TOKEN_ELEVATION {
    pub TokenIsElevated: u32,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GlobalMemoryStatusEx(buffer: *mut MEMORYSTATUSEX) -> BOOL;
    pub fn GetSystemTimes(idle: *mut FILETIME, kernel: *mut FILETIME, user: *mut FILETIME) -> BOOL;
    pub fn GetNativeSystemInfo(info: *mut SYSTEM_INFO);
    pub fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> HANDLE;
    pub fn Process32FirstW(snapshot: HANDLE, entry: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(snapshot: HANDLE, entry: *mut PROCESSENTRY32W) -> BOOL;
    pub fn OpenProcess(access: u32, inherit_handle: BOOL, process_id: u32) -> HANDLE;
    pub fn CloseHandle(handle: HANDLE) -> BOOL;
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetCurrentThread() -> HANDLE;
    pub fn SetThreadPriority(thread: HANDLE, priority: i32) -> BOOL;
    pub fn SwitchToThread() -> BOOL;
    pub fn QueryFullProcessImageNameW(
        process: HANDLE,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> BOOL;
    pub fn GetProcessTimes(
        process: HANDLE,
        creation: *mut FILETIME,
        exit: *mut FILETIME,
        kernel: *mut FILETIME,
        user: *mut FILETIME,
    ) -> BOOL;
    pub fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> BOOL;
    pub fn SetPriorityClass(process: HANDLE, priority_class: u32) -> BOOL;
    pub fn GetPriorityClass(process: HANDLE) -> u32;
    pub fn SetProcessWorkingSetSizeEx(process: HANDLE, min: isize, max: isize, flags: u32) -> BOOL;
    pub fn SetProcessInformation(
        process: HANDLE,
        class: i32,
        info: *const c_void,
        size: u32,
    ) -> BOOL;
    pub fn GetProcessInformation(process: HANDLE, class: i32, info: *mut c_void, size: u32)
        -> BOOL;
    pub fn CreateWaitableTimerExW(
        attrs: *const c_void,
        name: *const u16,
        flags: u32,
        access: u32,
    ) -> HANDLE;
    pub fn SetWaitableTimer(
        timer: HANDLE,
        due_time: *const i64,
        period_ms: i32,
        completion: Option<unsafe extern "system" fn(*mut c_void, u32, u32)>,
        arg: *mut c_void,
        resume: BOOL,
    ) -> BOOL;
    pub fn WaitForSingleObject(handle: HANDLE, milliseconds: u32) -> u32;
    pub fn WaitForMultipleObjects(
        count: u32,
        handles: *const HANDLE,
        wait_all: BOOL,
        milliseconds: u32,
    ) -> u32;
    pub fn CreateEventW(
        attrs: *const c_void,
        manual_reset: BOOL,
        initial_state: BOOL,
        name: *const u16,
    ) -> HANDLE;
    pub fn SetEvent(event: HANDLE) -> BOOL;
    pub fn OpenEventW(access: u32, inherit: BOOL, name: *const u16) -> HANDLE;
    pub fn CreateMutexW(attrs: *const c_void, initial_owner: BOOL, name: *const u16) -> HANDLE;
    pub fn GetLastError() -> u32;
    pub fn QueryPerformanceCounter(count: *mut i64) -> BOOL;
    pub fn QueryPerformanceFrequency(frequency: *mut i64) -> BOOL;
    pub fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> BOOL>,
        add: BOOL,
    ) -> BOOL;
    pub fn GetTickCount64() -> u64;
    pub fn LocalFree(memory: *mut c_void) -> *mut c_void;
    pub fn GetSystemPowerStatus(status: *mut SYSTEM_POWER_STATUS) -> BOOL;
    pub fn GetStdHandle(std_handle: u32) -> HANDLE;
    pub fn GetConsoleMode(console: HANDLE, mode: *mut u32) -> BOOL;
    pub fn SetConsoleMode(console: HANDLE, mode: u32) -> BOOL;
    pub fn PeekConsoleInputW(
        console: HANDLE,
        buffer: *mut INPUT_RECORD,
        length: u32,
        read: *mut u32,
    ) -> BOOL;
    pub fn ReadConsoleInputW(
        console: HANDLE,
        buffer: *mut INPUT_RECORD,
        length: u32,
        read: *mut u32,
    ) -> BOOL;
}

#[link(name = "psapi")]
extern "system" {
    pub fn GetProcessMemoryInfo(
        process: HANDLE,
        counters: *mut PROCESS_MEMORY_COUNTERS_EX,
        cb: u32,
    ) -> BOOL;
    pub fn EmptyWorkingSet(process: HANDLE) -> BOOL;
}

#[link(name = "powrprof")]
extern "system" {
    pub fn PowerGetActiveScheme(
        user_root_power_key: *mut c_void,
        active_policy_guid: *mut *mut GUID,
    ) -> u32;
    pub fn PowerSetActiveScheme(user_root_power_key: *mut c_void, scheme_guid: *const GUID) -> u32;
}

#[link(name = "winmm")]
extern "system" {
    pub fn timeBeginPeriod(period_ms: u32) -> u32;
    pub fn timeEndPeriod(period_ms: u32) -> u32;
}

#[link(name = "user32")]
extern "system" {
    pub fn GetForegroundWindow() -> HWND;
    pub fn GetWindowThreadProcessId(window: HWND, process_id: *mut u32) -> u32;
    pub fn EnumWindows(
        callback: Option<unsafe extern "system" fn(HWND, isize) -> BOOL>,
        lparam: isize,
    ) -> BOOL;
    pub fn IsWindowVisible(window: HWND) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> BOOL;
    pub fn GetTokenInformation(
        token: HANDLE,
        class: u32,
        info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> BOOL;
}

pub fn last_os_error() -> io::Error {
    io::Error::last_os_error()
}

pub fn utf16_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn utf16_slice_to_string_into(buf: &[u16], dst: &mut String) {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    dst.clear();
    dst.reserve(end);
    for decoded in char::decode_utf16(buf[..end].iter().copied()) {
        dst.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}
