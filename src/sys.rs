use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// This module is a hand-written syscall/ABI layer: raw `stat`/`statvfs`
// layouts, x86_64-only flag constants and hard-coded syscall numbers
// (getrandom = 318, openat2 = 437, pidfd_open = 434, process_madvise = 440).
// On any other architecture the code would compile and then read garbage,
// so refuse to build instead of failing silently at runtime.
#[cfg(not(target_arch = "x86_64"))]
compile_error!(
    "src/sys.rs implements the x86_64 Linux syscall ABI only; \
     add an explicit per-architecture layer before building syszen here"
);

pub const AT_FDCWD: i32 = -100;
pub const AT_EMPTY_PATH: i32 = 0x1000;
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_CREAT: i32 = 0x40;
pub const O_DIRECTORY: i32 = 0x10000;
pub const O_NOFOLLOW: i32 = 0x20000;
pub const O_NONBLOCK: i32 = 0x800;
pub const O_CLOEXEC: i32 = 0x80000;

pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLPRI: u32 = 0x002;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLL_CTL_ADD: i32 = 1;

pub const CLOCK_MONOTONIC: i32 = 1;
pub const TIMER_ABSTIME: i32 = 1;
pub const TFD_NONBLOCK: i32 = 0x800;
pub const TFD_CLOEXEC: i32 = 0x80000;
pub const SFD_NONBLOCK: i32 = 0x800;
pub const SFD_CLOEXEC: i32 = 0x80000;

pub const SIGINT: i32 = 2;
pub const SIGTERM: i32 = 15;
pub const SIGHUP: i32 = 1;
pub const SIGKILL: i32 = 9;
pub const SIG_BLOCK: i32 = 0;

pub const LOCK_EX: i32 = 2;
pub const LOCK_NB: i32 = 4;

pub const AF_UNIX: i32 = 1;
pub const SOCK_SEQPACKET: i32 = 5;
pub const SOCK_NONBLOCK: i32 = 0x800;
pub const SOCK_CLOEXEC: i32 = 0x80000;
pub const SOL_SOCKET: i32 = 1;
pub const SCM_RIGHTS: i32 = 1;
pub const SO_PEERCRED: i32 = 17;
pub const SO_RCVTIMEO: i32 = 20;
pub const SO_SNDTIMEO: i32 = 21;
pub const SO_TYPE: i32 = 3;
pub const SO_ACCEPTCONN: i32 = 30;
pub const MSG_NOSIGNAL: i32 = 0x4000;
pub const MSG_CMSG_CLOEXEC: i32 = 0x40000000;
pub const MSG_CTRUNC: i32 = 0x8;
pub const MSG_TRUNC: i32 = 0x20;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;

pub const MADV_COLD: i32 = 20;
pub const MADV_PAGEOUT: i32 = 21;

pub const IOPRIO_CLASS_BE: i32 = 2;
pub const IOPRIO_CLASS_IDLE: i32 = 3;
pub const IOPRIO_WHO_PROCESS: i32 = 1;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFLNK: u32 = 0o120000;

const SYS_IOPRIO_SET: i64 = 251;
const SYS_PIDFD_OPEN: i64 = 434;
const SYS_OPENAT2: i64 = 437;
const SYS_PROCESS_MADVISE: i64 = 440;
// getrandom(2) is a different number per architecture; the compile_error!
// guard above already limits this crate to x86_64, and this constant makes
// the dependency explicit instead of hiding it in a call site.
const SYS_GETRANDOM: i64 = 318;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;
pub const TCSANOW: i32 = 0;
pub const ICANON: u32 = 0o000002;
pub const ECHO: u32 = 0o000010;
pub const VTIME: usize = 5;
pub const VMIN: usize = 6;
pub const PR_SET_TIMERSLACK: i32 = 29;

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TimeSpec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ITimerSpec {
    pub it_interval: TimeSpec,
    pub it_value: TimeSpec,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SigSet {
    pub val: [u64; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SignalfdSiginfo {
    pub ssi_signo: u32,
    pub _pad: [u8; 124],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    pub iov_base: *mut core::ffi::c_void,
    pub iov_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

#[repr(C)]
pub struct MsgHdr {
    pub msg_name: *mut core::ffi::c_void,
    pub msg_namelen: u32,
    pub msg_iov: *mut IoVec,
    pub msg_iovlen: usize,
    pub msg_control: *mut core::ffi::c_void,
    pub msg_controllen: usize,
    pub msg_flags: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CMsgHdr {
    pub cmsg_len: usize,
    pub cmsg_level: i32,
    pub cmsg_type: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Termios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 32],
    pub c_ispeed: u32,
    pub c_ospeed: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatRaw {
    pub bytes: [u8; 144],
}

impl StatRaw {
    pub fn dev(&self) -> u64 {
        u64::from_ne_bytes(self.bytes[0..8].try_into().unwrap())
    }
    pub fn ino(&self) -> u64 {
        u64::from_ne_bytes(self.bytes[8..16].try_into().unwrap())
    }
    pub fn mode(&self) -> u32 {
        u32::from_ne_bytes(self.bytes[24..28].try_into().unwrap())
    }
    pub fn uid(&self) -> u32 {
        u32::from_ne_bytes(self.bytes[28..32].try_into().unwrap())
    }
    pub fn size(&self) -> i64 {
        i64::from_ne_bytes(self.bytes[48..56].try_into().unwrap())
    }
    pub fn mtime_sec(&self) -> i64 {
        i64::from_ne_bytes(self.bytes[88..96].try_into().unwrap())
    }
    pub fn mtime_nsec(&self) -> i64 {
        i64::from_ne_bytes(self.bytes[96..104].try_into().unwrap())
    }
    pub fn is_reg(&self) -> bool {
        (self.mode() & S_IFMT) == S_IFREG
    }
    pub fn is_dir(&self) -> bool {
        (self.mode() & S_IFMT) == S_IFDIR
    }
    pub fn is_lnk(&self) -> bool {
        (self.mode() & S_IFMT) == S_IFLNK
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatVfsRaw {
    pub words: [u64; 14],
}

impl StatVfsRaw {
    pub fn bsize(&self) -> u64 {
        self.words[0]
    }
    pub fn frsize(&self) -> u64 {
        self.words[1]
    }
    pub fn blocks(&self) -> u64 {
        self.words[2]
    }
    pub fn bavail(&self) -> u64 {
        self.words[4]
    }
}

const _: () = {
    assert!(core::mem::size_of::<EpollEvent>() == 12);
    assert!(core::mem::size_of::<SigSet>() == 128);
    assert!(core::mem::size_of::<SignalfdSiginfo>() == 128);
    assert!(core::mem::size_of::<UCred>() == 12);
    assert!(core::mem::size_of::<SockAddrUn>() == 110);
    assert!(core::mem::size_of::<MsgHdr>() == 56);
    assert!(core::mem::size_of::<CMsgHdr>() == 16);
    assert!(core::mem::size_of::<Termios>() == 60);
    assert!(core::mem::size_of::<StatRaw>() == 144);
    assert!(core::mem::size_of::<StatVfsRaw>() == 112);
};

extern "C" {
    fn open(path: *const i8, oflag: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn flock(fd: i32, operation: i32) -> i32;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    fn timerfd_create(clockid: i32, flags: i32) -> i32;
    fn timerfd_settime(
        fd: i32,
        flags: i32,
        new_value: *const ITimerSpec,
        old_value: *mut ITimerSpec,
    ) -> i32;
    fn sigemptyset(set: *mut SigSet) -> i32;
    fn sigaddset(set: *mut SigSet, signum: i32) -> i32;
    fn sigprocmask(how: i32, set: *const SigSet, oldset: *mut SigSet) -> i32;
    fn signalfd(fd: i32, mask: *const SigSet, flags: i32) -> i32;
    fn fstatat(dirfd: i32, pathname: *const i8, statbuf: *mut StatRaw, flags: i32) -> i32;
    fn unlinkat(dirfd: i32, pathname: *const i8, flags: i32) -> i32;
    fn statvfs(path: *const i8, buf: *mut StatVfsRaw) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockAddrUn, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept4(fd: i32, addr: *mut core::ffi::c_void, addrlen: *mut u32, flags: i32) -> i32;
    fn connect(fd: i32, addr: *const SockAddrUn, addrlen: u32) -> i32;
    fn sendmsg(fd: i32, msg: *const MsgHdr, flags: i32) -> isize;
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn getsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *mut core::ffi::c_void,
        optlen: *mut u32,
    ) -> i32;
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const core::ffi::c_void,
        optlen: u32,
    ) -> i32;
    fn getsockname(fd: i32, addr: *mut SockAddrUn, len: *mut u32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getpid() -> i32;
    fn clock_gettime(clk_id: i32, tp: *mut TimeSpec) -> i32;
    fn clock_nanosleep(clk_id: i32, flags: i32, req: *const TimeSpec, rem: *mut TimeSpec) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn isatty(fd: i32) -> i32;
    fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, pathname: *const i8, mask: u32) -> i32;
    fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn sysconf(name: i32) -> i64;
}

pub fn stdout_is_tty() -> bool {
    unsafe { isatty(1) == 1 }
}

pub fn use_color() -> bool {
    stdout_is_tty()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("CLICOLOR").as_deref() != Ok("0")
}

pub fn fadvise_willneed_path(path: &Path, max_bytes: u64) -> u64 {
    if max_bytes == 0 {
        return 0;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return 0;
    }
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(path)
    else {
        return 0;
    };
    let Ok(opened) = file.metadata() else {
        return 0;
    };
    if !opened.is_file()
        || opened.dev() != meta.dev()
        || opened.ino() != meta.ino()
        || opened.len() == 0
    {
        return 0;
    }
    let len = opened.len().min(max_bytes);
    let rc = unsafe { posix_fadvise(file.as_raw_fd(), 0, len as i64, 3) };
    if rc == 0 {
        len
    } else {
        0
    }
}

pub fn current_uid() -> u32 {
    unsafe { getuid() }
}

pub fn current_euid() -> u32 {
    unsafe { geteuid() }
}

pub fn current_pid() -> i32 {
    unsafe { getpid() }
}

pub fn clock_ticks_per_second() -> u64 {
    static TICKS: OnceLock<u64> = OnceLock::new();
    *TICKS.get_or_init(|| {
        // _SC_CLK_TCK on Linux/glibc and musl.
        let value = unsafe { sysconf(2) };
        if value > 0 {
            value as u64
        } else {
            100
        }
    })
}

pub fn page_size_bytes() -> u64 {
    static PAGE_SIZE: OnceLock<u64> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // _SC_PAGESIZE on Linux/glibc and musl.
        let value = unsafe { sysconf(30) };
        if value > 0 && (value as u64).is_power_of_two() {
            value as u64
        } else {
            4096
        }
    })
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_monotonic_ms() -> u64 {
    let mut ts = TimeSpec::default();
    if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) } == 0 {
        (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
    } else {
        0
    }
}

pub fn now_monotonic_ns() -> u64 {
    let mut ts = TimeSpec::default();
    if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) } == 0 {
        (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
    } else {
        0
    }
}

pub fn clock_nanosleep_abstime(target_ns: u64) -> io::Result<()> {
    let req = TimeSpec {
        tv_sec: (target_ns / 1_000_000_000) as i64,
        tv_nsec: (target_ns % 1_000_000_000) as i64,
    };
    loop {
        let rc =
            unsafe { clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &req, core::ptr::null_mut()) };
        if rc == 0 {
            return Ok(());
        }
        if rc == 4 {
            // EINTR
            continue;
        }
        return Err(io::Error::from_raw_os_error(rc));
    }
}

pub fn set_timerslack_ns(ns: usize) -> io::Result<()> {
    let rc = unsafe { prctl(PR_SET_TIMERSLACK, ns, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn disk_free_bytes(path: &str) -> io::Result<(u64, u64)> {
    let cpath = CString::new(path).map_err(|_| io::Error::from_raw_os_error(22))?;
    let mut sv = StatVfsRaw { words: [0; 14] };
    let rc = unsafe { statvfs(cpath.as_ptr(), &mut sv) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let bsize = if sv.frsize() != 0 {
        sv.frsize()
    } else {
        sv.bsize()
    };
    Ok((sv.blocks() * bsize, sv.bavail() * bsize))
}

pub fn open_raw_fd(path: &str, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let cpath = CString::new(path).map_err(|_| io::Error::from_raw_os_error(22))?;
    let fd = unsafe { open(cpath.as_ptr(), flags, mode) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

pub fn open_psi_trigger(path: &str, trigger: &str) -> io::Result<OwnedFd> {
    let fd = open_raw_fd(path, O_RDWR | O_NONBLOCK | O_CLOEXEC, 0)?;
    let mut payload = Vec::with_capacity(trigger.len() + 1);
    payload.extend_from_slice(trigger.as_bytes());
    payload.push(0);
    let n = unsafe { write(fd.as_raw_fd(), payload.as_ptr().cast(), payload.len()) };
    if n < 0 || (n as usize) != payload.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub fn openat2_beneath(dirfd: RawFd, name: &str, flags: i32) -> io::Result<OwnedFd> {
    let cname = CString::new(name).map_err(|_| io::Error::from_raw_os_error(22))?;
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    let rc = unsafe {
        syscall(
            SYS_OPENAT2,
            dirfd as i64,
            cname.as_ptr(),
            &how as *const OpenHow,
            core::mem::size_of::<OpenHow>(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(rc as i32) })
    }
}

pub fn fstatat_nofollow(dirfd: RawFd, name: &str) -> io::Result<StatRaw> {
    let cname = CString::new(name).map_err(|_| io::Error::from_raw_os_error(22))?;
    let mut st = StatRaw { bytes: [0; 144] };
    let rc = unsafe { fstatat(dirfd, cname.as_ptr(), &mut st, AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        Ok(st)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn unlinkat_name(dirfd: RawFd, name: &str, flags: i32) -> io::Result<()> {
    let cname = CString::new(name).map_err(|_| io::Error::from_raw_os_error(22))?;
    let rc = unsafe { unlinkat(dirfd, cname.as_ptr(), flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn pidfd_open(pid: i32) -> io::Result<OwnedFd> {
    let rc = unsafe { syscall(SYS_PIDFD_OPEN, pid as i64, 0i64) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(rc as i32) })
    }
}

pub fn process_madvise_slices(
    pidfd: RawFd,
    slices: &[(usize, usize)],
    advice: i32,
) -> io::Result<usize> {
    if slices.is_empty() {
        return Ok(0);
    }
    let mut iovs: Vec<IoVec> = slices
        .iter()
        .map(|&(addr, len)| IoVec {
            iov_base: addr as *mut core::ffi::c_void,
            iov_len: len,
        })
        .collect();
    let rc = unsafe {
        syscall(
            SYS_PROCESS_MADVISE,
            pidfd as i64,
            iovs.as_mut_ptr(),
            iovs.len(),
            advice as i64,
            0u64,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

/// Fills `buf` with kernel random bytes via getrandom(2).
pub fn getrandom_fill(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let rc = unsafe {
            syscall(
                SYS_GETRANDOM,
                buf[filled..].as_mut_ptr(),
                buf.len() - filled,
                0u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        filled += rc as usize;
    }
    Ok(())
}

pub fn ioprio_set_tid(tid: i32, idle: bool) -> io::Result<()> {
    let cls = if idle {
        IOPRIO_CLASS_IDLE
    } else {
        IOPRIO_CLASS_BE
    };
    let data = if idle { 0 } else { 7 };
    let ioprio = (cls << 13) | data;
    let rc = unsafe {
        syscall(
            SYS_IOPRIO_SET,
            IOPRIO_WHO_PROCESS as i64,
            tid as i64,
            ioprio as i64,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn acquire_flock(path: &Path) -> io::Result<OwnedFd> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let s = path
        .to_str()
        .ok_or_else(|| io::Error::from_raw_os_error(22))?;
    // The fallback lock lives in a world-writable directory, so the open
    // must not follow a planted symlink and the resulting inode must be a
    // regular file of the calling user. Otherwise another local account
    // could redirect the lock (and the pid we write into it) elsewhere.
    let fd = open_raw_fd(s, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)?;
    let mut st = StatRaw { bytes: [0; 144] };
    let rc = unsafe { fstatat(fd.as_raw_fd(), c"".as_ptr(), &mut st, AT_EMPTY_PATH) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if !st.is_reg() || st.uid() != current_uid() {
        return Err(io::Error::from_raw_os_error(1));
    }
    let rc = unsafe { flock(fd.as_raw_fd(), LOCK_EX | LOCK_NB) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let pid_line = format!("{}\n", current_pid());
    let _ = unsafe { write(fd.as_raw_fd(), pid_line.as_ptr().cast(), pid_line.len()) };
    Ok(fd)
}

pub fn is_flock_held(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    let Ok(fd) = open_raw_fd(s, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0) else {
        return false;
    };
    let rc = unsafe { flock(fd.as_raw_fd(), LOCK_EX | LOCK_NB) };
    if rc == 0 {
        false
    } else {
        io::Error::last_os_error().raw_os_error() == Some(11) // EWOULDBLOCK/EAGAIN
    }
}

pub fn sd_notify(msg: &str) {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if sock_path.is_empty() {
        return;
    }
    if let Some(abstract_name) = sock_path.strip_prefix('@') {
        let mut sun = SockAddrUn {
            sun_family: AF_UNIX as u16,
            sun_path: [0; 108],
        };
        let bytes = abstract_name.as_bytes();
        if bytes.len() + 1 > sun.sun_path.len() {
            return;
        }
        sun.sun_path[0] = 0;
        sun.sun_path[1..1 + bytes.len()].copy_from_slice(bytes);
        let fd = unsafe { socket(AF_UNIX, 2 | SOCK_CLOEXEC, 0) }; // SOCK_DGRAM = 2
        if fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut iov = IoVec {
                iov_base: msg.as_ptr() as *mut _,
                iov_len: msg.len(),
            };
            let hdr = MsgHdr {
                msg_name: (&sun as *const SockAddrUn).cast_mut().cast(),
                msg_namelen: (2 + 1 + bytes.len()) as u32,
                msg_iov: &mut iov,
                msg_iovlen: 1,
                msg_control: core::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
            let _ = unsafe { sendmsg(owned.as_raw_fd(), &hdr, MSG_NOSIGNAL) };
        }
        return;
    }
    if let Ok(dg) = UnixDatagram::unbound() {
        let _ = dg.send_to(msg.as_bytes(), &sock_path);
    }
}

pub struct Epoll {
    fd: OwnedFd,
}

impl Epoll {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { epoll_create1(O_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self {
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
            })
        }
    }

    pub fn add(&self, target_fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut ev = EpollEvent {
            events,
            data: token,
        };
        let rc = unsafe { epoll_ctl(self.fd.as_raw_fd(), EPOLL_CTL_ADD, target_fd, &mut ev) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
        loop {
            let n = unsafe {
                epoll_wait(
                    self.fd.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    timeout_ms,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

pub struct TimerFd {
    fd: OwnedFd,
}

impl TimerFd {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self {
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
            })
        }
    }

    pub fn set_interval_ms(&self, ms: u64) -> io::Result<()> {
        let sec = (ms / 1000) as i64;
        let nsec = ((ms % 1000) * 1_000_000) as i64;
        let spec = ITimerSpec {
            it_interval: TimeSpec {
                tv_sec: sec,
                tv_nsec: nsec,
            },
            it_value: TimeSpec {
                tv_sec: sec,
                tv_nsec: nsec,
            },
        };
        let rc = unsafe { timerfd_settime(self.fd.as_raw_fd(), 0, &spec, core::ptr::null_mut()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn drain(&self) {
        let mut buf = [0u8; 8];
        while unsafe { read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), 8) } > 0 {}
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

pub struct SignalFd {
    fd: OwnedFd,
}

impl SignalFd {
    pub fn new(signals: &[i32]) -> io::Result<Self> {
        let mut mask = SigSet::default();
        unsafe {
            sigemptyset(&mut mask);
            for &s in signals {
                sigaddset(&mut mask, s);
            }
            if sigprocmask(SIG_BLOCK, &mask, core::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd: OwnedFd::from_raw_fd(fd),
            })
        }
    }

    pub fn read_signal(&self) -> Option<i32> {
        let mut info = SignalfdSiginfo {
            ssi_signo: 0,
            _pad: [0; 124],
        };
        let n = unsafe {
            read(
                self.fd.as_raw_fd(),
                (&mut info as *mut SignalfdSiginfo).cast(),
                core::mem::size_of::<SignalfdSiginfo>(),
            )
        };
        if n == core::mem::size_of::<SignalfdSiginfo>() as isize {
            Some(info.ssi_signo as i32)
        } else {
            None
        }
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn make_sockaddr_un(path: &str) -> io::Result<(SockAddrUn, u32)> {
    let bytes = path.as_bytes();
    if bytes.len() >= 108 {
        return Err(io::Error::from_raw_os_error(36)); // ENAMETOOLONG
    }
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0; 108],
    };
    addr.sun_path[..bytes.len()].copy_from_slice(bytes);
    let len = (2 + bytes.len() + 1) as u32;
    Ok((addr, len))
}

fn set_socket_timeout(fd: RawFd, timeout: Duration) {
    let tv = TimeSpec {
        tv_sec: timeout.as_secs() as i64,
        tv_nsec: timeout.subsec_micros() as i64, // timeval tv_usec fits in same 16-byte layout on x86_64
    };
    unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&tv as *const TimeSpec).cast(),
            core::mem::size_of::<TimeSpec>() as u32,
        );
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            (&tv as *const TimeSpec).cast(),
            core::mem::size_of::<TimeSpec>() as u32,
        );
    }
}

pub fn seqpacket_send_fd(fd: RawFd, payload: &[u8], attach_fd: Option<RawFd>) -> io::Result<()> {
    let mut iov = IoVec {
        iov_base: payload.as_ptr() as *mut core::ffi::c_void,
        iov_len: payload.len(),
    };
    #[repr(C)]
    union CtrlBuf {
        hdr: CMsgHdr,
        raw: [u8; 24],
    }
    let mut cbuf = CtrlBuf { raw: [0; 24] };
    let mut hdr = MsgHdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: core::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    if let Some(cfd) = attach_fd {
        unsafe {
            cbuf.hdr = CMsgHdr {
                cmsg_len: 20, // CMSG_LEN(sizeof(int)) on 64-bit
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            };
            core::ptr::copy_nonoverlapping(
                &cfd as *const i32 as *const u8,
                cbuf.raw.as_mut_ptr().add(16),
                4,
            );
            hdr.msg_control = cbuf.raw.as_mut_ptr().cast();
            hdr.msg_controllen = 24; // CMSG_SPACE(sizeof(int))
        }
    }
    let n = unsafe { sendmsg(fd, &hdr, MSG_NOSIGNAL) };
    if n < 0 || (n as usize) != payload.len() {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn seqpacket_recv_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    #[repr(C)]
    union CtrlBuf {
        hdr: CMsgHdr,
        raw: [u8; 24],
    }
    let mut cbuf = CtrlBuf { raw: [0; 24] };
    let mut hdr = MsgHdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: unsafe { cbuf.raw.as_mut_ptr().cast() },
        msg_controllen: 24,
        msg_flags: 0,
    };
    let n = unsafe { recvmsg(fd, &mut hdr, MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut received_fds: Vec<OwnedFd> = Vec::new();
    let mut invalid_control = false;
    if hdr.msg_controllen > 0 {
        let cmsg_len = unsafe { cbuf.hdr.cmsg_len };
        let valid_header = hdr.msg_controllen >= 20
            && cmsg_len >= 20
            && cmsg_len <= hdr.msg_controllen
            && (cmsg_len - 16) % 4 == 0
            && unsafe { cbuf.hdr.cmsg_level } == SOL_SOCKET
            && unsafe { cbuf.hdr.cmsg_type } == SCM_RIGHTS;
        if valid_header {
            let fd_count = (cmsg_len - 16) / 4;
            if fd_count == 0 || fd_count > 2 {
                invalid_control = true;
            }
            for index in 0..fd_count.min(2) {
                let mut raw_fd = 0i32;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        cbuf.raw.as_ptr().add(16 + index * 4),
                        (&mut raw_fd as *mut i32).cast::<u8>(),
                        4,
                    );
                }
                if raw_fd >= 0 {
                    received_fds.push(unsafe { OwnedFd::from_raw_fd(raw_fd) });
                } else {
                    invalid_control = true;
                }
            }
        } else {
            invalid_control = true;
        }
    }
    if hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC) != 0 || invalid_control || received_fds.len() > 1 {
        // Close every descriptor that arrived with the malformed packet;
        // a truncated request must never be interpreted as a valid one.
        drop(received_fds);
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok((n as usize, received_fds.pop()))
}

pub fn seqpacket_connect(path: &str, timeout: Duration) -> io::Result<OwnedFd> {
    let fd = unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_socket_timeout(owned.as_raw_fd(), timeout);
    let (addr, len) = make_sockaddr_un(path)?;
    let rc = unsafe { connect(owned.as_raw_fd(), &addr, len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

fn getsockopt_i32(fd: RawFd, option: i32) -> io::Result<i32> {
    let mut value = 0i32;
    let mut len = core::mem::size_of::<i32>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            option,
            (&mut value as *mut i32).cast(),
            &mut len,
        )
    };
    if rc == 0 && len == core::mem::size_of::<i32>() as u32 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & O_NONBLOCK != 0 {
        return Ok(());
    }
    if unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn validate_socket_activation_fd(fd: RawFd, path: &str) -> io::Result<()> {
    if getsockopt_i32(fd, SO_TYPE)? & 0x0f != SOCK_SEQPACKET
        || getsockopt_i32(fd, SO_ACCEPTCONN)? == 0
    {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut addr = SockAddrUn {
        sun_family: 0,
        sun_path: [0; 108],
    };
    let mut len = core::mem::size_of::<SockAddrUn>() as u32;
    if unsafe { getsockname(fd, &mut addr, &mut len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let path_len = addr
        .sun_path
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if addr.sun_family != AF_UNIX as u16 || &addr.sun_path[..path_len] != path.as_bytes() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    set_nonblocking(fd)
}

/// Creates the helper listening socket.
///
/// `mode` is applied to the socket file when the helper is started
/// manually. Under systemd socket activation the mode comes from the
/// unit (`SocketMode=`), so a mismatch between the two is a real
/// privilege boundary bug: the caller must pass the same mode as the
/// unit declares.
pub fn seqpacket_listen(path: &str, mode: u32) -> io::Result<OwnedFd> {
    // systemd socket activation is accepted only as a complete,
    // process-bound handoff: exactly one listening AF_UNIX seqpacket
    // socket bound to the expected path.
    let listen_fds = std::env::var_os("LISTEN_FDS");
    let listen_pid = std::env::var_os("LISTEN_PID");
    if listen_fds.is_some() || listen_pid.is_some() {
        let fds = listen_fds
            .as_deref()
            .and_then(|value| value.to_str())
            .and_then(|value| value.trim().parse::<u32>().ok());
        let pid = listen_pid
            .as_deref()
            .and_then(|value| value.to_str())
            .and_then(|value| value.trim().parse::<i32>().ok());
        if fds != Some(1) || pid != Some(current_pid()) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(3) };
        validate_socket_activation_fd(owned.as_raw_fd(), path)?;
        return Ok(owned);
    }

    // Manual startup must not unlink an arbitrary file or another
    // process's socket. Only a stale socket owned by this euid, proven
    // stale by ECONNREFUSED and unchanged by identity, may be replaced.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() || meta.uid() != current_euid() {
            return Err(io::Error::from(io::ErrorKind::AddrInUse));
        }
        match seqpacket_connect(path, Duration::from_millis(100)) {
            Ok(_) => return Err(io::Error::from(io::ErrorKind::AddrInUse)),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                let current = std::fs::symlink_metadata(path)?;
                if current.dev() != meta.dev()
                    || current.ino() != meta.ino()
                    || !current.file_type().is_socket()
                    || current.uid() != current_euid()
                {
                    return Err(io::Error::from(io::ErrorKind::AddrInUse));
                }
                std::fs::remove_file(path)?;
            }
            Err(_) => return Err(io::Error::from(io::ErrorKind::AddrInUse)),
        }
    }
    let fd = unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let (addr, len) = make_sockaddr_un(path)?;
    if unsafe { bind(owned.as_raw_fd(), &addr, len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { listen(owned.as_raw_fd(), 16) } != 0 {
        let error = io::Error::last_os_error();
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    // Authorization is by SO_PEERCRED and group ownership of the socket
    // file; the mode only decides who may attempt a connection at all.
    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(owned)
}

pub fn seqpacket_accept(listen_fd: RawFd, timeout: Duration) -> io::Result<Option<OwnedFd>> {
    let fd = unsafe {
        accept4(
            listen_fd,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(e);
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_socket_timeout(owned.as_raw_fd(), timeout);
    Ok(Some(owned))
}

pub fn peer_cred(fd: RawFd) -> io::Result<UCred> {
    let mut cred = UCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = core::mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(cred)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub struct RawTermGuard {
    fd: i32,
    saved: Option<Termios>,
}

impl RawTermGuard {
    pub fn enter() -> Self {
        let fd = 0; // STDIN_FILENO
        if unsafe { isatty(fd) } == 1 {
            let mut t = Termios {
                c_iflag: 0,
                c_oflag: 0,
                c_cflag: 0,
                c_lflag: 0,
                c_line: 0,
                c_cc: [0; 32],
                c_ispeed: 0,
                c_ospeed: 0,
            };
            if unsafe { tcgetattr(fd, &mut t) } == 0 {
                let saved = t;
                t.c_lflag &= !(ICANON | ECHO);
                t.c_cc[VMIN] = 0;
                t.c_cc[VTIME] = 0;
                let _ = unsafe { tcsetattr(fd, TCSANOW, &t) };
                return Self {
                    fd,
                    saved: Some(saved),
                };
            }
        }
        Self { fd, saved: None }
    }
}

impl Drop for RawTermGuard {
    fn drop(&mut self) {
        if let Some(ref saved) = self.saved {
            let _ = unsafe { tcsetattr(self.fd, TCSANOW, saved) };
        }
    }
}

pub fn poll_stdin_key(timeout_ms: i32) -> Option<u8> {
    let mut pfd = PollFd {
        fd: 0,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
    if rc > 0 && (pfd.revents & POLLIN) != 0 {
        let mut ch = 0u8;
        let n = unsafe { read(0, (&mut ch as *mut u8).cast(), 1) };
        if n == 1 {
            return Some(ch);
        }
    }
    None
}

pub fn owned_fd_write_i32(fd: &OwnedFd, val: i32) -> io::Result<()> {
    let bytes = val.to_ne_bytes();
    let n = unsafe { write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
    if n == bytes.len() as isize {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn into_raw(fd: OwnedFd) -> RawFd {
    fd.into_raw_fd()
}

pub struct Inotify {
    fd: OwnedFd,
}

impl Inotify {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { inotify_init1(O_NONBLOCK | O_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self {
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
            })
        }
    }

    pub fn add_watch_create_delete(&self, path: &Path) -> io::Result<()> {
        const IN_CREATE: u32 = 0x100;
        const IN_DELETE: u32 = 0x200;
        let s = path
            .to_str()
            .ok_or_else(|| io::Error::from_raw_os_error(22))?;
        let cpath = CString::new(s).map_err(|_| io::Error::from_raw_os_error(22))?;
        let wd = unsafe {
            inotify_add_watch(self.fd.as_raw_fd(), cpath.as_ptr(), IN_CREATE | IN_DELETE)
        };
        if wd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn drain(&self) {
        let mut buf = [0u8; 4096];
        while unsafe { read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Kills a whole process group directly through kill(2) with a negative
/// pid. Going straight to the syscall (instead of spawning /usr/bin/kill)
/// removes a fork/exec from a root helper and, more importantly, makes a
/// PID-reuse race impossible: `kill(-pgid, SIGKILL)` is the same
/// operation, without the window in which the leader pid is recycled
/// between reaping and the kill.
pub fn kill_process_group_raw(pgid: u32) -> io::Result<()> {
    let rc = unsafe { kill(-(pgid as i32), SIGKILL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Non-blocking single-threaded readiness wait used by helpers that must
/// not spawn OS threads (TasksMax plus panic = "abort" turn a failed
/// thread::spawn into an abort in the middle of a privileged mutation).
pub fn poll_readiness(fds: &mut [PollFd], timeout: Duration) -> io::Result<usize> {
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    loop {
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len(), timeout_ms) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Reads whatever is available from a non-blocking fd. `Ok(None)` means
/// EOF; `Ok(Some(0))` means "no data right now" (EAGAIN/EINTR).
pub fn read_nonblocking(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    let rc = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if rc > 0 {
        return Ok(Some(rc as usize));
    }
    if rc == 0 {
        return Ok(None);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock || error.kind() == io::ErrorKind::Interrupted {
        Ok(Some(0))
    } else {
        Err(error)
    }
}

pub fn write_nonblocking(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    loop {
        let rc = unsafe { write(fd, buf.as_ptr().cast(), buf.len()) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub fn set_fd_nonblocking(fd: RawFd) -> io::Result<()> {
    set_nonblocking(fd)
}

pub fn notify_desktop(urgency: &str, title: &str, body: &str) {
    // A desktop notification is fire-and-forget. Between fork() and exec
    // only async-signal-safe calls are legal, so the argv is prepared
    // before forking and the child goes straight to execv. "notify-send"
    // is resolved through PATH by execvp; "--" stops option parsing so a
    // title or body starting with '-' cannot become a flag.
    extern "C" {
        fn fork() -> i32;
        fn _exit(status: i32) -> !;
        fn setsid() -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn execvp(file: *const i8, argv: *const *const i8) -> i32;
    }
    let Ok(program) = CString::new("notify-send") else {
        return;
    };
    let mut argv_owned: Vec<CString> = Vec::with_capacity(7);
    for part in [
        Some("notify-send"),
        Some("-u"),
        Some(urgency),
        Some("--"),
        Some(title),
        Some(body),
        None,
    ] {
        match part {
            Some(value) => match CString::new(value) {
                Ok(value) => argv_owned.push(value),
                Err(_) => return,
            },
            None => break,
        }
    }
    let mut argv: Vec<*const i8> = argv_owned.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(core::ptr::null());
    let pid = unsafe { fork() };
    if pid == 0 {
        unsafe {
            setsid();
        }
        let pid2 = unsafe { fork() };
        if pid2 == 0 {
            unsafe {
                execvp(program.as_ptr(), argv.as_ptr());
                _exit(127);
            }
        }
        unsafe { _exit(0) };
    } else if pid > 0 {
        let mut st = 0i32;
        unsafe {
            waitpid(pid, &mut st, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::io::Read;
    use std::os::fd::AsRawFd;

    #[test]
    fn disk_free_bytes_reports_capacity_and_free_space() {
        let (total, free) = disk_free_bytes("/tmp").expect("statvfs on /tmp works");
        assert!(total > 0 && free > 0 && free <= total, "{total} {free}");
        assert!(
            disk_free_bytes("/no/such/path").is_err(),
            "a missing path must fail rather than invent capacity"
        );
        assert!(
            disk_free_bytes("").is_err(),
            "an empty path must fail rather than resolve to the cwd"
        );
    }

    #[test]
    fn fadvise_willneed_only_touches_regular_files_within_the_cap() {
        let dir = std::env::temp_dir().join(format!("syszen-fadvise-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("data.bin");
        fs::write(&file, vec![0u8; 4096]).unwrap();
        assert_eq!(fadvise_willneed_path(&file, 0), 0, "zero cap is a no-op");
        assert_eq!(
            fadvise_willneed_path(&file, 1024),
            1024,
            "returns the clamped length actually advised"
        );
        assert_eq!(fadvise_willneed_path(&file, 1 << 20), 4096);
        assert_eq!(fadvise_willneed_path(&dir.join("missing"), 100), 0);
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(fadvise_willneed_path(&link, 100), 0, "symlinks are refused");
        assert_eq!(
            fadvise_willneed_path(&dir, 100),
            0,
            "directories are refused"
        );
        let empty = dir.join("empty.bin");
        fs::write(&empty, b"").unwrap();
        assert_eq!(
            fadvise_willneed_path(&empty, 100),
            0,
            "empty files are refused"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relative_time_sources_move_forward_and_agree() {
        let before = now_monotonic_ms();
        assert!(now_monotonic_ns() >= before.saturating_mul(1_000_000) - 1_000_000);
        let now = now_unix_secs();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(
            now_monotonic_ms() >= before,
            "monotonic clock does not go backwards"
        );
        assert!(now > 1_700_000_000, "wall clock looks sane: {now}");
        assert!(clock_ticks_per_second() >= 50);
        assert!(page_size_bytes() >= 4096);
        assert_eq!(current_pid(), std::process::id() as i32);
        let uid = current_uid();
        let euid = current_euid();
        assert!(
            uid == euid || euid == 0,
            "setuid binaries aside, uid and euid agree in tests"
        );
    }

    #[test]
    fn openat2_beneath_and_unlinkat_stay_inside_the_directory() {
        let dir = std::env::temp_dir().join(format!("syszen-openat2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("inside.txt");
        fs::write(&file, b"hi").unwrap();
        let dirfd = open_raw_fd(dir.to_str().unwrap(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)
            .expect("directory opens");
        let opened = openat2_beneath(dirfd.as_raw_fd(), "inside.txt", O_RDONLY | O_CLOEXEC)
            .expect("plain name resolves beneath the dir");
        let mut buf = Vec::new();
        let mut f = std::fs::File::from(opened);
        f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hi");
        assert!(
            openat2_beneath(dirfd.as_raw_fd(), "../escape.txt", O_RDONLY | O_CLOEXEC).is_err(),
            "parent traversal is rejected by RESOLVE_BENEATH"
        );
        assert!(
            openat2_beneath(dirfd.as_raw_fd(), "/etc/passwd", O_RDONLY | O_CLOEXEC).is_err(),
            "absolute names are rejected by RESOLVE_BENEATH"
        );
        let st = fstatat_nofollow(dirfd.as_raw_fd(), "inside.txt").expect("fstatat works");
        assert!(st.is_reg());
        assert_eq!(st.size(), 2);
        unlinkat_name(dirfd.as_raw_fd(), "inside.txt", 0).expect("unlinkat works");
        assert!(!file.exists());
        assert!(unlinkat_name(dirfd.as_raw_fd(), "inside.txt", 0).is_err());
        drop(dirfd);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pidfd_open_rejects_dead_pids_and_accepts_self() {
        assert!(pidfd_open(std::process::id() as i32).is_ok());
        assert!(pidfd_open(-1).is_err() || pidfd_open(4_000_000).is_err());
    }

    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        extern "C" {
            fn socketpair(domain: i32, ty: i32, protocol: i32, sv: *mut i32) -> i32;
        }
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe { socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv.as_mut_ptr()) },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) }
    }

    fn sender_bytes(fd: &OwnedFd, data: &[u8]) {
        seqpacket_send_fd(fd.as_raw_fd(), data, None).unwrap();
    }

    // RULE explicit-file-mode: the privileged net helper must never
    // create a world-accessible socket, whatever launch path is used.
    #[test]
    fn manual_listen_applies_requested_mode() {
        let dir = std::env::temp_dir().join(format!("syszen-listen-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("probe.sock");
        {
            let fd = seqpacket_listen(path.to_str().unwrap(), 0o660).unwrap();
            drop(fd);
        }
        let meta = std::fs::symlink_metadata(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o660);
        assert_eq!(meta.permissions().mode() & 0o007, 0);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // RULE child-lifecycle: a killed group must not take out the test
    // process itself, and the direct kill(-pgid) must reap-orphan-clean.
    #[test]
    fn kill_process_group_raw_spares_caller() {
        use std::os::unix::process::CommandExt;
        let mut probe = std::process::Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = probe.id();
        let fd = std::fs::File::open(format!("/proc/{pid}")).ok();
        assert!(fd.is_some(), "victim should be alive before kill");
        kill_process_group_raw(pid).unwrap();
        let _ = probe.wait();
        assert!(
            std::fs::metadata(format!("/proc/{pid}")).is_err(),
            "victim should be gone after group kill"
        );
    }

    #[test]
    fn seqpacket_recv_rejects_truncated_packet() {
        let (sender, receiver) = seqpacket_pair();
        seqpacket_send_fd(sender.as_raw_fd(), &[7u8; 64], None).unwrap();
        let mut buffer = [0u8; 48];
        assert_eq!(
            seqpacket_recv_fd(receiver.as_raw_fd(), &mut buffer)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    // RULE abi-explicit + RULE parse-adversarial: the hand-written kernel
    // structs must keep their exact x86_64 layout, otherwise every raw
    // syscall above would silently reinterpret memory.
    #[test]
    fn repr_c_layouts_match_the_kernel_abi() {
        assert_eq!(core::mem::size_of::<PollFd>(), 8);
        assert_eq!(core::mem::offset_of!(PollFd, fd), 0);
        assert_eq!(core::mem::offset_of!(PollFd, events), 4);
        assert_eq!(core::mem::offset_of!(PollFd, revents), 6);
        assert_eq!(core::mem::size_of::<UCred>(), 12);
        assert_eq!(core::mem::size_of::<EpollEvent>(), 12);
        assert_eq!(core::mem::size_of::<OpenHow>(), 24);
        assert_eq!(core::mem::size_of::<StatRaw>(), 144);
        assert_eq!(core::mem::size_of::<StatVfsRaw>(), 112);
        assert_eq!(core::mem::size_of::<TimeSpec>(), 16);
        // The struct is repr(C) over a byte array: alignment 1 by design,
        // accessors decode via from_ne_bytes.
        assert_eq!(core::mem::align_of::<StatRaw>(), 1);
    }

    // RULE parse-adversarial: getrandom_fill must fill the whole buffer and
    // never return success with unwritten tail bytes.
    #[test]
    fn getrandom_fills_the_whole_buffer() {
        let mut buf = [0u8; 64];
        getrandom_fill(&mut buf).unwrap();
        assert!(buf.iter().any(|&b| b != 0), "kernel RNG must not be zero");
        let mut empty: [u8; 0] = [];
        getrandom_fill(&mut empty).unwrap();
    }

    // RULE explicit-file-mode: the lock helper must open with O_NOFOLLOW and
    // accept only a regular file owned by the caller, so a symlink planted
    // in a world-writable directory cannot redirect the pid write.
    #[test]
    fn acquire_flock_rejects_a_planted_symlink() {
        let dir = std::env::temp_dir().join(format!("syszen-flock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim");
        std::fs::write(&target, b"original").unwrap();
        let link = dir.join("syszen.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = acquire_flock(&link).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(40),
            "must fail as ELOOP on a symlink"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"original");

        // A real file is accepted, holds the lock, and blocks a second open.
        let real = dir.join("real.lock");
        let held = acquire_flock(&real).unwrap();
        assert!(is_flock_held(&real));
        assert!(acquire_flock(&real).is_err(), "second lock must be refused");
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stat_accessors_decode_the_kernel_layout() {
        // Raw accessors are byte-offset readers over the kernel struct; a
        // wrong offset would silently misread permissions or sizes.
        let mut st = StatRaw { bytes: [0; 144] };
        st.bytes[0..8].copy_from_slice(&7u64.to_ne_bytes());
        st.bytes[8..16].copy_from_slice(&19u64.to_ne_bytes());
        st.bytes[24..28].copy_from_slice(&(S_IFREG | 0o644).to_ne_bytes());
        st.bytes[28..32].copy_from_slice(&1234u32.to_ne_bytes());
        st.bytes[48..56].copy_from_slice(&4096i64.to_ne_bytes());
        st.bytes[88..96].copy_from_slice(&1_700_000_000i64.to_ne_bytes());
        st.bytes[96..104].copy_from_slice(&123_456_789i64.to_ne_bytes());
        assert_eq!(st.dev(), 7);
        assert_eq!(st.ino(), 19);
        assert_eq!(st.uid(), 1234);
        assert_eq!(st.size(), 4096);
        assert_eq!(st.mtime_sec(), 1_700_000_000);
        assert_eq!(st.mtime_nsec(), 123_456_789);
        assert!(st.is_reg() && !st.is_dir() && !st.is_lnk());

        let mut dir = StatRaw { bytes: [0; 144] };
        dir.bytes[24..28].copy_from_slice(&S_IFDIR.to_ne_bytes());
        assert!(dir.is_dir() && !dir.is_reg());

        let mut link = StatRaw { bytes: [0; 144] };
        link.bytes[24..28].copy_from_slice(&S_IFLNK.to_ne_bytes());
        assert!(link.is_lnk() && !link.is_reg());
    }

    #[test]
    fn statvfs_accessors_read_the_documented_words() {
        let sv = StatVfsRaw {
            words: [4096, 4096, 100, 5, 42, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        assert_eq!(sv.bsize(), 4096);
        assert_eq!(sv.frsize(), 4096);
        assert_eq!(sv.blocks(), 100);
        assert_eq!(sv.bavail(), 42, "bavail is word 4, not word 3");
    }

    #[test]
    fn epoll_reports_readiness_and_times_out_politely() {
        let (sender, receiver) = seqpacket_pair();
        let epoll = Epoll::new().unwrap();
        epoll
            .add(receiver.as_raw_fd(), EPOLLIN, 0xdead_beef)
            .unwrap();
        let mut events = [EpollEvent { events: 0, data: 0 }; 4];
        // Nothing written yet: an empty wait must time out with zero events.
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);
        sender_bytes(&sender, b"hi");
        let ready = epoll.wait(&mut events, 1_000).unwrap();
        assert_eq!(ready, 1, "the readable end becomes ready");
        // EpollEvent is a packed struct, so the fields must be copied out
        // of the array before they can be compared.
        let (token, flags) = {
            let event = events[0];
            (event.data, event.events)
        };
        assert_eq!(token, 0xdead_beef, "token round-trips");
        assert_ne!(flags & EPOLLIN, 0);
    }

    #[test]
    fn timerfd_fires_and_drains() {
        let timer = TimerFd::new().unwrap();
        timer.set_interval_ms(1).unwrap();
        let mut events = [EpollEvent { events: 0, data: 7 }; 2];
        let epoll = Epoll::new().unwrap();
        epoll.add(timer.as_raw_fd(), EPOLLIN, 7).unwrap();
        let ready = epoll.wait(&mut events, 2_000).unwrap();
        assert_eq!(ready, 1, "a 1 ms timer fires within two seconds");
        timer.drain();
        // After draining, an immediate poll must report no pending events.
        assert_eq!(epoll.wait(&mut events, 0).unwrap(), 0);
    }

    #[test]
    fn signalfd_delivers_the_blocked_signal() {
        extern "C" {
            fn raise(sig: i32) -> i32;
        }
        let signals = SignalFd::new(&[SIGTERM]).unwrap();
        assert!(signals.read_signal().is_none(), "nothing pending yet");
        let rc = unsafe { raise(SIGTERM) };
        assert_eq!(rc, 0, "raise returns zero");
        let mut seen = None;
        for _ in 0..100 {
            if let Some(signal) = signals.read_signal() {
                seen = Some(signal);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(
            seen,
            Some(SIGTERM),
            "the blocked SIGTERM arrives via signalfd"
        );
    }

    #[test]
    fn nonblocking_helpers_report_eof_and_eagain() {
        let (sender, receiver) = seqpacket_pair();
        set_fd_nonblocking(receiver.as_raw_fd()).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            read_nonblocking(receiver.as_raw_fd(), &mut buf).unwrap(),
            Some(0),
            "nothing queued reads as EAGAIN, not EOF"
        );
        sender_bytes(&sender, b"abc");
        assert_eq!(
            read_nonblocking(receiver.as_raw_fd(), &mut buf).unwrap(),
            Some(3)
        );
        assert_eq!(&buf[..3], b"abc");
        drop(sender);
        // The peer-close notification on SOCK_SEQPACKET is not
        // instantaneous, so poll briefly until the read reports EOF rather
        // than asserting on a single race-prone read.
        let mut saw_eof = false;
        for _ in 0..200 {
            match read_nonblocking(receiver.as_raw_fd(), &mut buf).unwrap() {
                None => {
                    saw_eof = true;
                    break;
                }
                Some(0) => std::thread::sleep(std::time::Duration::from_millis(1)),
                Some(n) => panic!("unexpected {n} bytes after the peer closed"),
            }
        }
        assert!(saw_eof, "a closed peer eventually reads as EOF");
    }

    #[test]
    fn nonblocking_write_reports_the_written_length() {
        let (sender, receiver) = seqpacket_pair();
        set_fd_nonblocking(sender.as_raw_fd()).unwrap();
        let written = write_nonblocking(sender.as_raw_fd(), b"payload").unwrap();
        assert_eq!(written, b"payload".len());
        let mut buf = [0u8; 16];
        let (n, attached) = seqpacket_recv_fd(receiver.as_raw_fd(), &mut buf).unwrap();
        assert!(attached.is_none());
        assert_eq!(&buf[..n], b"payload");
    }

    #[test]
    fn poll_readiness_sees_data_and_times_out() {
        let (sender, receiver) = seqpacket_pair();
        let mut fds = [PollFd {
            fd: receiver.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        }];
        assert_eq!(
            poll_readiness(&mut fds, std::time::Duration::from_millis(0)).unwrap(),
            0,
            "no data means no ready descriptors"
        );
        sender_bytes(&sender, b"x");
        assert_eq!(
            poll_readiness(&mut fds, std::time::Duration::from_millis(1_000)).unwrap(),
            1
        );
        assert_ne!(fds[0].revents & POLLIN, 0);
    }

    #[test]
    fn sd_notify_is_a_noop_without_a_socket_and_reaches_a_real_one() {
        // With no NOTIFY_SOCKET the call must return quietly instead of
        // panicking or opening a random path.
        let previous = std::env::var_os("NOTIFY_SOCKET");
        std::env::remove_var("NOTIFY_SOCKET");
        sd_notify("READY=1");

        let dir = std::env::temp_dir().join(format!("syszen-notify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("notify.sock");
        let receiver = std::os::unix::net::UnixDatagram::bind(&socket_path).unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_millis(1_000)))
            .unwrap();
        std::env::set_var("NOTIFY_SOCKET", &socket_path);
        sd_notify("READY=1");
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).expect("notification arrives");
        assert_eq!(&buf[..n], b"READY=1");

        match previous {
            Some(value) => std::env::set_var("NOTIFY_SOCKET", value),
            None => std::env::remove_var("NOTIFY_SOCKET"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seqpacket_recv_accepts_exact_packet_with_one_fd() {
        let (sender, receiver) = seqpacket_pair();
        let file = std::fs::File::open("/dev/null").unwrap();
        seqpacket_send_fd(sender.as_raw_fd(), &[1, 2, 3], Some(file.as_raw_fd())).unwrap();
        let mut buffer = [0u8; 48];
        let (received, attached) = seqpacket_recv_fd(receiver.as_raw_fd(), &mut buffer).unwrap();
        assert_eq!(received, 3);
        assert_eq!(&buffer[..received], &[1, 2, 3]);
        assert!(attached.is_some());
    }
}
