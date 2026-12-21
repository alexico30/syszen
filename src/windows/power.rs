use super::ffi::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::ptr;

pub struct TimerResolutionGuard {
    active: bool,
}

impl TimerResolutionGuard {
    pub fn one_ms() -> io::Result<Self> {
        let rc = unsafe { timeBeginPeriod(1) };
        if rc == 0 {
            Ok(Self { active: true })
        } else {
            Err(io::Error::from_raw_os_error(rc as i32))
        }
    }
}

impl Drop for TimerResolutionGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe { timeEndPeriod(1) };
            self.active = false;
        }
    }
}

// Crash recovery for every persistent Windows lever. The daemon writes one
// small write-ahead journal (data_dir()/tweaks.tsv) before it changes a
// priority, EcoQoS or the power scheme, and the next daemon restores the
// originals after the single-instance mutex and before new policy. Process
// identity is pid plus the absolute FILETIME creation time, so PID reuse and
// reboot cannot redirect a restore, while the power scheme record has no boot
// marker on purpose: the scheme itself survives reboot. Timer resolution is
// process-bound and needs no record. A tick batches its mutations, so the
// journal is written at most once when something changed and never in steady
// state. Restore removes a record only when the value is settled, foreign or
// the process is verified gone; a failed restore stays pending.

type Key = (u32, u64);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EcoState {
    control: bool,
    state: bool,
}

impl EcoState {
    const ON: Self = Self {
        control: true,
        state: true,
    };
    const OFF: Self = Self {
        control: true,
        state: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PriorityRecord {
    original: u32,
    prev: Option<u32>,
    written: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EcoRecord {
    original: EcoState,
    prev: Option<EcoState>,
    written: EcoState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SchemeRecord {
    original: GUID,
    prev: Option<GUID>,
    written: GUID,
}

#[derive(Default)]
struct JournalState {
    priorities: HashMap<Key, PriorityRecord>,
    eco: HashMap<Key, EcoRecord>,
    scheme: Option<SchemeRecord>,
}

enum PendingOp {
    Priority { key: Key, desired: u32 },
    Eco { key: Key, desired: EcoState },
    RestorePriority { key: Key },
    RestoreEco { key: Key },
}

#[derive(Default)]
pub struct ProcessTweaks {
    priorities: HashMap<Key, PriorityRecord>,
    eco: HashMap<Key, EcoRecord>,
    scheme: Option<SchemeRecord>,
    applied_priorities: HashMap<Key, u32>,
    applied_eco: HashMap<Key, EcoState>,
    journal_path: Option<PathBuf>,
    journal_cache: Option<Vec<u8>>,
    pending: Vec<PendingOp>,
    batch: bool,
    finished: bool,
}

fn creation_matches(expected: u64, actual: u64) -> bool {
    expected != 0 && expected == actual
}

fn eco_already_applied(applied: &HashMap<Key, EcoState>, key: Key, desired: EcoState) -> bool {
    applied.get(&key) == Some(&desired)
}

fn priority_rank(priority_class: u32) -> u8 {
    match priority_class {
        IDLE_PRIORITY_CLASS => 0,
        BELOW_NORMAL_PRIORITY_CLASS => 1,
        NORMAL_PRIORITY_CLASS => 2,
        ABOVE_NORMAL_PRIORITY_CLASS => 3,
        HIGH_PRIORITY_CLASS => 4,
        REALTIME_PRIORITY_CLASS => 5,
        _ => 2,
    }
}

fn priority_at_least(current: u32, minimum: u32) -> bool {
    priority_rank(current) >= priority_rank(minimum)
}

fn priority_at_most(current: u32, maximum: u32) -> bool {
    priority_rank(current) <= priority_rank(maximum)
}

fn valid_priority(value: u32) -> bool {
    matches!(value, 0x40 | 0x4000 | 0x20 | 0x8000 | 0x80 | 0x100)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestoreDecision {
    Settled,
    Restore,
    Foreign,
}

fn restore_decision<T: PartialEq>(
    current: &T,
    original: &T,
    prev: Option<&T>,
    written: &T,
) -> RestoreDecision {
    if current == original {
        RestoreDecision::Settled
    } else if current == written || prev == Some(current) {
        RestoreDecision::Restore
    } else {
        RestoreDecision::Foreign
    }
}

fn eco_from_masks(control: u32, state: u32) -> EcoState {
    EcoState {
        control: control & PROCESS_POWER_THROTTLING_EXECUTION_SPEED != 0,
        state: state & PROCESS_POWER_THROTTLING_EXECUTION_SPEED != 0,
    }
}

fn apply_eco_bits(control: u32, state: u32, desired: EcoState) -> (u32, u32) {
    let bit = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    let control = if desired.control {
        control | bit
    } else {
        control & !bit
    };
    let state = if desired.state {
        state | bit
    } else {
        state & !bit
    };
    (control, state)
}

fn parse_u64_token(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn eco_token(value: EcoState) -> String {
    format!("{}{}", u8::from(value.control), u8::from(value.state))
}

fn parse_eco(text: &str) -> Option<EcoState> {
    match text {
        "00" => Some(EcoState {
            control: false,
            state: false,
        }),
        "01" => Some(EcoState {
            control: false,
            state: true,
        }),
        "10" => Some(EcoState::OFF),
        "11" => Some(EcoState::ON),
        _ => None,
    }
}

fn guid_token(guid: GUID) -> String {
    let mut out = format!("{:08x}{:04x}{:04x}", guid.Data1, guid.Data2, guid.Data3);
    for byte in guid.Data4 {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn parse_guid(text: &str) -> Option<GUID> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut data4 = [0u8; 8];
    for (i, byte) in data4.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[16 + i * 2..18 + i * 2], 16).ok()?;
    }
    Some(GUID {
        Data1: u32::from_str_radix(&text[0..8], 16).ok()?,
        Data2: u16::from_str_radix(&text[8..12], 16).ok()?,
        Data3: u16::from_str_radix(&text[12..16], 16).ok()?,
        Data4: data4,
    })
}

fn serialize_journal(
    priorities: &HashMap<Key, PriorityRecord>,
    eco: &HashMap<Key, EcoRecord>,
    scheme: Option<SchemeRecord>,
) -> Option<Vec<u8>> {
    let mut lines = String::new();
    let mut keys: Vec<Key> = priorities.keys().copied().collect();
    keys.sort_unstable();
    for key in keys {
        let rec = priorities[&key];
        if rec.written != rec.original || rec.prev.is_some_and(|p| p != rec.original) {
            let prev = rec.prev.map_or_else(|| "-".to_string(), |p| p.to_string());
            lines.push_str(&format!(
                "p\t{}\t{}\t{}\t{prev}\t{}\n",
                key.0, key.1, rec.original, rec.written
            ));
        }
    }
    let mut keys: Vec<Key> = eco.keys().copied().collect();
    keys.sort_unstable();
    for key in keys {
        let rec = eco[&key];
        if rec.written != rec.original || rec.prev.is_some_and(|p| p != rec.original) {
            let prev = rec.prev.map_or_else(|| "-".to_string(), eco_token);
            lines.push_str(&format!(
                "e\t{}\t{}\t{}\t{prev}\t{}\n",
                key.0,
                key.1,
                eco_token(rec.original),
                eco_token(rec.written)
            ));
        }
    }
    if let Some(rec) = scheme {
        if rec.written != rec.original || rec.prev.is_some_and(|p| p != rec.original) {
            let prev = rec.prev.map_or_else(|| "-".to_string(), guid_token);
            lines.push_str(&format!(
                "s\t{}\t{prev}\t{}\n",
                guid_token(rec.original),
                guid_token(rec.written)
            ));
        }
    }
    (!lines.is_empty()).then(|| format!("syszen-tweaks\t1\n{lines}").into_bytes())
}

fn parse_journal(text: &str) -> Option<JournalState> {
    if text.len() > 262_144 || !text.ends_with('\n') || text.contains('\r') || text.contains('\0') {
        return None;
    }
    let mut lines = text.split_terminator('\n');
    if lines.next()? != "syszen-tweaks\t1" {
        return None;
    }
    let mut state = JournalState::default();
    let (mut rank, mut last_p, mut last_e, mut count) = (0u8, None, None, 0usize);
    for line in lines {
        count += 1;
        if count > 8192 || line.is_empty() || line.len() > 256 {
            return None;
        }
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "p" if f.len() == 6 && rank == 0 => {
                let key = (
                    u32::try_from(parse_u64_token(f[1])?)
                        .ok()
                        .filter(|v| *v != 0)?,
                    parse_u64_token(f[2]).filter(|v| *v != 0)?,
                );
                if last_p.is_some_and(|k| k >= key) {
                    return None;
                }
                last_p = Some(key);
                let original = u32::try_from(parse_u64_token(f[3])?)
                    .ok()
                    .filter(|v| valid_priority(*v))?;
                let prev = if f[4] == "-" {
                    None
                } else {
                    Some(
                        u32::try_from(parse_u64_token(f[4])?)
                            .ok()
                            .filter(|v| valid_priority(*v))?,
                    )
                };
                let written = u32::try_from(parse_u64_token(f[5])?).ok()?;
                if !valid_priority(written) {
                    return None;
                }
                state.priorities.insert(
                    key,
                    PriorityRecord {
                        original,
                        prev,
                        written,
                    },
                );
            }
            "e" if f.len() == 6 && rank <= 1 => {
                rank = 1;
                let key = (
                    u32::try_from(parse_u64_token(f[1])?)
                        .ok()
                        .filter(|v| *v != 0)?,
                    parse_u64_token(f[2]).filter(|v| *v != 0)?,
                );
                if last_e.is_some_and(|k| k >= key) {
                    return None;
                }
                last_e = Some(key);
                let written = parse_eco(f[5])?;
                if !written.control {
                    return None;
                }
                state.eco.insert(
                    key,
                    EcoRecord {
                        original: parse_eco(f[3])?,
                        prev: if f[4] == "-" {
                            None
                        } else {
                            Some(parse_eco(f[4])?)
                        },
                        written,
                    },
                );
            }
            "s" if f.len() == 4 && rank <= 2 && state.scheme.is_none() => {
                rank = 2;
                state.scheme = Some(SchemeRecord {
                    original: parse_guid(f[1])?,
                    prev: if f[2] == "-" {
                        None
                    } else {
                        Some(parse_guid(f[2])?)
                    },
                    written: parse_guid(f[3])?,
                });
            }
            _ => return None,
        }
    }
    (count > 0).then_some(state)
}

fn open_verified_process(pid: u32, creation_100ns: u64, access: u32) -> io::Result<OwnedHandle> {
    if creation_100ns == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing process creation time",
        ));
    }
    let raw = unsafe { OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(handle) = OwnedHandle::from_raw(raw) else {
        return Err(last_os_error());
    };
    let (mut creation, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe {
        GetProcessTimes(
            handle.as_raw(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(last_os_error());
    }
    if !creation_matches(creation_100ns, creation.as_u64()) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "process identity changed",
        ));
    }
    Ok(handle)
}

fn process_gone(error: &io::Error) -> bool {
    // Identity mismatch is NotFound above; OpenProcess on a dead pid usually
    // reports ERROR_INVALID_PARAMETER. Access denied keeps the record.
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(87)
}

fn read_eco(handle: &OwnedHandle) -> io::Result<(EcoState, u32, u32)> {
    let mut state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: 0,
        StateMask: 0,
    };
    let ok = unsafe {
        GetProcessInformation(
            handle.as_raw(),
            PROCESS_POWER_THROTTLING,
            (&mut state as *mut PROCESS_POWER_THROTTLING_STATE).cast(),
            core::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_os_error());
    }
    Ok((
        eco_from_masks(state.ControlMask, state.StateMask),
        state.ControlMask,
        state.StateMask,
    ))
}

fn write_eco(handle: &OwnedHandle, control: u32, state: u32) -> io::Result<()> {
    let value = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: control,
        StateMask: state,
    };
    let ok = unsafe {
        SetProcessInformation(
            handle.as_raw(),
            PROCESS_POWER_THROTTLING,
            (&value as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            core::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    if ok == 0 {
        Err(last_os_error())
    } else {
        Ok(())
    }
}

fn active_scheme() -> io::Result<GUID> {
    let mut ptr_guid: *mut GUID = ptr::null_mut();
    let rc = unsafe { PowerGetActiveScheme(ptr::null_mut(), &mut ptr_guid) };
    if rc != 0 || ptr_guid.is_null() {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let guid = unsafe { *ptr_guid };
    unsafe { LocalFree(ptr_guid as *mut _) };
    Ok(guid)
}

impl ProcessTweaks {
    /// Load the journal and recover leftovers before new policy. The caller
    /// holds the single-instance mutex and does not call this in dry-run, so
    /// dry-run neither restores nor rewrites another run's journal.
    pub fn with_journal(path: PathBuf) -> io::Result<Self> {
        let mut tweaks = Self::default();
        tweaks.journal_path = Some(path.clone());
        match fs::read(&path) {
            Ok(bytes) => {
                let parsed = (bytes.len() <= 262_144)
                    .then(|| std::str::from_utf8(&bytes).ok())
                    .flatten()
                    .and_then(parse_journal);
                if let Some(state) = parsed {
                    tweaks.priorities = state.priorities;
                    tweaks.eco = state.eco;
                    tweaks.scheme = state.scheme;
                    tweaks.journal_cache = Some(bytes);
                    if let Err(e) = tweaks.restore_all() {
                        eprintln!("syszen: incomplete tweaks journal recovery: {e}");
                    }
                } else {
                    eprintln!(
                        "syszen: discarding corrupt tweaks journal {}",
                        path.display()
                    );
                    match fs::remove_file(&path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(tweaks)
    }

    fn sync_journal(&mut self) -> io::Result<()> {
        let Some(path) = self.journal_path.clone() else {
            return Ok(());
        };
        let Some(bytes) = serialize_journal(&self.priorities, &self.eco, self.scheme) else {
            if self.journal_cache.is_some() {
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                self.journal_cache = None;
            }
            return Ok(());
        };
        if self.journal_cache.as_deref() == Some(bytes.as_slice()) {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_file_name(format!(
            "{}.tmp",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("tweaks.tsv")
        ));
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        self.journal_cache = Some(bytes);
        Ok(())
    }

    pub fn begin_batch(&mut self) {
        self.batch = true;
    }

    pub fn end_batch(&mut self) -> io::Result<()> {
        self.batch = false;
        self.commit()
    }

    fn queue(&mut self, op: PendingOp) -> io::Result<()> {
        self.pending.push(op);
        if self.batch {
            Ok(())
        } else {
            self.commit()
        }
    }

    fn commit(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let ops = std::mem::take(&mut self.pending);
        // Write-ahead, fail-closed: no persistent lever moves unless its
        // original is already in the journal. Records stay in memory, so a
        // later tick retries the same sync without re-reading originals.
        if let Err(e) = self.sync_journal() {
            eprintln!("syszen: tweaks journal write failed, skipping persistent changes: {e}");
            return Err(e);
        }
        let mut first_error = None;
        for op in ops {
            let result = match op {
                PendingOp::Priority { key, desired } => self.execute_priority(key, desired),
                PendingOp::Eco { key, desired } => self.execute_eco(key, desired),
                PendingOp::RestorePriority { key } => self.execute_restore_priority(key),
                PendingOp::RestoreEco { key } => self.execute_restore_eco(key),
            };
            if let Err(e) = result {
                first_error.get_or_insert(e);
            }
        }
        // Settled restores may stay in the file until the next changed sync:
        // recovery sees the original value and settles them again. That keeps
        // a tick to one journal write; shutdown syncs the prune.
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn forget_priority(&mut self, key: Key) {
        self.priorities.remove(&key);
        self.applied_priorities.remove(&key);
    }

    fn forget_eco(&mut self, key: Key) {
        self.eco.remove(&key);
        self.applied_eco.remove(&key);
    }

    fn execute_priority(&mut self, key: Key, desired: u32) -> io::Result<()> {
        let Some(rec) = self.priorities.get(&key).copied() else {
            return Ok(());
        };
        let handle = match open_verified_process(key.0, key.1, PROCESS_SET_INFORMATION) {
            Ok(handle) => handle,
            Err(e) if process_gone(&e) => {
                self.forget_priority(key);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let current = unsafe { GetPriorityClass(handle.as_raw()) };
        if current == 0 {
            return Err(last_os_error());
        }
        if current != desired {
            if restore_decision(&current, &rec.original, rec.prev.as_ref(), &rec.written)
                == RestoreDecision::Foreign
            {
                self.forget_priority(key);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "priority changed externally",
                ));
            }
            if unsafe { SetPriorityClass(handle.as_raw(), desired) } == 0 {
                return Err(last_os_error());
            }
        }
        if let Some(rec) = self.priorities.get_mut(&key) {
            rec.prev = None;
            rec.written = desired;
        }
        self.applied_priorities.insert(key, desired);
        Ok(())
    }

    fn execute_eco(&mut self, key: Key, desired: EcoState) -> io::Result<()> {
        let Some(rec) = self.eco.get(&key).copied() else {
            return Ok(());
        };
        let handle = match open_verified_process(key.0, key.1, PROCESS_SET_INFORMATION) {
            Ok(handle) => handle,
            Err(e) if process_gone(&e) => {
                self.forget_eco(key);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let (current, control, state) = read_eco(&handle)?;
        if current != desired {
            if restore_decision(&current, &rec.original, rec.prev.as_ref(), &rec.written)
                == RestoreDecision::Foreign
            {
                self.forget_eco(key);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "EcoQoS changed externally",
                ));
            }
            let (control, state) = apply_eco_bits(control, state, desired);
            write_eco(&handle, control, state)?;
        }
        if let Some(rec) = self.eco.get_mut(&key) {
            rec.prev = None;
            rec.written = desired;
        }
        self.applied_eco.insert(key, desired);
        Ok(())
    }

    fn execute_restore_priority(&mut self, key: Key) -> io::Result<()> {
        let Some(rec) = self.priorities.get(&key).copied() else {
            return Ok(());
        };
        let handle = match open_verified_process(key.0, key.1, PROCESS_SET_INFORMATION) {
            Ok(handle) => handle,
            Err(e) if process_gone(&e) => {
                self.forget_priority(key);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let current = unsafe { GetPriorityClass(handle.as_raw()) };
        if current == 0 {
            return Err(last_os_error());
        }
        if restore_decision(&current, &rec.original, rec.prev.as_ref(), &rec.written)
            == RestoreDecision::Restore
            && unsafe { SetPriorityClass(handle.as_raw(), rec.original) } == 0
        {
            return Err(last_os_error());
        }
        self.forget_priority(key);
        Ok(())
    }

    fn execute_restore_eco(&mut self, key: Key) -> io::Result<()> {
        let Some(rec) = self.eco.get(&key).copied() else {
            return Ok(());
        };
        let handle = match open_verified_process(key.0, key.1, PROCESS_SET_INFORMATION) {
            Ok(handle) => handle,
            Err(e) if process_gone(&e) => {
                self.forget_eco(key);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let (current, control, state) = read_eco(&handle)?;
        if restore_decision(&current, &rec.original, rec.prev.as_ref(), &rec.written)
            == RestoreDecision::Restore
        {
            let (control, state) = apply_eco_bits(control, state, rec.original);
            write_eco(&handle, control, state)?;
        }
        self.forget_eco(key);
        Ok(())
    }

    pub fn set_priority_saved_at_least(
        &mut self,
        pid: u32,
        creation_100ns: u64,
        priority_class: u32,
    ) -> io::Result<()> {
        self.set_priority_saved_bounded(pid, creation_100ns, priority_class, true)
    }

    pub fn set_priority_saved_at_most(
        &mut self,
        pid: u32,
        creation_100ns: u64,
        priority_class: u32,
    ) -> io::Result<()> {
        self.set_priority_saved_bounded(pid, creation_100ns, priority_class, false)
    }

    fn set_priority_saved_bounded(
        &mut self,
        pid: u32,
        creation_100ns: u64,
        priority_class: u32,
        at_least: bool,
    ) -> io::Result<()> {
        let key = (pid, creation_100ns);
        if let Some(&applied) = self.applied_priorities.get(&key) {
            if (at_least && priority_at_least(applied, priority_class))
                || (!at_least && priority_at_most(applied, priority_class))
            {
                return Ok(());
            }
        }
        let desired = match self.priorities.get_mut(&key) {
            Some(rec) => {
                let desired = if at_least {
                    if priority_rank(rec.original) > priority_rank(priority_class) {
                        rec.original
                    } else {
                        priority_class
                    }
                } else if priority_rank(rec.original) < priority_rank(priority_class) {
                    rec.original
                } else {
                    priority_class
                };
                if rec.prev.is_none() {
                    rec.prev = Some(rec.written);
                }
                rec.written = desired;
                desired
            }
            None => {
                let handle = open_verified_process(pid, creation_100ns, PROCESS_SET_INFORMATION)?;
                let current = unsafe { GetPriorityClass(handle.as_raw()) };
                if current == 0 {
                    return Err(last_os_error());
                }
                if (at_least && priority_at_least(current, priority_class))
                    || (!at_least && priority_at_most(current, priority_class))
                {
                    return Ok(());
                }
                self.priorities.insert(
                    key,
                    PriorityRecord {
                        original: current,
                        prev: Some(current),
                        written: priority_class,
                    },
                );
                priority_class
            }
        };
        self.queue(PendingOp::Priority { key, desired })
    }

    pub fn set_eco_qos(&mut self, pid: u32, creation_100ns: u64, enable: bool) -> io::Result<()> {
        let key = (pid, creation_100ns);
        let desired = if enable { EcoState::ON } else { EcoState::OFF };
        if eco_already_applied(&self.applied_eco, key, desired) {
            return Ok(());
        }
        match self.eco.get_mut(&key) {
            Some(rec) => {
                if rec.prev.is_none() {
                    rec.prev = Some(rec.written);
                }
                rec.written = desired;
            }
            // No record means syszen never touched this process; an explicit
            // off would claim a system-managed process, so disable is a no-op.
            None if !enable => return Ok(()),
            None => {
                let handle = open_verified_process(pid, creation_100ns, PROCESS_SET_INFORMATION)?;
                let (current, _, _) = read_eco(&handle)?;
                self.eco.insert(
                    key,
                    EcoRecord {
                        original: current,
                        prev: Some(current),
                        written: desired,
                    },
                );
            }
        }
        self.queue(PendingOp::Eco { key, desired })
    }

    pub fn trim_working_set(pid: u32, creation_100ns: u64) -> io::Result<()> {
        let handle = open_verified_process(
            pid,
            creation_100ns,
            PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA,
        )?;
        if unsafe { EmptyWorkingSet(handle.as_raw()) } == 0
            && unsafe { SetProcessWorkingSetSizeEx(handle.as_raw(), -1, -1, 0) } == 0
        {
            return Err(last_os_error());
        }
        Ok(())
    }

    pub fn restore_priority_key(&mut self, pid: u32, creation_100ns: u64) {
        let key = (pid, creation_100ns);
        if self
            .priorities
            .get(&key)
            .is_some_and(|r| r.written != r.original || r.prev.is_some())
        {
            let _ = self.queue(PendingOp::RestorePriority { key });
        } else {
            self.forget_priority(key);
        }
    }

    pub fn restore_key(&mut self, pid: u32, creation_100ns: u64) {
        let key = (pid, creation_100ns);
        self.restore_priority_key(pid, creation_100ns);
        if self
            .eco
            .get(&key)
            .is_some_and(|r| r.written != r.original || r.prev.is_some())
        {
            let _ = self.queue(PendingOp::RestoreEco { key });
        } else {
            self.forget_eco(key);
        }
    }

    /// Snapshot absence is not proof of death. Only a verified gone process
    /// or an identity mismatch drops a record; access denied keeps it.
    pub fn retain_keys(&mut self, mut keep: impl FnMut(&Key) -> bool) {
        let keys: HashSet<Key> = self
            .priorities
            .keys()
            .chain(self.eco.keys())
            .copied()
            .collect();
        for key in keys {
            if !keep(&key)
                && matches!(open_verified_process(key.0, key.1, 0), Err(e) if process_gone(&e))
            {
                self.forget_priority(key);
                self.forget_eco(key);
            }
        }
        let _ = self.sync_journal();
    }

    pub fn activate_high_performance(&mut self) -> io::Result<bool> {
        let current = active_scheme()?;
        if let Some(rec) = self.scheme {
            if current == rec.written {
                return Ok(true);
            }
            if restore_decision(&current, &rec.original, rec.prev.as_ref(), &rec.written)
                == RestoreDecision::Foreign
            {
                self.scheme = None;
            }
        }
        match &mut self.scheme {
            Some(rec) => {
                if rec.prev.is_none() {
                    rec.prev = Some(current);
                }
                rec.written = GUID_HIGH_PERFORMANCE;
            }
            None => {
                if current == GUID_HIGH_PERFORMANCE || current == GUID_ULTIMATE_PERFORMANCE {
                    return Ok(false);
                }
                self.scheme = Some(SchemeRecord {
                    original: current,
                    prev: Some(current),
                    written: GUID_HIGH_PERFORMANCE,
                });
            }
        }
        self.sync_journal()?;
        let rc = unsafe { PowerSetActiveScheme(ptr::null_mut(), &GUID_HIGH_PERFORMANCE) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        if let Some(rec) = &mut self.scheme {
            rec.prev = None;
        }
        Ok(true)
    }

    fn restore_power_scheme(&mut self) -> io::Result<()> {
        let Some(rec) = self.scheme else {
            return Ok(());
        };
        let current = active_scheme()?;
        if restore_decision(&current, &rec.original, rec.prev.as_ref(), &rec.written)
            == RestoreDecision::Restore
        {
            let rc = unsafe { PowerSetActiveScheme(ptr::null_mut(), &rec.original) };
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
        }
        self.scheme = None;
        Ok(())
    }

    pub fn restore_all(&mut self) -> io::Result<()> {
        self.pending.clear();
        self.batch = false;
        for key in self.priorities.keys().copied().collect::<Vec<_>>() {
            self.pending.push(PendingOp::RestorePriority { key });
        }
        for key in self.eco.keys().copied().collect::<Vec<_>>() {
            self.pending.push(PendingOp::RestoreEco { key });
        }
        let processes = self.commit();
        let scheme = self.restore_power_scheme();
        // Failed restores are still in the maps, so this prune keeps them
        // pending in the journal for the next start.
        let journal = self.sync_journal();
        let remaining = self.priorities.len() + self.eco.len() + usize::from(self.scheme.is_some());
        if processes.is_ok() && scheme.is_ok() && journal.is_ok() && remaining == 0 {
            return Ok(());
        }

        let mut message = format!("{remaining} tweak record(s) still pending");
        let mut kind = None;
        for (operation, result) in [
            ("process tweaks", processes),
            ("power scheme", scheme),
            ("tweaks journal sync", journal),
        ] {
            if let Err(e) = result {
                kind.get_or_insert(e.kind());
                message.push_str(&format!("; {operation}: {e}"));
            }
        }
        Err(io::Error::new(
            kind.unwrap_or(io::ErrorKind::Other),
            message,
        ))
    }

    pub fn finish(mut self) -> io::Result<()> {
        // Include the drop-time retry in the reported shutdown result.
        let result = self.restore_all().or_else(|_| self.restore_all());
        self.finished = true;
        result
    }
}

impl Drop for ProcessTweaks {
    fn drop(&mut self) {
        if !self.finished {
            if let Err(e) = self.restore_all() {
                eprintln!("syszen: failed to restore tweaks on drop: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn creation_identity_must_match_exactly() {
        assert!(creation_matches(123, 123));
        assert!(!creation_matches(123, 124));
        assert!(!creation_matches(0, 0));
    }

    #[test]
    fn applied_eco_cache_only_hits_same_state() {
        let mut eco = HashMap::new();
        eco.insert((7, 99), EcoState::ON);
        assert!(eco_already_applied(&eco, (7, 99), EcoState::ON));
        assert!(!eco_already_applied(&eco, (7, 99), EcoState::OFF));
        // A missing EcoQoS record is unknown, never assumed off.
        assert!(!eco_already_applied(&eco, (8, 99), EcoState::OFF));
    }

    #[test]
    fn priority_rank_orders_clamps() {
        assert!(priority_rank(IDLE_PRIORITY_CLASS) < priority_rank(BELOW_NORMAL_PRIORITY_CLASS));
        assert!(
            priority_rank(BELOW_NORMAL_PRIORITY_CLASS) < priority_rank(ABOVE_NORMAL_PRIORITY_CLASS)
        );
        assert!(priority_at_least(
            HIGH_PRIORITY_CLASS,
            ABOVE_NORMAL_PRIORITY_CLASS
        ));
        assert!(priority_at_least(
            REALTIME_PRIORITY_CLASS,
            ABOVE_NORMAL_PRIORITY_CLASS
        ));
        assert!(!priority_at_least(
            NORMAL_PRIORITY_CLASS,
            ABOVE_NORMAL_PRIORITY_CLASS
        ));
        assert!(priority_at_most(
            IDLE_PRIORITY_CLASS,
            BELOW_NORMAL_PRIORITY_CLASS
        ));
        assert!(!priority_at_most(
            NORMAL_PRIORITY_CLASS,
            BELOW_NORMAL_PRIORITY_CLASS
        ));
    }

    #[test]
    fn eco_bits_preserve_other_mechanisms() {
        let timer = PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
        assert_eq!(
            apply_eco_bits(timer, timer, EcoState::ON),
            (timer | 1, timer | 1)
        );
        assert_eq!(
            apply_eco_bits(timer | 1, timer | 1, EcoState::OFF),
            (timer | 1, timer)
        );
        // Restoring a system-managed original clears only the exec bit.
        assert_eq!(
            apply_eco_bits(timer | 1, timer | 1, EcoState::default()),
            (timer, timer)
        );
        assert_eq!(eco_from_masks(0, 0), EcoState::default());
        assert_eq!(eco_from_masks(1, 0), EcoState::OFF);
    }

    #[test]
    fn restore_decision_covers_both_crash_windows() {
        // Crash after journal before the OS call sees prev; after the call,
        // written. The original is settled, anything else is foreign.
        assert_eq!(
            restore_decision(&2, &2, Some(&2), &1),
            RestoreDecision::Settled
        );
        assert_eq!(
            restore_decision(&3, &2, Some(&3), &1),
            RestoreDecision::Restore
        );
        assert_eq!(
            restore_decision(&1, &2, Some(&3), &1),
            RestoreDecision::Restore
        );
        assert_eq!(
            restore_decision(&9, &2, Some(&3), &1),
            RestoreDecision::Foreign
        );
        assert_eq!(restore_decision(&9, &2, None, &1), RestoreDecision::Foreign);
    }

    #[test]
    fn journal_roundtrip_and_rejects_malformed() {
        let mut priorities = HashMap::new();
        priorities.insert(
            (7, 99),
            PriorityRecord {
                original: 0x20,
                prev: Some(0x20),
                written: 0x40,
            },
        );
        priorities.insert(
            (8, 100),
            PriorityRecord {
                original: 0x20,
                prev: None,
                written: 0x20,
            },
        );
        let mut eco = HashMap::new();
        eco.insert(
            (7, 99),
            EcoRecord {
                original: EcoState::default(),
                prev: None,
                written: EcoState::ON,
            },
        );
        let scheme = Some(SchemeRecord {
            original: GUID_BALANCED,
            prev: Some(GUID_BALANCED),
            written: GUID_HIGH_PERFORMANCE,
        });
        let bytes = serialize_journal(&priorities, &eco, scheme).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        // The settled priority record is not journaled.
        assert!(!text.contains("p\t8\t"));
        let parsed = parse_journal(&text).unwrap();
        assert_eq!(parsed.priorities.len(), 1);
        assert_eq!(parsed.priorities[&(7, 99)].written, 0x40);
        assert_eq!(parsed.eco[&(7, 99)].original, EcoState::default());
        assert_eq!(parsed.scheme.unwrap().original, GUID_BALANCED);
        assert!(parse_journal(&text.replace("p\t7", "p\t0")).is_none());
        assert!(parse_journal(&format!("{text}p\t7\t99\t32\t-\t64\n")).is_none());
        assert!(parse_journal(&text.replace("\t64\n", "\t999\n")).is_none());
        assert!(parse_journal("syszen-tweaks\t1\n").is_none());
        assert!(parse_journal(&text.replace('\n', "\r\n")).is_none());
        assert!(serialize_journal(&HashMap::new(), &HashMap::new(), None).is_none());
    }

    #[test]
    fn journal_sync_coalesces_and_prunes() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "syszen-tweaks-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let path = dir.join("tweaks.tsv");
        let mut tweaks = ProcessTweaks::default();
        tweaks.journal_path = Some(path.clone());
        tweaks.priorities.insert(
            (7, 99),
            PriorityRecord {
                original: 0x20,
                prev: Some(0x20),
                written: 0x40,
            },
        );
        tweaks.sync_journal().unwrap();
        assert!(path.exists());
        // Unchanged state does not touch the file again.
        fs::remove_file(&path).unwrap();
        tweaks.sync_journal().unwrap();
        assert!(!path.exists());
        tweaks.priorities.clear();
        tweaks.sync_journal().unwrap();
        assert!(!path.exists());
        drop(tweaks);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn restore_all_reports_and_retries_failed_journal_removal() {
        let path =
            std::env::temp_dir().join(format!("syszen-tweaks-remove-test-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let cached = b"previous journal";
        let mut tweaks = ProcessTweaks::default();
        tweaks.journal_path = Some(path.clone());
        tweaks.journal_cache = Some(cached.to_vec());

        let first = tweaks.restore_all();
        let retained_cache = tweaks.journal_cache.clone();
        fs::remove_dir(&path).unwrap();
        fs::write(&path, cached).unwrap();
        let retry = tweaks.restore_all();
        let removed = !path.exists();
        if !removed {
            fs::remove_file(&path).unwrap();
        }

        assert!(first
            .unwrap_err()
            .to_string()
            .contains("tweaks journal sync"));
        assert_eq!(retained_cache.as_deref(), Some(cached.as_slice()));
        retry.unwrap();
        assert!(removed);
        assert!(tweaks.journal_cache.is_none());
    }

    #[test]
    fn restore_all_keeps_failed_process_record_for_retry() {
        let key = (7, 0);
        let record = PriorityRecord {
            original: NORMAL_PRIORITY_CLASS,
            prev: None,
            written: HIGH_PRIORITY_CLASS,
        };
        let mut tweaks = ProcessTweaks::default();
        tweaks.priorities.insert(key, record);
        for _ in 0..2 {
            let error = tweaks.restore_all().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error
                .to_string()
                .contains("1 tweak record(s) still pending"));
            assert_eq!(tweaks.priorities.get(&key), Some(&record));
        }
        tweaks.priorities.clear();
        tweaks.finish().unwrap();
    }
}
