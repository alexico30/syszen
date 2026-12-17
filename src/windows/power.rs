use super::ffi::*;
use std::collections::HashMap;
use std::io;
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

pub struct PowerSchemeGuard {
    original: GUID,
    changed: bool,
}

impl PowerSchemeGuard {
    pub fn activate_high_performance() -> io::Result<Self> {
        let mut ptr_guid: *mut GUID = ptr::null_mut();
        let rc = unsafe { PowerGetActiveScheme(ptr::null_mut(), &mut ptr_guid) };
        if rc != 0 || ptr_guid.is_null() {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let original = unsafe { *ptr_guid };
        unsafe { LocalFree(ptr_guid as *mut _) };
        if original == GUID_HIGH_PERFORMANCE || original == GUID_ULTIMATE_PERFORMANCE {
            return Ok(Self {
                original,
                changed: false,
            });
        }
        let set_rc = unsafe { PowerSetActiveScheme(ptr::null_mut(), &GUID_HIGH_PERFORMANCE) };
        if set_rc == 0 {
            Ok(Self {
                original,
                changed: true,
            })
        } else {
            Err(io::Error::from_raw_os_error(set_rc as i32))
        }
    }
}

impl Drop for PowerSchemeGuard {
    fn drop(&mut self) {
        if self.changed {
            unsafe { PowerSetActiveScheme(ptr::null_mut(), &self.original) };
            self.changed = false;
        }
    }
}

#[derive(Default)]
pub struct ProcessTweaks {
    saved_priorities: HashMap<(u32, u64), u32>,
    applied_priorities: HashMap<(u32, u64), u32>,
    ecoqos_applied: HashMap<(u32, u64), bool>,
}

fn creation_matches(expected: u64, actual: u64) -> bool {
    expected != 0 && expected == actual
}

fn priority_already_applied(
    applied: &HashMap<(u32, u64), u32>,
    key: (u32, u64),
    priority_class: u32,
) -> bool {
    applied.get(&key) == Some(&priority_class)
}

fn eco_qos_already_applied(
    applied: &HashMap<(u32, u64), bool>,
    key: (u32, u64),
    enable: bool,
) -> bool {
    match applied.get(&key) {
        Some(&current) => current == enable,
        None => !enable,
    }
}

fn priority_rank(priority_class: u32) -> u8 {
    match priority_class {
        0x0000_0040 => 0, // IDLE_PRIORITY_CLASS
        0x0000_4000 => 1, // BELOW_NORMAL_PRIORITY_CLASS
        0x0000_0020 => 2, // NORMAL_PRIORITY_CLASS
        0x0000_8000 => 3, // ABOVE_NORMAL_PRIORITY_CLASS
        0x0000_0080 => 4, // HIGH_PRIORITY_CLASS
        0x0000_0100 => 5, // REALTIME_PRIORITY_CLASS
        _ => 2,
    }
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

impl ProcessTweaks {
    pub fn set_priority_saved(
        &mut self,
        pid: u32,
        creation_100ns: u64,
        priority_class: u32,
    ) -> io::Result<()> {
        let key = (pid, creation_100ns);
        if priority_already_applied(&self.applied_priorities, key, priority_class) {
            return Ok(());
        }
        let handle = open_verified_process(pid, creation_100ns, PROCESS_SET_INFORMATION)?;
        if let std::collections::hash_map::Entry::Vacant(e) = self.saved_priorities.entry(key) {
            let cur = unsafe { GetPriorityClass(handle.as_raw()) };
            if cur != 0 {
                e.insert(cur);
            }
        }
        if unsafe { SetPriorityClass(handle.as_raw(), priority_class) } == 0 {
            return Err(last_os_error());
        }
        self.applied_priorities.insert(key, priority_class);
        Ok(())
    }

    pub fn set_priority_saved_stronger_or_equal(
        &mut self,
        pid: u32,
        creation_100ns: u64,
        priority_class: u32,
    ) -> io::Result<()> {
        let key = (pid, creation_100ns);
        if let Some(&applied) = self.applied_priorities.get(&key) {
            if priority_rank(applied) < priority_rank(priority_class) {
                return Ok(());
            }
        }
        self.set_priority_saved(pid, creation_100ns, priority_class)
    }

    pub fn set_eco_qos(&mut self, pid: u32, creation_100ns: u64, enable: bool) -> io::Result<()> {
        if eco_qos_already_applied(&self.ecoqos_applied, (pid, creation_100ns), enable) {
            return Ok(());
        }
        self.apply_eco_qos(pid, creation_100ns, enable)
    }

    fn apply_eco_qos(&mut self, pid: u32, creation_100ns: u64, enable: bool) -> io::Result<()> {
        let handle = open_verified_process(pid, creation_100ns, PROCESS_SET_INFORMATION)?;
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: if enable {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            } else {
                0
            },
            StateMask: if enable {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            } else {
                0
            },
        };
        let ok = unsafe {
            SetProcessInformation(
                handle.as_raw(),
                PROCESS_POWER_THROTTLING,
                (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
                core::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_os_error());
        }
        if enable {
            self.ecoqos_applied.insert((pid, creation_100ns), true);
        } else {
            self.ecoqos_applied.remove(&(pid, creation_100ns));
        }
        Ok(())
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
        self.applied_priorities.remove(&(pid, creation_100ns));
        let Some(orig) = self.saved_priorities.remove(&(pid, creation_100ns)) else {
            return;
        };
        if let Ok(handle) = open_verified_process(pid, creation_100ns, PROCESS_SET_INFORMATION) {
            unsafe { SetPriorityClass(handle.as_raw(), orig) };
        }
    }

    pub fn restore_key(&mut self, pid: u32, creation_100ns: u64) {
        self.restore_priority_key(pid, creation_100ns);
        let _ = self.set_eco_qos(pid, creation_100ns, false);
    }

    pub fn retain_keys(&mut self, mut keep: impl FnMut(&(u32, u64)) -> bool) {
        self.saved_priorities.retain(|key, _| keep(key));
        self.applied_priorities.retain(|key, _| keep(key));
        self.ecoqos_applied.retain(|key, _| keep(key));
    }

    pub fn restore_all(&mut self) {
        let priorities = std::mem::take(&mut self.saved_priorities);
        self.applied_priorities.clear();
        for ((pid, creation), orig) in priorities {
            if let Ok(handle) = open_verified_process(pid, creation, PROCESS_SET_INFORMATION) {
                unsafe { SetPriorityClass(handle.as_raw(), orig) };
            }
        }
        let eco = std::mem::take(&mut self.ecoqos_applied);
        for ((pid, creation), _) in eco {
            let _ = self.apply_eco_qos(pid, creation, false);
        }
    }
}

impl Drop for ProcessTweaks {
    fn drop(&mut self) {
        self.restore_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creation_identity_must_match_exactly() {
        assert!(creation_matches(123, 123));
        assert!(!creation_matches(123, 124));
        assert!(!creation_matches(0, 0));
    }

    #[test]
    fn applied_state_cache_only_hits_same_state() {
        let mut priorities = HashMap::new();
        priorities.insert((7, 99), ABOVE_NORMAL_PRIORITY_CLASS);
        assert!(priority_already_applied(
            &priorities,
            (7, 99),
            ABOVE_NORMAL_PRIORITY_CLASS
        ));
        assert!(!priority_already_applied(
            &priorities,
            (7, 99),
            BELOW_NORMAL_PRIORITY_CLASS
        ));
        assert!(!priority_already_applied(
            &priorities,
            (7, 100),
            ABOVE_NORMAL_PRIORITY_CLASS
        ));

        let mut eco = HashMap::new();
        eco.insert((7, 99), true);
        assert!(eco_qos_already_applied(&eco, (7, 99), true));
        assert!(!eco_qos_already_applied(&eco, (7, 99), false));
        assert!(eco_qos_already_applied(&eco, (8, 99), false));
    }

    #[test]
    fn priority_rank_orders_clamps() {
        assert!(priority_rank(IDLE_PRIORITY_CLASS) < priority_rank(BELOW_NORMAL_PRIORITY_CLASS));
        assert!(
            priority_rank(BELOW_NORMAL_PRIORITY_CLASS) < priority_rank(ABOVE_NORMAL_PRIORITY_CLASS)
        );
    }
}
