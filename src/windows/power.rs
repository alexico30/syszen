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
    ecoqos_applied: HashMap<(u32, u64), bool>,
}

impl ProcessTweaks {
    pub fn set_priority_saved(
        &mut self,
        pid: u32,
        creation_100ns: u64,
        priority_class: u32,
    ) -> io::Result<()> {
        let raw = unsafe {
            OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, 0, pid)
        };
        let Some(handle) = OwnedHandle::from_raw(raw) else {
            return Err(last_os_error());
        };
        let key = (pid, creation_100ns);
        if !self.saved_priorities.contains_key(&key) {
            let cur = unsafe { GetPriorityClass(handle.as_raw()) };
            if cur != 0 {
                self.saved_priorities.insert(key, cur);
            }
        }
        if unsafe { SetPriorityClass(handle.as_raw(), priority_class) } == 0 {
            return Err(last_os_error());
        }
        Ok(())
    }

    pub fn set_eco_qos(&mut self, pid: u32, creation_100ns: u64, enable: bool) -> io::Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        let Some(handle) = OwnedHandle::from_raw(raw) else {
            return Err(last_os_error());
        };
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

    pub fn trim_working_set(pid: u32) -> io::Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA, 0, pid) };
        let Some(handle) = OwnedHandle::from_raw(raw) else {
            return Err(last_os_error());
        };
        if unsafe { EmptyWorkingSet(handle.as_raw()) } == 0 {
            if unsafe { SetProcessWorkingSetSizeEx(handle.as_raw(), -1, -1, 0) } == 0 {
                return Err(last_os_error());
            }
        }
        Ok(())
    }

    pub fn restore_priority_key(&mut self, pid: u32, creation_100ns: u64) {
        let Some(orig) = self.saved_priorities.remove(&(pid, creation_100ns)) else {
            return;
        };
        if let Some(h) = OwnedHandle::from_raw(unsafe {
            OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, 0, pid)
        }) {
            let (mut cr, mut ex, mut kn, mut us) = (
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
            );
            if unsafe { GetProcessTimes(h.as_raw(), &mut cr, &mut ex, &mut kn, &mut us) } != 0
                && cr.as_u64() == creation_100ns
            {
                unsafe { SetPriorityClass(h.as_raw(), orig) };
            }
        }
    }

    pub fn restore_all(&mut self) {
        let priorities = std::mem::take(&mut self.saved_priorities);
        for ((pid, _), orig) in priorities {
            if let Some(h) =
                OwnedHandle::from_raw(unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) })
            {
                unsafe { SetPriorityClass(h.as_raw(), orig) };
            }
        }
        let eco = std::mem::take(&mut self.ecoqos_applied);
        for ((pid, creation), _) in eco {
            let _ = self.set_eco_qos(pid, creation, false);
        }
    }
}

impl Drop for ProcessTweaks {
    fn drop(&mut self) {
        self.restore_all();
    }
}
