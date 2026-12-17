// Привилегированный helper syszen: process_madvise, zram и gaming HW boost.
// Только std и syszen; все ошибки обрабатываются без паник.

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use syszen::procfs::{read_pid_starttime, read_pid_uid};
    use syszen::proto::{
        GpuProfile, HelperCmd, HelperRequest, HelperResponse, HELPER_MADV_CHUNK_BYTES,
        HELPER_MAX_IOV, HELPER_MAX_MADV_BYTES, HELPER_SOCKET_PATH, HW_FLAG_ACTIVE,
        HW_FLAG_DMA_LATENCY, HW_FLAG_EPP_PERF, HW_FLAG_GPU_BOOST, HW_FLAG_THP_DEFRAG,
        HW_FLAG_WATERMARK,
    };
    use syszen::sys::{
        open_raw_fd, owned_fd_write_i32, peer_cred, process_madvise_slices, seqpacket_accept,
        seqpacket_listen, seqpacket_recv_fd, seqpacket_send_fd, Epoll, EpollEvent, SignalFd,
        EPOLLERR, EPOLLHUP, EPOLLIN, MADV_COLD, MADV_PAGEOUT, O_CLOEXEC, O_RDWR, SIGINT, SIGTERM,
    };

    const TOKEN_LISTEN: u64 = 1;
    const TOKEN_SIGNAL: u64 = 2;

    const EPERM: i32 = 1;
    const ESRCH: i32 = 3;
    const EIO: i32 = 5;
    const EINVAL: i32 = 22;
    const EOPNOTSUPP: i32 = 95;

    const MIN_ANON_REGION_BYTES: usize = 1024 * 1024;
    const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(60);

    const WATERMARK_PATH: &str = "/proc/sys/vm/watermark_scale_factor";
    const THP_DEFRAG_PATH: &str = "/sys/kernel/mm/transparent_hugepage/defrag";
    const DMA_LATENCY_PATH: &str = "/dev/cpu_dma_latency";
    const ZRAM_MM_STAT: &str = "/sys/block/zram0/mm_stat";
    const ZRAM_COMPACT: &str = "/sys/block/zram0/compact";
    const ZRAM_IDLE: &str = "/sys/block/zram0/idle";
    const ZRAM_RECOMPRESS: &str = "/sys/block/zram0/recompress";
    const ZRAM_RECOMP_ALGORITHM: &str = "/sys/block/zram0/recomp_algorithm";

    fn errno(error: &io::Error) -> i32 {
        error.raw_os_error().unwrap_or(EIO)
    }

    fn read_trim(path: &Path) -> Option<String> {
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_owned())
    }

    fn write_value(path: &Path, value: &str) -> io::Result<()> {
        fs::write(path, format!("{value}\n"))
    }

    fn epp_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let Ok(entries) = fs::read_dir("/sys/devices/system/cpu/cpufreq") else {
            return paths;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(suffix) = name.strip_prefix("policy") else {
                continue;
            };
            if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
                continue;
            }
            let path = entry.path().join("energy_performance_preference");
            if path.exists() {
                paths.push(path);
            }
        }
        paths.sort();
        paths
    }

    fn amd_gpu_devices() -> Vec<PathBuf> {
        let mut devices = Vec::new();
        let Ok(entries) = fs::read_dir("/sys/class/drm") else {
            return devices;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(suffix) = name.strip_prefix("card") else {
                continue;
            };
            if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
                continue;
            }
            let device = entry.path().join("device");
            if read_trim(&device.join("vendor")).as_deref() != Some("0x1002") {
                continue;
            }
            if !device.join("pp_power_profile_mode").exists() {
                continue;
            }
            if !device.join("power_dpm_force_performance_level").exists() {
                continue;
            }
            devices.push(device);
        }
        devices.sort();
        devices
    }

    fn parse_thp_defrag_mode(text: &str) -> Option<String> {
        for token in text.split_whitespace() {
            if let Some(value) = token
                .strip_prefix('[')
                .and_then(|token| token.strip_suffix(']'))
            {
                return Some(value.to_string());
            }
        }
        let trimmed = text.trim();
        (!trimmed.is_empty() && !trimmed.contains(char::is_whitespace)).then(|| trimmed.to_string())
    }

    fn parse_pp_active_index(text: &str) -> Option<String> {
        for line in text.lines() {
            if !line.contains('*') {
                continue;
            }
            let token = line.split_whitespace().next()?;
            if let Ok(index) = token.parse::<u8>() {
                return Some(index.to_string());
            }
        }
        None
    }

    fn parse_fdinfo_pid(text: &str) -> Option<i32> {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Pid:") {
                if let Ok(pid) = rest.trim().parse::<i32>() {
                    return (pid > 0).then_some(pid);
                }
                return None;
            }
        }
        None
    }

    fn pidfd_matches_pid(pidfd: i32, expected_pid: i32) -> bool {
        if pidfd < 0 || expected_pid <= 1 {
            return false;
        }
        let Ok(info) = fs::read_to_string(format!("/proc/self/fdinfo/{pidfd}")) else {
            return false;
        };
        parse_fdinfo_pid(&info) == Some(expected_pid)
    }

    fn should_restore(current: Option<&str>, written: Option<&str>) -> bool {
        matches!((current, written), (Some(current), Some(written)) if current == written)
    }

    type SavedGpu = (PathBuf, String, String, Option<String>, Option<String>);

    struct HwBoostGuard {
        saved_epp: Vec<(PathBuf, String, Option<String>)>,
        saved_gpu: Vec<SavedGpu>,
        saved_watermark: Option<String>,
        written_watermark: Option<String>,
        saved_thp_defrag: Option<String>,
        written_thp_defrag: Option<String>,
        dma_latency_fd: Option<OwnedFd>,
        active_owner_uid: Option<u32>,
        last_heartbeat: Instant,
        epp_saved: bool,
        gpu_saved: bool,
        watermark_saved: bool,
        thp_saved: bool,
    }

    impl HwBoostGuard {
        fn new() -> Self {
            Self {
                saved_epp: Vec::new(),
                saved_gpu: Vec::new(),
                saved_watermark: None,
                written_watermark: None,
                saved_thp_defrag: None,
                written_thp_defrag: None,
                dma_latency_fd: None,
                active_owner_uid: None,
                last_heartbeat: Instant::now(),
                epp_saved: false,
                gpu_saved: false,
                watermark_saved: false,
                thp_saved: false,
            }
        }

        fn owner_conflict(&self, uid: u32) -> bool {
            matches!(self.active_owner_uid, Some(owner) if owner != uid && uid != 0)
        }

        fn ensure_epp_saved(&mut self) {
            if self.epp_saved {
                return;
            }
            self.epp_saved = true;
            for path in epp_paths() {
                if let Some(value) = read_trim(&path) {
                    self.saved_epp.push((path, value, None));
                }
            }
        }

        fn ensure_gpu_saved(&mut self) {
            if self.gpu_saved {
                return;
            }
            self.gpu_saved = true;
            for device in amd_gpu_devices() {
                let Some(level) = read_trim(&device.join("power_dpm_force_performance_level"))
                else {
                    continue;
                };
                let Ok(profile_text) = fs::read_to_string(device.join("pp_power_profile_mode"))
                else {
                    continue;
                };
                let Some(active_index) = parse_pp_active_index(&profile_text) else {
                    continue;
                };
                self.saved_gpu
                    .push((device, level, active_index, None, None));
            }
        }

        fn ensure_watermark_saved(&mut self) {
            if self.watermark_saved {
                return;
            }
            self.watermark_saved = true;
            self.saved_watermark = read_trim(Path::new(WATERMARK_PATH));
        }

        fn ensure_thp_saved(&mut self) {
            if self.thp_saved {
                return;
            }
            self.thp_saved = true;
            self.saved_thp_defrag =
                read_trim(Path::new(THP_DEFRAG_PATH)).and_then(|text| parse_thp_defrag_mode(&text));
        }

        fn restore_epp(&mut self) {
            for (path, value, written) in std::mem::take(&mut self.saved_epp) {
                if should_restore(read_trim(&path).as_deref(), written.as_deref()) {
                    let _ = write_value(&path, &value);
                }
            }
            self.epp_saved = false;
        }

        fn restore_gpu(&mut self) {
            for (device, level, active_index, written_level, written_profile) in
                std::mem::take(&mut self.saved_gpu)
            {
                let profile_path = device.join("pp_power_profile_mode");
                let current_profile = fs::read_to_string(&profile_path)
                    .ok()
                    .and_then(|text| parse_pp_active_index(&text));
                if should_restore(current_profile.as_deref(), written_profile.as_deref()) {
                    let _ = write_value(&profile_path, &active_index);
                }
                let level_path = device.join("power_dpm_force_performance_level");
                if should_restore(read_trim(&level_path).as_deref(), written_level.as_deref()) {
                    let _ = write_value(&level_path, &level);
                }
            }
            self.gpu_saved = false;
        }

        fn restore_watermark(&mut self) {
            let written_watermark = self.written_watermark.take();
            if let Some(value) = self.saved_watermark.take() {
                if should_restore(
                    read_trim(Path::new(WATERMARK_PATH)).as_deref(),
                    written_watermark.as_deref(),
                ) {
                    let _ = write_value(Path::new(WATERMARK_PATH), &value);
                }
            }
            self.watermark_saved = false;
        }

        fn restore_thp_defrag(&mut self) {
            if let Some(written) = self.written_thp_defrag.take() {
                let current = read_trim(Path::new(THP_DEFRAG_PATH))
                    .and_then(|text| parse_thp_defrag_mode(&text));
                if current.as_deref() == Some(written.as_str()) {
                    if let Some(saved) = self.saved_thp_defrag.take() {
                        let _ = write_value(Path::new(THP_DEFRAG_PATH), &saved);
                    }
                }
            }
            self.saved_thp_defrag = None;
            self.thp_saved = false;
        }

        fn apply_dma_latency(&mut self, latency_us: i32) -> io::Result<()> {
            let value = latency_us.clamp(0, 1000);
            if let Some(fd) = &self.dma_latency_fd {
                return owned_fd_write_i32(fd, value);
            }
            let fd = open_raw_fd(DMA_LATENCY_PATH, O_RDWR | O_CLOEXEC, 0)?;
            owned_fd_write_i32(&fd, value)?;
            self.dma_latency_fd = Some(fd);
            Ok(())
        }

        fn apply(&mut self, req: &HelperRequest, uid: u32) -> io::Result<()> {
            let previous_owner = self.active_owner_uid;
            self.active_owner_uid = Some(uid);
            self.last_heartbeat = Instant::now();

            let mut first_error: Option<io::Error> = None;
            let mut note = |result: io::Result<()>| {
                if first_error.is_none() {
                    if let Err(error) = result {
                        first_error = Some(error);
                    }
                }
            };

            if req.flags & HW_FLAG_EPP_PERF != 0 {
                self.ensure_epp_saved();
                for (path, _saved, written) in &mut self.saved_epp {
                    match write_value(path, "performance") {
                        Ok(()) => *written = Some("performance".to_string()),
                        Err(error) => note(Err(error)),
                    }
                }
            } else if self.epp_saved {
                self.restore_epp();
            }

            if req.flags & HW_FLAG_GPU_BOOST != 0 {
                self.ensure_gpu_saved();
                let profile_index = (GpuProfile::from_u64(req.arg0) as u8).to_string();
                for (device, _level, _index, written_level, written_profile) in &mut self.saved_gpu
                {
                    match write_value(&device.join("power_dpm_force_performance_level"), "manual") {
                        Ok(()) => *written_level = Some("manual".to_string()),
                        Err(error) => note(Err(error)),
                    }
                    match write_value(&device.join("pp_power_profile_mode"), &profile_index) {
                        Ok(()) => *written_profile = Some(profile_index.clone()),
                        Err(error) => note(Err(error)),
                    }
                }
            } else if self.gpu_saved {
                self.restore_gpu();
            }

            if req.flags & HW_FLAG_WATERMARK != 0 {
                self.ensure_watermark_saved();
                if self.saved_watermark.is_some() {
                    let value = req.watermark_scale.clamp(10, 200).to_string();
                    match write_value(Path::new(WATERMARK_PATH), &value) {
                        Ok(()) => self.written_watermark = Some(value),
                        Err(error) => note(Err(error)),
                    }
                } else {
                    note(Err(io::Error::from(io::ErrorKind::NotFound)));
                }
            } else if self.watermark_saved {
                self.restore_watermark();
            }

            if req.flags & HW_FLAG_THP_DEFRAG != 0 {
                self.ensure_thp_saved();
                // Only synchronous-compaction modes are changed. An explicit
                // madvise/never policy belongs to the administrator.
                if matches!(self.saved_thp_defrag.as_deref(), Some("always" | "defer"))
                    && self.written_thp_defrag.is_none()
                {
                    match write_value(Path::new(THP_DEFRAG_PATH), "defer+madvise") {
                        Ok(()) => {
                            self.written_thp_defrag = Some("defer+madvise".to_string());
                        }
                        Err(error) => note(Err(error)),
                    }
                }
            } else if self.written_thp_defrag.is_some() {
                self.restore_thp_defrag();
            }

            if req.flags & HW_FLAG_DMA_LATENCY != 0 {
                note(self.apply_dma_latency(req.dma_latency_us));
            } else {
                let _ = self.dma_latency_fd.take();
            }

            drop(note);
            self.finish_apply(previous_owner, first_error)
        }

        #[cfg(test)]
        fn has_applied_state(&self) -> bool {
            self.dma_latency_fd.is_some()
                || self.written_watermark.is_some()
                || self.written_thp_defrag.is_some()
                || self
                    .saved_epp
                    .iter()
                    .any(|(_, _, written)| written.is_some())
                || self
                    .saved_gpu
                    .iter()
                    .any(|(_, _, _, level, profile)| level.is_some() || profile.is_some())
        }

        fn finish_apply(
            &mut self,
            previous_owner: Option<u32>,
            first_error: Option<io::Error>,
        ) -> io::Result<()> {
            if let Some(error) = first_error {
                // A failed first apply must remain atomic: roll back any partial
                // changes and release ownership so the caller never has un-tracked
                // hardware knobs stuck until heartbeat timeout.
                if previous_owner.is_none() {
                    self.restore();
                }
                return Err(error);
            }
            Ok(())
        }

        fn restore(&mut self) {
            // Restore only values that still carry what syszen wrote. If an
            // administrator or another tool changed a knob after apply, that
            // newer value wins instead of being overwritten by our snapshot.
            self.restore_epp();
            self.restore_gpu();
            self.restore_watermark();
            self.restore_thp_defrag();
            let _ = self.dma_latency_fd.take();
            self.active_owner_uid = None;
        }

        fn check_heartbeat_timeout(&mut self) {
            if self.active_owner_uid.is_some() && self.last_heartbeat.elapsed() > HEARTBEAT_TIMEOUT
            {
                self.restore();
            }
        }
    }

    impl Drop for HwBoostGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    fn parse_cold_anon_ranges(maps_text: &str, max_bytes: usize) -> Vec<(usize, usize)> {
        let mut ranges = Vec::new();
        if max_bytes == 0 {
            return ranges;
        }
        let chunk_bytes = HELPER_MADV_CHUNK_BYTES.max(1);
        let mut remaining = max_bytes;

        for line in maps_text.lines() {
            if remaining == 0 {
                break;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [addr_range, perms, _offset, _dev, inode, rest @ ..] = fields.as_slice() else {
                continue;
            };
            if *perms != "rw-p" {
                continue;
            }
            if inode.parse::<u64>().ok() != Some(0) {
                continue;
            }
            match rest.first().copied() {
                None | Some("[heap]") | Some("[anon]") => {}
                Some(path) if path.starts_with("[anon") => {}
                Some(_) => continue,
            }
            let Some((start_text, end_text)) = addr_range.split_once('-') else {
                continue;
            };
            let Ok(start) = usize::from_str_radix(start_text, 16) else {
                continue;
            };
            let Ok(end) = usize::from_str_radix(end_text, 16) else {
                continue;
            };
            if end <= start {
                continue;
            }
            let size = end - start;
            if size < MIN_ANON_REGION_BYTES {
                continue;
            }
            let mut cursor = start;
            while cursor < end && remaining > 0 {
                let len = (end - cursor).min(chunk_bytes).min(remaining);
                if len == 0 {
                    break;
                }
                ranges.push((cursor, len));
                cursor = cursor.saturating_add(len);
                remaining -= len;
            }
        }
        ranges
    }

    fn has_vm_lock(pid: i32) -> bool {
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            return false;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmLck:") {
                let kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                return kb > 0;
            }
        }
        false
    }

    fn handle_madv(
        req: &HelperRequest,
        cred_uid: u32,
        attached_fd: Option<OwnedFd>,
        advice: i32,
    ) -> HelperResponse {
        if req.pid <= 1 {
            return HelperResponse::err(req.cmd, EINVAL);
        }
        let Some(pidfd) = attached_fd else {
            return HelperResponse::err(req.cmd, EINVAL);
        };
        if !pidfd_matches_pid(pidfd.as_raw_fd(), req.pid) {
            return HelperResponse::err(req.cmd, EPERM);
        }
        if cred_uid != 0 && read_pid_uid(req.pid) != Some(cred_uid) {
            return HelperResponse::err(req.cmd, EPERM);
        }
        if read_pid_starttime(req.pid) != Some(req.starttime) {
            return HelperResponse::err(req.cmd, ESRCH);
        }
        if has_vm_lock(req.pid) {
            return HelperResponse::err(req.cmd, EPERM);
        }

        let maps_text = match fs::read_to_string(format!("/proc/{}/maps", req.pid)) {
            Ok(text) => text,
            Err(error) => return HelperResponse::err(req.cmd, errno(&error)),
        };
        let max_bytes = req.max_bytes.min(HELPER_MAX_MADV_BYTES) as usize;
        let ranges = parse_cold_anon_ranges(&maps_text, max_bytes);
        let range_count = ranges.len() as u64;
        let batch_size = HELPER_MAX_IOV.max(1);
        let mut accepted_bytes: u64 = 0;

        for batch in ranges.chunks(batch_size) {
            match process_madvise_slices(pidfd.as_raw_fd(), batch, advice) {
                Ok(bytes) => {
                    accepted_bytes = accepted_bytes.saturating_add(bytes as u64);
                }
                Err(error) => {
                    let mut response = HelperResponse::err(req.cmd, errno(&error));
                    response.bytes = accepted_bytes;
                    response.value = range_count;
                    return response;
                }
            }
        }

        let cmd_enum = HelperCmd::from_u16(req.cmd).unwrap_or(HelperCmd::MadvCold);
        let mut response = HelperResponse::ok(cmd_enum);
        response.bytes = accepted_bytes;
        response.value = range_count;
        response
    }

    fn parse_mm_stat(text: &str) -> Option<(u64, u64)> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let compr_data_size = fields.get(1)?.parse::<u64>().ok()?;
        let mem_used_total = fields.get(2)?.parse::<u64>().ok()?;
        Some((compr_data_size, mem_used_total))
    }

    fn read_mm_stat() -> io::Result<(u64, u64)> {
        let text = fs::read_to_string(ZRAM_MM_STAT)?;
        parse_mm_stat(&text).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    }

    fn handle_zram_compact(req: &HelperRequest) -> HelperResponse {
        // Caller authorization is checked in handle_request.
        let (compr_data_size, mem_used_total) = match read_mm_stat() {
            Ok(values) => values,
            Err(error) => return HelperResponse::err(req.cmd, errno(&error)),
        };

        let mut response = HelperResponse::ok(HelperCmd::ZramCompact);
        response.value = mem_used_total;
        if mem_used_total < compr_data_size.saturating_add(req.max_bytes) {
            return response;
        }

        if let Err(error) = write_value(Path::new(ZRAM_COMPACT), "1") {
            return HelperResponse::err(req.cmd, errno(&error));
        }
        let (_compr_after, mem_after) = match read_mm_stat() {
            Ok(values) => values,
            Err(error) => return HelperResponse::err(req.cmd, errno(&error)),
        };
        let saved_bytes = mem_used_total.saturating_sub(mem_after);
        response.bytes = saved_bytes;
        response.saved_bytes = saved_bytes;
        response.value = mem_after;
        response
    }

    fn has_active_recomp_algorithm(text: &str) -> bool {
        let Some(open) = text.find('[') else {
            return false;
        };
        let Some(rest) = text.get(open + 1..) else {
            return false;
        };
        let Some(close) = rest.find(']') else {
            return false;
        };
        rest.get(..close)
            .map(|name| !name.trim().is_empty())
            .unwrap_or(false)
    }

    fn handle_zram_recompress(req: &HelperRequest) -> HelperResponse {
        let algorithm = match fs::read_to_string(ZRAM_RECOMP_ALGORITHM) {
            Ok(text) => text,
            Err(error) => return HelperResponse::err(req.cmd, errno(&error)),
        };
        if !has_active_recomp_algorithm(&algorithm) {
            return HelperResponse::err(req.cmd, EOPNOTSUPP);
        }
        let before = read_mm_stat().ok().map(|(_, mem)| mem).unwrap_or(0);
        if let Err(error) = write_value(Path::new(ZRAM_IDLE), "all") {
            return HelperResponse::err(req.cmd, errno(&error));
        }
        if let Err(error) = write_value(Path::new(ZRAM_RECOMPRESS), "type=idle") {
            return HelperResponse::err(req.cmd, errno(&error));
        }
        let after = read_mm_stat().ok().map(|(_, mem)| mem).unwrap_or(before);
        let mut response = HelperResponse::ok(HelperCmd::ZramRecompress);
        response.bytes = before.saturating_sub(after);
        response.value = 1;
        response
    }

    fn handle_set_gaming_hw(
        req: &HelperRequest,
        cred_uid: u32,
        guard: &mut HwBoostGuard,
    ) -> HelperResponse {
        if cred_uid != 0 && cred_uid < 1000 {
            return HelperResponse::err(req.cmd, EPERM);
        }
        if guard.owner_conflict(cred_uid) {
            return HelperResponse::err(req.cmd, EPERM);
        }
        if req.flags & HW_FLAG_ACTIVE == 0 {
            guard.restore();
            return HelperResponse::ok(HelperCmd::SetGamingHw);
        }
        match guard.apply(req, cred_uid) {
            Ok(()) => {
                let mut response = HelperResponse::ok(HelperCmd::SetGamingHw);
                response.value = u64::from(req.flags);
                response
            }
            Err(error) => HelperResponse::err(req.cmd, errno(&error)),
        }
    }

    fn authorize_global_action(guard: &mut HwBoostGuard, cred_uid: u32) -> bool {
        if cred_uid != 0 && cred_uid < 1000 {
            return false;
        }
        if guard.owner_conflict(cred_uid) {
            return false;
        }
        // Zram maintenance must not claim gaming-hardware ownership. Only the
        // current hardware owner refreshes its heartbeat through this path.
        if guard.active_owner_uid == Some(cred_uid) {
            guard.last_heartbeat = Instant::now();
        }
        true
    }

    fn handle_request(
        req: &HelperRequest,
        cred_uid: u32,
        attached_fd: Option<OwnedFd>,
        guard: &mut HwBoostGuard,
    ) -> HelperResponse {
        if req.cmd == HelperCmd::Ping as u16 {
            let mut response = HelperResponse::ok(HelperCmd::Ping);
            response.value = 1;
            response
        } else if req.cmd == HelperCmd::MadvCold as u16 {
            handle_madv(req, cred_uid, attached_fd, MADV_COLD)
        } else if req.cmd == HelperCmd::MadvPageout as u16 {
            handle_madv(req, cred_uid, attached_fd, MADV_PAGEOUT)
        } else if req.cmd == HelperCmd::ZramCompact as u16 {
            if authorize_global_action(guard, cred_uid) {
                handle_zram_compact(req)
            } else {
                HelperResponse::err(req.cmd, EPERM)
            }
        } else if req.cmd == HelperCmd::ZramRecompress as u16 {
            if authorize_global_action(guard, cred_uid) {
                handle_zram_recompress(req)
            } else {
                HelperResponse::err(req.cmd, EPERM)
            }
        } else if req.cmd == HelperCmd::SetGamingHw as u16 {
            handle_set_gaming_hw(req, cred_uid, guard)
        } else {
            HelperResponse::err(req.cmd, EINVAL)
        }
    }

    fn send_response(client: &OwnedFd, response: &HelperResponse) {
        let payload = response.as_bytes();
        let _ = seqpacket_send_fd(client.as_raw_fd(), payload, None);
    }

    fn handle_client(client: OwnedFd, guard: &mut HwBoostGuard) {
        let mut buffer = [0u8; 4096];
        let (received, attached_fd) = match seqpacket_recv_fd(client.as_raw_fd(), &mut buffer) {
            Ok(result) => result,
            Err(_) => return,
        };
        if received == 0 {
            return;
        }
        let Some(req) = HelperRequest::from_bytes(buffer.get(..received).unwrap_or(&[])) else {
            send_response(&client, &HelperResponse::err(0, EINVAL));
            return;
        };
        let cred = match peer_cred(client.as_raw_fd()) {
            Ok(cred) => cred,
            Err(error) => {
                send_response(&client, &HelperResponse::err(req.cmd, errno(&error)));
                return;
            }
        };
        let response = handle_request(&req, cred.uid, attached_fd, guard);
        send_response(&client, &response);
    }

    fn run() -> io::Result<()> {
        let listen_fd = seqpacket_listen(HELPER_SOCKET_PATH)?;
        let signal_fd = SignalFd::new(&[SIGTERM, SIGINT])?;
        let epoll = Epoll::new()?;
        epoll.add(listen_fd.as_raw_fd(), EPOLLIN, TOKEN_LISTEN)?;
        epoll.add(signal_fd.as_raw_fd(), EPOLLIN, TOKEN_SIGNAL)?;

        let mut guard = HwBoostGuard::new();
        let mut events = [(); 16].map(|_| EpollEvent { events: 0, data: 0 });

        loop {
            let ready = match epoll.wait(&mut events, 5000) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    guard.check_heartbeat_timeout();
                    continue;
                }
                Err(error) => return Err(error),
            };

            guard.check_heartbeat_timeout();

            for event in events.iter().take(ready) {
                if event.data == TOKEN_SIGNAL {
                    while signal_fd.read_signal().is_some() {}
                    guard.restore();
                    return Ok(());
                }
                if event.data != TOKEN_LISTEN {
                    continue;
                }
                if event.events & EPOLLIN == 0 {
                    if event.events & (EPOLLERR | EPOLLHUP) != 0 {
                        guard.restore();
                        return Err(io::Error::other("listen socket error"));
                    }
                    continue;
                }
                match seqpacket_accept(listen_fd.as_raw_fd(), Duration::from_millis(100)) {
                    Ok(Some(client)) => handle_client(client, &mut guard),
                    Ok(None) => {}
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted
                            || error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => {
                        eprintln!("syszen-helper: accept failed: {error}");
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }

            guard.check_heartbeat_timeout();
        }
    }

    pub fn entry() -> std::process::ExitCode {
        match run() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("syszen-helper: {error}");
                std::process::ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_cold_anon_ranges_filters_regions() {
            let maps = "0000555555554000-0000555555754000 rw-p 00000000 00:00 0 [heap]\n00007f0000000000-00007f0002000000 rw-p 00000000 00:00 0\n00007f0002000000-00007f0002080000 rw-p 00000000 00:00 0 [anon]\n00007f0003000000-00007f0005000000 rw-p 00000000 08:01 123 /tmp/file\n00007f0006000000-00007f0008000000 r--p 00000000 00:00 0\n";
            let ranges = parse_cold_anon_ranges(maps, usize::MAX);
            assert_eq!(
                ranges,
                vec![
                    (0x0000_5555_5555_4000, 2 * 1024 * 1024),
                    (0x0000_7f00_0000_0000, 32 * 1024 * 1024),
                ]
            );
        }

        #[test]
        fn parse_cold_anon_ranges_chunks_and_limits() {
            let maps = "00007f0000000000-00007f000c800000 rw-p 00000000 00:00 0 [anon]\n";
            let start = 0x0000_7f00_0000_0000usize;
            assert_eq!(
                parse_cold_anon_ranges(maps, usize::MAX),
                vec![
                    (start, HELPER_MADV_CHUNK_BYTES),
                    (start + HELPER_MADV_CHUNK_BYTES, 72 * 1024 * 1024),
                ]
            );
            assert_eq!(
                parse_cold_anon_ranges(maps, 10 * 1024 * 1024),
                vec![(start, 10 * 1024 * 1024)]
            );
            assert!(parse_cold_anon_ranges(maps, 0).is_empty());
        }

        #[test]
        fn parse_pp_active_index_finds_starred_profile() {
            let text = "0 BOOTUP_DEFAULT:\n1 3D_FULL_SCREEN*:\n4 VR:\n";
            assert_eq!(parse_pp_active_index(text), Some("1".to_owned()));
            assert_eq!(parse_pp_active_index("0 BOOTUP_DEFAULT:\n"), None);
        }

        #[test]
        fn parse_zram_helpers() {
            assert_eq!(parse_mm_stat("100 40 55 0 60 0 0 0 0\n"), Some((40, 55)));
            assert!(has_active_recomp_algorithm("zstd [lz4]\n"));
            assert!(!has_active_recomp_algorithm("zstd lz4\n"));
            assert!(!has_active_recomp_algorithm("[]\n"));
        }

        #[test]
        fn parse_thp_defrag_mode_finds_active_value() {
            assert_eq!(
                parse_thp_defrag_mode("always defer [defer+madvise] madvise never"),
                Some("defer+madvise".to_string())
            );
            assert_eq!(parse_thp_defrag_mode("never"), Some("never".to_string()));
            assert_eq!(parse_thp_defrag_mode("always defer"), None);
        }

        #[test]
        fn restore_guard_preserves_external_changes() {
            assert!(should_restore(Some("performance"), Some("performance")));
            assert!(!should_restore(Some("balance_power"), Some("performance")));
            assert!(!should_restore(Some("performance"), None));
            assert!(!should_restore(None, Some("performance")));
        }

        #[test]
        fn owner_conflict_and_heartbeat_timeout() {
            let mut guard = HwBoostGuard::new();
            assert!(!guard.owner_conflict(1000));
            guard.active_owner_uid = Some(1000);
            assert!(!guard.owner_conflict(1000));
            assert!(guard.owner_conflict(1001));
            assert!(!guard.owner_conflict(0));
            guard.check_heartbeat_timeout();
            assert_eq!(guard.active_owner_uid, Some(1000));
            guard.last_heartbeat =
                Instant::now() - HEARTBEAT_TIMEOUT - std::time::Duration::from_secs(1);
            guard.check_heartbeat_timeout();
            assert_eq!(guard.active_owner_uid, None);
        }

        #[test]
        fn parse_fdinfo_pid_validates_target_identity() {
            assert_eq!(
                parse_fdinfo_pid("pos:\t0\nflags:\t02000002\nPid:\t4242\n"),
                Some(4242)
            );
            assert_eq!(parse_fdinfo_pid("Pid:\t-1\nNSpid:\t0\n"), None);
            assert_eq!(parse_fdinfo_pid("pos:\t0\nflags:\t02\n"), None);
        }

        #[test]
        fn failed_first_apply_rolls_back_and_releases_ownership() {
            let mut guard = HwBoostGuard::new();
            guard.active_owner_uid = Some(1000);
            assert!(guard
                .finish_apply(None, Some(io::Error::other("nothing applied")))
                .is_err());
            assert_eq!(guard.active_owner_uid, None);

            guard.active_owner_uid = Some(1000);
            guard.saved_epp.push((
                PathBuf::from("/nonexistent/syszen-epp"),
                "balance_power".to_string(),
                Some("performance".to_string()),
            ));
            assert!(guard
                .finish_apply(None, Some(io::Error::other("partial")))
                .is_err());
            assert_eq!(guard.active_owner_uid, None);
            assert!(!guard.has_applied_state());

            let mut existing = HwBoostGuard::new();
            existing.active_owner_uid = Some(1000);
            assert!(existing
                .finish_apply(Some(1000), Some(io::Error::other("refresh")))
                .is_err());
            assert_eq!(existing.active_owner_uid, Some(1000));
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux_impl::entry()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("syszen-helper is only supported on Linux (on Windows use `syszen` directly)");
    std::process::ExitCode::FAILURE
}
