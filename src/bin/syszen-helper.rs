// Привилегированный helper syszen: process_madvise, zram и gaming HW boost.
// Только std и syszen; все ошибки обрабатываются без паник.

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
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
        EPOLLERR, EPOLLHUP, EPOLLIN, MADV_COLD, MADV_PAGEOUT, O_CLOEXEC, O_NOFOLLOW, O_RDWR,
        SIGINT, SIGTERM,
    };

    const TOKEN_LISTEN: u64 = 1;
    const TOKEN_SIGNAL: u64 = 2;

    const EPERM: i32 = 1;
    const ESRCH: i32 = 3;
    const EIO: i32 = 5;
    const EAGAIN: i32 = 11;
    const EINVAL: i32 = 22;
    const EOPNOTSUPP: i32 = 95;

    const MIN_ANON_REGION_BYTES: usize = 1024 * 1024;
    const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(60);

    // Flood limits for the world-connectable helper socket. Ping, the current
    // owner's hardware heartbeat and restore stay exempt so rollback is never
    // delayed; expensive work is bounded per peer (madvise) or by a global
    // cooldown (zram, a fresh hardware apply). Rate-limited requests return
    // EAGAIN, which the daemon already treats as a batch-stopping backoff.
    const MADV_RATE_CAPACITY_MILLI: u64 = 256_000;
    const MADV_RATE_REFILL_MILLI_PER_MS: u64 = 4;
    const MADV_RATE_MAX_PEERS: usize = 16;
    const ZRAM_COOLDOWN: Duration = Duration::from_secs(10 * 60);
    const HW_APPLY_COOLDOWN: Duration = Duration::from_secs(1);

    const WATERMARK_PATH: &str = "/proc/sys/vm/watermark_scale_factor";
    const THP_DEFRAG_PATH: &str = "/sys/kernel/mm/transparent_hugepage/defrag";
    const DMA_LATENCY_PATH: &str = "/dev/cpu_dma_latency";
    const HW_STATE_PATH: &str = "/var/lib/syszen/hw-state";
    const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
    const MAX_JOURNAL_BYTES: usize = 16 * 1024;
    const MAX_JOURNAL_LINES: usize = 96;
    const MAX_WRITTEN_VALUES: usize = 8;
    const ZRAM_BLOCK_DIR: &str = "/sys/block";
    const ZRAM_MM_STAT_FILE: &str = "mm_stat";
    const ZRAM_COMPACT_FILE: &str = "compact";
    const ZRAM_IDLE_FILE: &str = "idle";
    const ZRAM_RECOMPRESS_FILE: &str = "recompress";
    const ZRAM_RECOMP_ALGORITHM_FILE: &str = "recomp_algorithm";

    const ENOENT_ZRAM: i32 = 2;

    fn errno(error: &io::Error) -> i32 {
        error.raw_os_error().unwrap_or(EIO)
    }

    fn read_trim(path: &Path) -> Option<String> {
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_owned())
    }

    fn read_trim_state(path: &Path) -> io::Result<Option<String>> {
        match fs::read_to_string(path) {
            Ok(text) => Ok(Some(text.trim().to_owned())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn write_value(path: &Path, value: &str) -> io::Result<()> {
        fs::write(path, format!("{value}\n"))
    }

    fn epp_paths_in(root: &Path, prefix: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let Ok(entries) = fs::read_dir(root) else {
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
            // Canonical paths survive cpufreq policy renumbering within a boot
            // and give the crash journal a stable device identity.
            let Ok(path) = fs::canonicalize(entry.path().join("energy_performance_preference"))
            else {
                continue;
            };
            if path.starts_with(prefix) {
                paths.push(path);
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    fn amd_gpu_devices_in(root: &Path, prefix: &Path) -> Vec<PathBuf> {
        let mut devices = Vec::new();
        let Ok(entries) = fs::read_dir(root) else {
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
            // cardN can be renumbered; the canonical PCI device path cannot
            // move to another GPU within the same boot.
            let Ok(device) = fs::canonicalize(entry.path().join("device")) else {
                continue;
            };
            if !device.starts_with(prefix) {
                continue;
            }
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
        devices.dedup();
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

    #[cfg(test)]
    fn should_restore(current: Option<&str>, written: &[String]) -> bool {
        matches!(current, Some(current) if written.iter().any(|value| value == current))
    }

    fn valid_token(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 32
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'+' | b'-')
            })
    }

    fn valid_boot_id(value: &str) -> bool {
        value.len() == 36
            && value.bytes().enumerate().all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_hexdigit(),
            })
    }

    fn valid_bdf(value: &str) -> bool {
        value.len() == 12
            && value.bytes().enumerate().all(|(index, byte)| match index {
                4 | 7 => byte == b':',
                10 => byte == b'.',
                _ => byte.is_ascii_hexdigit(),
            })
    }

    fn valid_journal_path(path: &Path, prefix: &Path) -> bool {
        let Some(text) = path.to_str() else {
            return false;
        };
        text.len() <= 200
            && path.is_absolute()
            && path.starts_with(prefix)
            && text.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'/' | b':' | b'-')
            })
            && text
                .split('/')
                .skip(1)
                .all(|component| !component.is_empty() && component != "." && component != "..")
    }

    fn parse_written_list(text: &str, valid: impl Fn(&str) -> bool) -> Option<Vec<String>> {
        if text == "-" {
            return Some(Vec::new());
        }
        let mut values = Vec::new();
        for value in text.split(',') {
            if values.len() >= MAX_WRITTEN_VALUES
                || !valid_token(value)
                || !valid(value)
                || values.iter().any(|existing: &String| existing == value)
            {
                return None;
            }
            values.push(value.to_owned());
        }
        (!values.is_empty()).then_some(values)
    }

    fn format_written_list(values: &[String]) -> String {
        if values.is_empty() {
            "-".to_owned()
        } else {
            values.join(",")
        }
    }

    fn add_written(values: &mut Vec<String>, value: &str) {
        if !values.iter().any(|existing| existing == value) {
            values.push(value.to_owned());
            if values.len() > MAX_WRITTEN_VALUES {
                values.remove(0);
            }
        }
    }

    fn remove_written(values: &mut Vec<String>, value: &str) {
        values.retain(|existing| existing != value);
    }

    type SavedEpp = (PathBuf, String, Vec<String>);
    type SavedGpu = (PathBuf, String, String, Vec<String>, Vec<String>);

    #[derive(Debug, PartialEq, Eq)]
    struct HwJournal {
        boot_id: String,
        owner: u32,
        epp: Vec<SavedEpp>,
        gpu: Vec<SavedGpu>,
        watermark: Option<(String, Vec<String>)>,
        thp: Option<(String, Vec<String>)>,
    }

    fn serialize_journal(journal: &HwJournal) -> String {
        let mut text = format!(
            "syszen-hw 1\nboot {}\nowner {}\n",
            journal.boot_id, journal.owner
        );
        let mut epp: Vec<&SavedEpp> = journal.epp.iter().collect();
        epp.sort_by(|left, right| left.0.cmp(&right.0));
        for (path, original, written) in epp {
            text.push_str(&format!(
                "epp {original} {} {}\n",
                format_written_list(written),
                path.display()
            ));
        }
        let mut gpu: Vec<&SavedGpu> = journal.gpu.iter().collect();
        gpu.sort_by(|left, right| left.0.cmp(&right.0));
        for (device, level, profile, written_level, written_profile) in gpu {
            text.push_str(&format!(
                "gpu {level} {} {profile} {} {}\n",
                format_written_list(written_level),
                format_written_list(written_profile),
                device.display()
            ));
        }
        if let Some((original, written)) = &journal.watermark {
            text.push_str(&format!("wm {original} {}\n", format_written_list(written)));
        }
        if let Some((original, written)) = &journal.thp {
            text.push_str(&format!(
                "thp {original} {}\n",
                format_written_list(written)
            ));
        }
        text
    }

    fn parse_journal(text: &str, epp_prefix: &Path, gpu_prefix: &Path) -> Option<HwJournal> {
        if text.len() > MAX_JOURNAL_BYTES || text.contains(['\r', '\0']) {
            return None;
        }
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() < 3
            || lines.len() > MAX_JOURNAL_LINES
            || lines
                .iter()
                .any(|line| line.is_empty() || line.len() > 256 || line.trim() != *line)
        {
            return None;
        }
        if lines[0] != "syszen-hw 1" {
            return None;
        }
        let boot: Vec<&str> = lines[1].split(' ').collect();
        if boot.len() != 2 || boot[0] != "boot" || !valid_boot_id(boot[1]) {
            return None;
        }
        let owner: Vec<&str> = lines[2].split(' ').collect();
        if owner.len() != 2
            || owner[0] != "owner"
            || owner[1].is_empty()
            || owner[1].len() > 10
            || !owner[1].bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let mut journal = HwJournal {
            boot_id: boot[1].to_owned(),
            owner: owner[1].parse().ok()?,
            epp: Vec::new(),
            gpu: Vec::new(),
            watermark: None,
            thp: None,
        };
        let mut last_rank = 0usize;
        for line in &lines[3..] {
            let fields: Vec<&str> = line.split(' ').collect();
            if fields.iter().any(|field| field.is_empty()) {
                return None;
            }
            let rank = match fields[0] {
                "epp" => 0,
                "gpu" => 1,
                "wm" => 2,
                "thp" => 3,
                _ => return None,
            };
            if rank < last_rank {
                return None;
            }
            last_rank = rank;
            match fields[0] {
                "epp" => {
                    if fields.len() != 4 || journal.epp.len() >= 64 || !valid_token(fields[1]) {
                        return None;
                    }
                    let written = parse_written_list(fields[2], |value| value == "performance")?;
                    if written.is_empty() {
                        return None;
                    }
                    let path = PathBuf::from(fields[3]);
                    if !valid_journal_path(&path, epp_prefix)
                        || path.file_name().and_then(|name| name.to_str())
                            != Some("energy_performance_preference")
                        || journal.epp.iter().any(|(existing, _, _)| existing == &path)
                    {
                        return None;
                    }
                    journal.epp.push((path, fields[1].to_owned(), written));
                }
                "gpu" => {
                    if fields.len() != 6
                        || journal.gpu.len() >= 8
                        || !valid_token(fields[1])
                        || fields[3]
                            .parse::<u8>()
                            .map(|value| value.to_string())
                            .ok()
                            .as_deref()
                            != Some(fields[3])
                    {
                        return None;
                    }
                    let written_level = parse_written_list(fields[2], |value| value == "manual")?;
                    let written_profile =
                        parse_written_list(fields[4], |value| matches!(value, "0" | "1" | "4"))?;
                    if written_level.is_empty() && written_profile.is_empty() {
                        return None;
                    }
                    let device = PathBuf::from(fields[5]);
                    if !valid_journal_path(&device, gpu_prefix)
                        || !device
                            .file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(valid_bdf)
                        || journal
                            .gpu
                            .iter()
                            .any(|(existing, _, _, _, _)| existing == &device)
                    {
                        return None;
                    }
                    journal.gpu.push((
                        device,
                        fields[1].to_owned(),
                        fields[3].to_owned(),
                        written_level,
                        written_profile,
                    ));
                }
                "wm" => {
                    if fields.len() != 3 || journal.watermark.is_some() {
                        return None;
                    }
                    let original = fields[1].parse::<u32>().ok()?;
                    if original > 10_000 || original.to_string() != fields[1] {
                        return None;
                    }
                    let written = parse_written_list(fields[2], |value| {
                        value.parse::<u32>().is_ok_and(|number| {
                            (10..=200).contains(&number) && number.to_string() == value
                        })
                    })?;
                    if written.is_empty() {
                        return None;
                    }
                    journal.watermark = Some((fields[1].to_owned(), written));
                }
                "thp" => {
                    if fields.len() != 3 || journal.thp.is_some() || !valid_token(fields[1]) {
                        return None;
                    }
                    let written = parse_written_list(fields[2], |value| value == "defer+madvise")?;
                    if written.is_empty() {
                        return None;
                    }
                    journal.thp = Some((fields[1].to_owned(), written));
                }
                _ => return None,
            }
        }
        Some(journal)
    }

    #[derive(Clone)]
    struct HwPaths {
        journal: Option<PathBuf>,
        journal_uid: u32,
        boot_id: Option<String>,
        cpufreq_root: PathBuf,
        epp_prefix: PathBuf,
        drm_root: PathBuf,
        gpu_prefix: PathBuf,
        watermark: PathBuf,
        thp_defrag: PathBuf,
        dma_latency: PathBuf,
    }

    impl HwPaths {
        fn system() -> Self {
            Self {
                journal: Some(PathBuf::from(HW_STATE_PATH)),
                journal_uid: 0,
                boot_id: read_trim(Path::new(BOOT_ID_PATH)).filter(|value| valid_boot_id(value)),
                cpufreq_root: PathBuf::from("/sys/devices/system/cpu/cpufreq"),
                epp_prefix: PathBuf::from("/sys/devices/system/cpu"),
                drm_root: PathBuf::from("/sys/class/drm"),
                gpu_prefix: PathBuf::from("/sys/devices"),
                watermark: PathBuf::from(WATERMARK_PATH),
                thp_defrag: PathBuf::from(THP_DEFRAG_PATH),
                dma_latency: PathBuf::from(DMA_LATENCY_PATH),
            }
        }

        #[cfg(test)]
        fn disabled() -> Self {
            Self {
                journal: None,
                journal_uid: 0,
                boot_id: None,
                cpufreq_root: PathBuf::new(),
                epp_prefix: PathBuf::new(),
                drm_root: PathBuf::new(),
                gpu_prefix: PathBuf::new(),
                watermark: PathBuf::new(),
                thp_defrag: PathBuf::new(),
                dma_latency: PathBuf::new(),
            }
        }

        #[cfg(test)]
        fn test(root: &Path, boot_id: &str) -> Self {
            Self {
                journal: Some(root.join("state/hw-state")),
                journal_uid: fs::metadata(root)
                    .map(|metadata| metadata.uid())
                    .unwrap_or(0),
                boot_id: Some(boot_id.to_owned()),
                cpufreq_root: root.join("sys/devices/system/cpu/cpufreq"),
                epp_prefix: root.join("sys/devices/system/cpu"),
                drm_root: root.join("sys/class/drm"),
                gpu_prefix: root.join("sys/devices"),
                watermark: root.join("proc/sys/vm/watermark_scale_factor"),
                thp_defrag: root.join("sys/kernel/mm/transparent_hugepage/defrag"),
                dma_latency: root.join("dev/cpu_dma_latency"),
            }
        }
    }

    enum JournalLoad {
        Missing,
        Unusable,
        Invalid,
        Loaded(HwJournal, Vec<u8>),
    }

    struct WrittenSnapshot {
        epp: Vec<Vec<String>>,
        gpu: Vec<(Vec<String>, Vec<String>)>,
        watermark: Vec<String>,
        thp: Vec<String>,
    }

    struct HwBoostGuard {
        paths: HwPaths,
        journal_cache: Option<Vec<u8>>,
        journal_owner: Option<u32>,
        /// Set when the on-disk journal exists but cannot be parsed. Mutations are
        /// refused (fail closed) but the file is preserved: it holds the only
        /// record of the original hardware values. RULE fail-closed-without-crashloop.
        journal_blocked: bool,
        saved_epp: Vec<SavedEpp>,
        saved_gpu: Vec<SavedGpu>,
        saved_watermark: Option<String>,
        written_watermark: Vec<String>,
        saved_thp_defrag: Option<String>,
        written_thp_defrag: Vec<String>,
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
            Self::new_with_paths(HwPaths::system())
        }

        fn new_with_paths(paths: HwPaths) -> Self {
            Self {
                paths,
                journal_cache: None,
                journal_owner: None,
                journal_blocked: false,
                saved_epp: Vec::new(),
                saved_gpu: Vec::new(),
                saved_watermark: None,
                written_watermark: Vec::new(),
                saved_thp_defrag: None,
                written_thp_defrag: Vec::new(),
                dma_latency_fd: None,
                active_owner_uid: None,
                last_heartbeat: Instant::now(),
                epp_saved: false,
                gpu_saved: false,
                watermark_saved: false,
                thp_saved: false,
            }
        }

        fn journal_snapshot(&self) -> Option<HwJournal> {
            let epp: Vec<SavedEpp> = self
                .saved_epp
                .iter()
                .filter(|(_, _, written)| !written.is_empty())
                .cloned()
                .collect();
            let gpu: Vec<SavedGpu> = self
                .saved_gpu
                .iter()
                .filter(|(_, _, _, level, profile)| !level.is_empty() || !profile.is_empty())
                .cloned()
                .collect();
            let watermark = if self.written_watermark.is_empty() {
                None
            } else {
                self.saved_watermark
                    .clone()
                    .map(|original| (original, self.written_watermark.clone()))
            };
            let thp = if self.written_thp_defrag.is_empty() {
                None
            } else {
                self.saved_thp_defrag
                    .clone()
                    .map(|original| (original, self.written_thp_defrag.clone()))
            };
            if epp.is_empty() && gpu.is_empty() && watermark.is_none() && thp.is_none() {
                return None;
            }
            Some(HwJournal {
                boot_id: self.paths.boot_id.clone().unwrap_or_default(),
                owner: self.journal_owner.or(self.active_owner_uid).unwrap_or(0),
                epp,
                gpu,
                watermark,
                thp,
            })
        }

        fn sync_journal(&mut self) -> io::Result<()> {
            let Some(path) = self.paths.journal.clone() else {
                return Ok(());
            };
            // RULE fail-closed-without-crashloop: a blocked journal is the only
            // record of the original hardware values. Never overwrite or delete it
            // from the normal sync path, and in particular not the "no state left"
            // branch that would otherwise remove the file.
            if self.journal_blocked {
                return Ok(());
            }
            let snapshot = self.journal_snapshot();
            if snapshot.is_some() && self.paths.boot_id.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "boot_id is unavailable for hardware state journal",
                ));
            }
            let bytes = snapshot.map(|journal| serialize_journal(&journal).into_bytes());
            if bytes == self.journal_cache {
                if bytes.is_none() {
                    self.journal_owner = None;
                }
                return Ok(());
            }
            match bytes {
                None => match fs::remove_file(&path) {
                    Ok(()) => {
                        self.journal_cache = None;
                        self.journal_owner = None;
                        Ok(())
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        self.journal_cache = None;
                        self.journal_owner = None;
                        Ok(())
                    }
                    Err(error) => Err(error),
                },
                Some(bytes) => {
                    let file_name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("hw-state");
                    let temporary = path.with_file_name(format!("{file_name}.tmp"));
                    // No fsync: process death preserves page-cache writes, and
                    // power loss changes boot_id, which invalidates the journal.
                    let mut file = fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .custom_flags(O_NOFOLLOW)
                        .open(&temporary)?;
                    file.write_all(&bytes)?;
                    drop(file);
                    fs::rename(&temporary, &path)?;
                    self.journal_cache = Some(bytes);
                    Ok(())
                }
            }
        }

        fn load_journal(&self) -> JournalLoad {
            let Some(path) = &self.paths.journal else {
                return JournalLoad::Missing;
            };
            let metadata = match fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return JournalLoad::Missing
                }
                Err(_) => return JournalLoad::Unusable,
            };
            if !metadata.is_file()
                || metadata.uid() != self.paths.journal_uid
                || metadata.mode() & 0o077 != 0
            {
                return JournalLoad::Unusable;
            }
            let Ok(file) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(path)
            else {
                return JournalLoad::Unusable;
            };
            let mut bytes = Vec::new();
            if file
                .take((MAX_JOURNAL_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return JournalLoad::Unusable;
            }
            if bytes.len() > MAX_JOURNAL_BYTES {
                return JournalLoad::Invalid;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return JournalLoad::Invalid;
            };
            match parse_journal(text, &self.paths.epp_prefix, &self.paths.gpu_prefix) {
                Some(journal) => JournalLoad::Loaded(journal, bytes),
                None => JournalLoad::Invalid,
            }
        }

        fn recover_journal(&mut self) {
            let Some(path) = self.paths.journal.clone() else {
                return;
            };
            let Some(boot_id) = self.paths.boot_id.clone() else {
                eprintln!("syszen-helper: boot_id unavailable; hardware state journal not used");
                return;
            };
            match self.load_journal() {
                JournalLoad::Missing => {}
                JournalLoad::Unusable => {
                    eprintln!("syszen-helper: ignoring unusable hardware state journal");
                }
                JournalLoad::Invalid => {
                    // RULE fail-closed-without-crashloop: keep the file — it is the
                    // only record of the original hardware values — and refuse to
                    // mutate rather than guessing. The cgroup and net journals
                    // behave the same way; this one used to silently delete.
                    self.journal_blocked = true;
                    eprintln!(
                        "syszen-helper: invalid hardware state journal retained at {}; apply refused until it is resolved",
                        path.display()
                    );
                }
                JournalLoad::Loaded(journal, _) if journal.boot_id != boot_id => {
                    // Hardware state does not survive a reboot, so a journal from a
                    // previous boot describes values that no longer apply. Deleting
                    // it is safe here (unlike the unparsable case, where the file
                    // may still hold valid originals).
                    let _ = fs::remove_file(&path);
                    eprintln!("syszen-helper: discarded stale hardware state journal");
                }
                JournalLoad::Loaded(journal, bytes) => {
                    self.journal_owner = Some(journal.owner);
                    self.journal_cache = Some(bytes);
                    self.saved_epp = journal.epp;
                    self.saved_gpu = journal.gpu;
                    if let Some((original, written)) = journal.watermark {
                        self.saved_watermark = Some(original);
                        self.written_watermark = written;
                    }
                    if let Some((original, written)) = journal.thp {
                        self.saved_thp_defrag = Some(original);
                        self.written_thp_defrag = written;
                    }
                    self.epp_saved = !self.saved_epp.is_empty();
                    self.gpu_saved = !self.saved_gpu.is_empty();
                    self.watermark_saved = self.saved_watermark.is_some();
                    self.thp_saved = self.saved_thp_defrag.is_some();
                    self.active_owner_uid = None;
                    if self.restore().is_err() {
                        eprintln!(
                            "syszen-helper: hardware recovery incomplete; pending state retained"
                        );
                    } else {
                        eprintln!("syszen-helper: recovered hardware state from journal");
                    }
                }
            }
        }

        fn snapshot_written(&self) -> WrittenSnapshot {
            WrittenSnapshot {
                epp: self
                    .saved_epp
                    .iter()
                    .map(|(_, _, written)| written.clone())
                    .collect(),
                gpu: self
                    .saved_gpu
                    .iter()
                    .map(|(_, _, _, level, profile)| (level.clone(), profile.clone()))
                    .collect(),
                watermark: self.written_watermark.clone(),
                thp: self.written_thp_defrag.clone(),
            }
        }

        fn restore_written_snapshot(&mut self, snapshot: WrittenSnapshot) {
            for ((_, _, written), saved) in self.saved_epp.iter_mut().zip(snapshot.epp) {
                *written = saved;
            }
            for ((_, _, _, level, profile), (saved_level, saved_profile)) in
                self.saved_gpu.iter_mut().zip(snapshot.gpu)
            {
                *level = saved_level;
                *profile = saved_profile;
            }
            self.written_watermark = snapshot.watermark;
            self.written_thp_defrag = snapshot.thp;
        }

        fn clear_unwritten_saved(&mut self) {
            self.saved_epp.retain(|(_, _, written)| !written.is_empty());
            self.epp_saved = !self.saved_epp.is_empty();
            self.saved_gpu
                .retain(|(_, _, _, level, profile)| !level.is_empty() || !profile.is_empty());
            self.gpu_saved = !self.saved_gpu.is_empty();
            if self.written_watermark.is_empty() {
                self.saved_watermark = None;
                self.watermark_saved = false;
            }
            if self.written_thp_defrag.is_empty() {
                self.saved_thp_defrag = None;
                self.thp_saved = false;
            }
        }

        fn owner_conflict(&self, uid: u32) -> bool {
            matches!(self.active_owner_uid, Some(owner) if owner != uid && uid != 0)
        }

        fn ensure_epp_saved(&mut self) {
            self.epp_saved = true;
            for path in epp_paths_in(&self.paths.cpufreq_root, &self.paths.epp_prefix) {
                if self
                    .saved_epp
                    .iter()
                    .any(|(existing, _, _)| existing == &path)
                {
                    continue;
                }
                if let Some(value) = read_trim(&path).filter(|value| valid_token(value)) {
                    self.saved_epp.push((path, value, Vec::new()));
                }
            }
        }

        fn ensure_gpu_saved(&mut self) {
            self.gpu_saved = true;
            for device in amd_gpu_devices_in(&self.paths.drm_root, &self.paths.gpu_prefix) {
                if self
                    .saved_gpu
                    .iter()
                    .any(|(existing, _, _, _, _)| existing == &device)
                {
                    continue;
                }
                let Some(level) = read_trim(&device.join("power_dpm_force_performance_level"))
                else {
                    continue;
                };
                if !valid_token(&level) {
                    continue;
                }
                let Ok(profile_text) = fs::read_to_string(device.join("pp_power_profile_mode"))
                else {
                    continue;
                };
                let Some(active_index) = parse_pp_active_index(&profile_text) else {
                    continue;
                };
                self.saved_gpu
                    .push((device, level, active_index, Vec::new(), Vec::new()));
            }
        }

        fn ensure_watermark_saved(&mut self) {
            if self.saved_watermark.is_none() {
                self.saved_watermark = read_trim(&self.paths.watermark).filter(|value| {
                    value
                        .parse::<u32>()
                        .is_ok_and(|number| number <= 10_000 && number.to_string() == *value)
                });
            }
            self.watermark_saved = self.saved_watermark.is_some();
        }

        fn ensure_thp_saved(&mut self) {
            if self.saved_thp_defrag.is_none() {
                self.saved_thp_defrag = read_trim(&self.paths.thp_defrag)
                    .and_then(|text| parse_thp_defrag_mode(&text))
                    .filter(|value| valid_token(value));
            }
            self.thp_saved = self.saved_thp_defrag.is_some();
        }

        fn restore_epp(&mut self) {
            let mut pending = Vec::new();
            for (path, value, written) in std::mem::take(&mut self.saved_epp) {
                let remaining = restore_written(&path, &value, read_trim_state(&path), &written);
                if !remaining.is_empty() {
                    pending.push((path, value, remaining));
                }
            }
            self.saved_epp = pending;
            self.epp_saved = !self.saved_epp.is_empty();
        }

        fn restore_gpu(&mut self) {
            let mut pending = Vec::new();
            for (device, level, active_index, written_level, written_profile) in
                std::mem::take(&mut self.saved_gpu)
            {
                match read_trim_state(&device.join("vendor")) {
                    Ok(Some(vendor)) if vendor == "0x1002" => {}
                    Ok(_) => continue,
                    Err(_) => {
                        pending.push((device, level, active_index, written_level, written_profile));
                        continue;
                    }
                }
                let profile_path = device.join("pp_power_profile_mode");
                let current_profile = match fs::read_to_string(&profile_path) {
                    // A plain readback can contain just the written index.
                    Ok(text) => Ok(parse_pp_active_index(&text).or_else(|| {
                        text.trim()
                            .parse::<u8>()
                            .ok()
                            .map(|index| index.to_string())
                    })),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(error),
                };
                let remaining_profile = restore_written(
                    &profile_path,
                    &active_index,
                    current_profile,
                    &written_profile,
                );
                let level_path = device.join("power_dpm_force_performance_level");
                let remaining_level = restore_written(
                    &level_path,
                    &level,
                    read_trim_state(&level_path),
                    &written_level,
                );
                if !remaining_level.is_empty() || !remaining_profile.is_empty() {
                    pending.push((
                        device,
                        level,
                        active_index,
                        remaining_level,
                        remaining_profile,
                    ));
                }
            }
            self.saved_gpu = pending;
            self.gpu_saved = !self.saved_gpu.is_empty();
        }

        fn restore_watermark(&mut self) {
            let Some(value) = self.saved_watermark.clone() else {
                self.written_watermark.clear();
                self.watermark_saved = false;
                return;
            };
            let remaining = restore_written(
                &self.paths.watermark.clone(),
                &value,
                read_trim_state(&self.paths.watermark),
                &self.written_watermark.clone(),
            );
            self.written_watermark = remaining;
            if self.written_watermark.is_empty() {
                self.saved_watermark = None;
                self.watermark_saved = false;
            }
        }

        fn restore_thp_defrag(&mut self) {
            let Some(value) = self.saved_thp_defrag.clone() else {
                self.written_thp_defrag.clear();
                self.thp_saved = false;
                return;
            };
            let current = match fs::read_to_string(&self.paths.thp_defrag) {
                Ok(text) => Ok(parse_thp_defrag_mode(&text)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            };
            let remaining = restore_written(
                &self.paths.thp_defrag.clone(),
                &value,
                current,
                &self.written_thp_defrag.clone(),
            );
            self.written_thp_defrag = remaining;
            if self.written_thp_defrag.is_empty() {
                self.saved_thp_defrag = None;
                self.thp_saved = false;
            }
        }

        fn apply_dma_latency(&mut self, latency_us: i32) -> io::Result<()> {
            let value = latency_us.clamp(0, 1000);
            if let Some(fd) = &self.dma_latency_fd {
                return owned_fd_write_i32(fd, value);
            }
            let dma_path = self.paths.dma_latency.to_string_lossy().into_owned();
            let fd = open_raw_fd(&dma_path, O_RDWR | O_CLOEXEC, 0)?;
            owned_fd_write_i32(&fd, value)?;
            self.dma_latency_fd = Some(fd);
            Ok(())
        }

        fn apply(&mut self, req: &HelperRequest, uid: u32) -> io::Result<()> {
            if self.journal_blocked {
                return Err(io::Error::other(
                    "hardware state journal unusable; refusing to mutate until it is resolved",
                ));
            }
            let previous_owner = self.active_owner_uid;
            self.active_owner_uid = Some(uid);
            self.journal_owner = Some(uid);
            self.last_heartbeat = Instant::now();

            if req.flags & HW_FLAG_EPP_PERF != 0 {
                self.ensure_epp_saved();
            }
            if req.flags & HW_FLAG_GPU_BOOST != 0 {
                self.ensure_gpu_saved();
            }
            if req.flags & HW_FLAG_WATERMARK != 0 {
                self.ensure_watermark_saved();
            }
            if req.flags & HW_FLAG_THP_DEFRAG != 0 {
                self.ensure_thp_saved();
            }

            let snapshot = self.snapshot_written();
            let profile_index = (GpuProfile::from_u64(req.arg0) as u8).to_string();
            let watermark_value = (req.flags & HW_FLAG_WATERMARK != 0)
                .then(|| req.watermark_scale.clamp(10, 200).to_string());
            let thp_intended = req.flags & HW_FLAG_THP_DEFRAG != 0
                && matches!(self.saved_thp_defrag.as_deref(), Some("always" | "defer"));

            // Record originals and intended values before the first hardware
            // mutation. A crash in the window before a knob is written is safe:
            // recovery sees current != written and leaves that knob alone. The
            // written list also covers changing watermark/profile mid-session.
            if req.flags & HW_FLAG_EPP_PERF != 0 {
                for (_, _, written) in &mut self.saved_epp {
                    add_written(written, "performance");
                }
            }
            if req.flags & HW_FLAG_GPU_BOOST != 0 {
                for (_, _, _, written_level, written_profile) in &mut self.saved_gpu {
                    add_written(written_level, "manual");
                    add_written(written_profile, &profile_index);
                }
            }
            if self.saved_watermark.is_some() {
                if let Some(value) = &watermark_value {
                    add_written(&mut self.written_watermark, value);
                }
            }
            if thp_intended {
                add_written(&mut self.written_thp_defrag, "defer+madvise");
            }
            if let Err(error) = self.sync_journal() {
                self.restore_written_snapshot(snapshot);
                self.clear_unwritten_saved();
                self.active_owner_uid = previous_owner;
                if self.journal_cache.is_none() && !self.has_applied_state() {
                    self.journal_owner = None;
                }
                return Err(error);
            }

            let mut first_error: Option<io::Error> = None;
            let mut note = |result: io::Result<()>| {
                if first_error.is_none() {
                    if let Err(error) = result {
                        first_error = Some(error);
                    }
                }
            };
            // RULE optional-knob-non-fatal / audit-2026-12-20 P2-5: watermark and
            // cpu_dma_latency are tuning extras, not the point of the boost. On a
            // kernel where the knob does not exist (or rejects us) they degrade to
            // `skipped` instead of failing the whole apply and rolling back EPP/
            // GPU/THP, which used to silently disable the gaming boost everywhere
            // the knob is absent.
            let mut skipped_knobs: Vec<&'static str> = Vec::new();
            let mut note_optional = |result: io::Result<()>, knob: &'static str| {
                if let Err(error) = result {
                    skipped_knobs.push(knob);
                    eprintln!(
                        "syszen-helper: optional knob {knob} skipped: {error}; gaming boost continues"
                    );
                }
            };

            if req.flags & HW_FLAG_EPP_PERF != 0 {
                for (index, (path, _saved, written)) in self.saved_epp.iter_mut().enumerate() {
                    if let Err(error) = write_value(path, "performance") {
                        if !snapshot
                            .epp
                            .get(index)
                            .is_some_and(|values| values.iter().any(|value| value == "performance"))
                        {
                            remove_written(written, "performance");
                        }
                        note(Err(error));
                    }
                }
            } else if self.epp_saved {
                self.restore_epp();
            }

            if req.flags & HW_FLAG_GPU_BOOST != 0 {
                for (index, (device, _level, _index, written_level, written_profile)) in
                    self.saved_gpu.iter_mut().enumerate()
                {
                    if let Err(error) =
                        write_value(&device.join("power_dpm_force_performance_level"), "manual")
                    {
                        if !snapshot
                            .gpu
                            .get(index)
                            .is_some_and(|(values, _)| values.iter().any(|value| value == "manual"))
                        {
                            remove_written(written_level, "manual");
                        }
                        note(Err(error));
                    }
                    if let Err(error) =
                        write_value(&device.join("pp_power_profile_mode"), &profile_index)
                    {
                        if !snapshot.gpu.get(index).is_some_and(|(_, values)| {
                            values.iter().any(|value| value == &profile_index)
                        }) {
                            remove_written(written_profile, &profile_index);
                        }
                        note(Err(error));
                    }
                }
            } else if self.gpu_saved {
                self.restore_gpu();
            }

            if req.flags & HW_FLAG_WATERMARK != 0 {
                if self.saved_watermark.is_some() {
                    let value = watermark_value.clone().unwrap_or_default();
                    if let Err(error) = write_value(&self.paths.watermark.clone(), &value) {
                        if !snapshot.watermark.iter().any(|existing| existing == &value) {
                            remove_written(&mut self.written_watermark, &value);
                        }
                        note_optional(Err(error), "watermark_scale_factor");
                    }
                } else {
                    // Knob absent on this kernel: report and continue.
                    note_optional(
                        Err(io::Error::from(io::ErrorKind::NotFound)),
                        "watermark_scale_factor",
                    );
                }
            } else if self.watermark_saved {
                self.restore_watermark();
            }

            if req.flags & HW_FLAG_THP_DEFRAG != 0 {
                // Only synchronous-compaction modes are changed. An explicit
                // madvise/never policy belongs to the administrator.
                if thp_intended && snapshot.thp.is_empty() {
                    if let Err(error) = write_value(&self.paths.thp_defrag.clone(), "defer+madvise")
                    {
                        remove_written(&mut self.written_thp_defrag, "defer+madvise");
                        note(Err(error));
                    }
                }
            } else if !self.written_thp_defrag.is_empty() {
                self.restore_thp_defrag();
            }

            if req.flags & HW_FLAG_DMA_LATENCY != 0 {
                note_optional(
                    self.apply_dma_latency(req.dma_latency_us),
                    "cpu_dma_latency",
                );
            } else {
                let _ = self.dma_latency_fd.take();
            }

            drop(note);
            self.finish_apply(previous_owner, first_error)
        }

        fn has_applied_state(&self) -> bool {
            self.dma_latency_fd.is_some()
                || !self.written_watermark.is_empty()
                || !self.written_thp_defrag.is_empty()
                || self
                    .saved_epp
                    .iter()
                    .any(|(_, _, written)| !written.is_empty())
                || self
                    .saved_gpu
                    .iter()
                    .any(|(_, _, _, level, profile)| !level.is_empty() || !profile.is_empty())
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
                    let _ = self.restore();
                } else if let Err(sync_error) = self.sync_journal() {
                    eprintln!(
                        "syszen-helper: failed to update hardware state journal: {sync_error}"
                    );
                }
                return Err(error);
            }
            self.sync_journal()
        }

        fn restore(&mut self) -> io::Result<()> {
            // Restore only values that still carry what syszen wrote. If an
            // administrator or another tool changed a knob after apply, that
            // newer value wins instead of being overwritten by our snapshot.
            // A failed write keeps its journal entry pending for the next
            // restore or helper start instead of being forgotten.
            self.restore_epp();
            self.restore_gpu();
            self.restore_watermark();
            self.restore_thp_defrag();
            let _ = self.dma_latency_fd.take();
            self.active_owner_uid = None;
            if let Err(error) = self.sync_journal() {
                eprintln!("syszen-helper: failed to update hardware state journal: {error}");
                return Err(error);
            }
            if self.has_applied_state() {
                return Err(io::Error::other("hardware restore incomplete"));
            }
            Ok(())
        }

        fn check_heartbeat_timeout(&mut self) {
            if self.active_owner_uid.is_some() && self.last_heartbeat.elapsed() > HEARTBEAT_TIMEOUT
            {
                let _ = self.restore();
            }
        }
    }

    fn restore_written(
        path: &Path,
        original: &str,
        current: io::Result<Option<String>>,
        written: &[String],
    ) -> Vec<String> {
        if written.is_empty() {
            return Vec::new();
        }
        match current {
            Ok(Some(current)) if written.iter().any(|value| value == &current) => {
                if write_value(path, original).is_ok() {
                    Vec::new()
                } else {
                    written.to_vec()
                }
            }
            Ok(_) => Vec::new(),
            Err(_) => written.to_vec(),
        }
    }

    impl Drop for HwBoostGuard {
        fn drop(&mut self) {
            let _ = self.restore();
        }
    }

    fn parse_cold_anon_ranges(maps_text: &str, max_bytes: usize) -> Vec<(usize, usize)> {
        if max_bytes == 0 {
            return Vec::new();
        }
        let chunk_bytes = HELPER_MADV_CHUNK_BYTES.max(1);
        let mut ranges = Vec::with_capacity((max_bytes / chunk_bytes).saturating_add(1).min(64));
        let mut remaining = max_bytes;

        for line in maps_text.lines() {
            if remaining == 0 {
                break;
            }
            let mut fields = line.split_whitespace();
            let (Some(addr_range), Some(perms), Some(_offset), Some(_dev), Some(inode)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            if perms != "rw-p" {
                continue;
            }
            if inode.parse::<u64>().ok() != Some(0) {
                continue;
            }
            match fields.next() {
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

    // Fail closed: an unreadable status file means we cannot prove the target
    // has no locked pages, and touching a locked realtime process is worse than
    // skipping the madvise.
    fn has_vm_lock(pid: i32) -> bool {
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            return true;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmLck:") {
                let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                else {
                    return true;
                };
                return kb > 0;
            }
        }
        true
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
        let mut fields = text.split_whitespace();
        let _ = fields.next()?;
        let compr_data_size = fields.next()?.parse::<u64>().ok()?;
        let mem_used_total = fields.next()?.parse::<u64>().ok()?;
        Some((compr_data_size, mem_used_total))
    }

    // Machines may expose more than one zram device (zram0, zram1, ...), so the
    // device is discovered at runtime instead of assuming zram0. Compaction and
    // recompression act on the device that currently holds the most compressed
    // memory, because that is where reclaiming bytes actually helps.
    fn zram_device_paths(device: &str) -> PathBuf {
        Path::new(ZRAM_BLOCK_DIR).join(device)
    }

    fn list_zram_devices() -> Vec<String> {
        let mut devices: Vec<String> = match fs::read_dir(ZRAM_BLOCK_DIR) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.starts_with("zram"))
                .collect(),
            Err(_) => Vec::new(),
        };
        devices.sort();
        devices
    }

    fn read_mm_stat_of(device: &str) -> io::Result<(u64, u64)> {
        let text = fs::read_to_string(zram_device_paths(device).join(ZRAM_MM_STAT_FILE))?;
        parse_mm_stat(&text).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    }

    fn busiest_zram() -> Option<String> {
        list_zram_devices()
            .into_iter()
            .filter_map(|device| read_mm_stat_of(&device).ok().map(|stat| (device, stat.1)))
            .max_by_key(|(_, mem_used_total)| *mem_used_total)
            .map(|(device, _)| device)
    }

    fn handle_zram_compact(req: &HelperRequest) -> HelperResponse {
        // Caller authorization is checked in handle_request.
        let Some(device) = busiest_zram() else {
            return HelperResponse::err(req.cmd, ENOENT_ZRAM);
        };
        let (compr_data_size, mem_used_total) = match read_mm_stat_of(&device) {
            Ok(values) => values,
            Err(error) => return HelperResponse::err(req.cmd, errno(&error)),
        };

        let mut response = HelperResponse::ok(HelperCmd::ZramCompact);
        response.value = mem_used_total;
        if mem_used_total < compr_data_size.saturating_add(req.max_bytes) {
            return response;
        }

        let compact_path = zram_device_paths(&device).join(ZRAM_COMPACT_FILE);
        if let Err(error) = write_value(&compact_path, "1") {
            return HelperResponse::err(req.cmd, errno(&error));
        }
        let (_compr_after, mem_after) = match read_mm_stat_of(&device) {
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
        let Some(device) = busiest_zram() else {
            return HelperResponse::err(req.cmd, ENOENT_ZRAM);
        };
        let paths = zram_device_paths(&device);
        let algorithm = match fs::read_to_string(paths.join(ZRAM_RECOMP_ALGORITHM_FILE)) {
            Ok(text) => text,
            Err(error) => return HelperResponse::err(req.cmd, errno(&error)),
        };
        if !has_active_recomp_algorithm(&algorithm) {
            return HelperResponse::err(req.cmd, EOPNOTSUPP);
        }
        let before = read_mm_stat_of(&device)
            .ok()
            .map(|(_, mem)| mem)
            .unwrap_or(0);
        if let Err(error) = write_value(&paths.join(ZRAM_IDLE_FILE), "all") {
            return HelperResponse::err(req.cmd, errno(&error));
        }
        if let Err(error) = write_value(&paths.join(ZRAM_RECOMPRESS_FILE), "type=idle") {
            return HelperResponse::err(req.cmd, errno(&error));
        }
        let after = read_mm_stat_of(&device)
            .ok()
            .map(|(_, mem)| mem)
            .unwrap_or(before);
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
            return match guard.restore() {
                Ok(()) => HelperResponse::ok(HelperCmd::SetGamingHw),
                Err(error) => HelperResponse::err(req.cmd, errno(&error)),
            };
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

    struct MadvBucket {
        uid: u32,
        tokens_milli: u64,
        updated_at: Instant,
    }

    struct HelperRateLimiter {
        madv_buckets: Vec<MadvBucket>,
        last_zram_compact: Option<Instant>,
        last_zram_recompress: Option<Instant>,
        last_hw_apply: Option<Instant>,
    }

    impl HelperRateLimiter {
        fn new() -> Self {
            Self {
                madv_buckets: Vec::new(),
                last_zram_compact: None,
                last_zram_recompress: None,
                last_hw_apply: None,
            }
        }

        fn allow(
            &mut self,
            req: &HelperRequest,
            cred_uid: u32,
            owner_uid: Option<u32>,
            now: Instant,
        ) -> bool {
            match HelperCmd::from_u16(req.cmd) {
                Some(HelperCmd::Ping) => true,
                Some(HelperCmd::MadvCold | HelperCmd::MadvPageout) => {
                    self.allow_madv(req, cred_uid, now)
                }
                Some(HelperCmd::ZramCompact) => {
                    Self::allow_cooldown(&mut self.last_zram_compact, ZRAM_COOLDOWN, now)
                }
                Some(HelperCmd::ZramRecompress) => {
                    Self::allow_cooldown(&mut self.last_zram_recompress, ZRAM_COOLDOWN, now)
                }
                Some(HelperCmd::SetGamingHw) => {
                    if req.flags & HW_FLAG_ACTIVE == 0 || owner_uid == Some(cred_uid) {
                        true
                    } else {
                        Self::allow_cooldown(&mut self.last_hw_apply, HW_APPLY_COOLDOWN, now)
                    }
                }
                None => false,
            }
        }

        fn allow_cooldown(slot: &mut Option<Instant>, cooldown: Duration, now: Instant) -> bool {
            if slot.is_some_and(|last| {
                now.checked_duration_since(last)
                    .is_some_and(|elapsed| elapsed < cooldown)
            }) {
                return false;
            }
            *slot = Some(now);
            true
        }

        fn allow_madv(&mut self, req: &HelperRequest, cred_uid: u32, now: Instant) -> bool {
            // One token per request plus roughly one per 64 MiB advised. The
            // burst capacity covers a full aggressive batch; the refill bounds
            // sustained process_madvise work from any single peer without
            // letting one peer starve the daemon's own bucket.
            let cost_milli = 1_000_u64.saturating_add(req.max_bytes / (64 * 1024));
            let index = match self
                .madv_buckets
                .iter()
                .position(|bucket| bucket.uid == cred_uid)
            {
                Some(index) => index,
                None => {
                    if self.madv_buckets.len() >= MADV_RATE_MAX_PEERS {
                        if let Some((oldest, _)) = self
                            .madv_buckets
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, bucket)| bucket.updated_at)
                        {
                            self.madv_buckets.remove(oldest);
                        }
                    }
                    self.madv_buckets.push(MadvBucket {
                        uid: cred_uid,
                        tokens_milli: MADV_RATE_CAPACITY_MILLI,
                        updated_at: now,
                    });
                    self.madv_buckets.len() - 1
                }
            };
            let bucket = &mut self.madv_buckets[index];
            let elapsed_ms = now
                .checked_duration_since(bucket.updated_at)
                .map_or(0, |elapsed| {
                    elapsed.as_millis().min(u128::from(u64::MAX)) as u64
                });
            bucket.tokens_milli = bucket
                .tokens_milli
                .saturating_add(elapsed_ms.saturating_mul(MADV_RATE_REFILL_MILLI_PER_MS))
                .min(MADV_RATE_CAPACITY_MILLI);
            bucket.updated_at = now;
            if bucket.tokens_milli < cost_milli {
                return false;
            }
            bucket.tokens_milli -= cost_milli;
            true
        }
    }

    fn handle_request(
        req: &HelperRequest,
        cred_uid: u32,
        attached_fd: Option<OwnedFd>,
        guard: &mut HwBoostGuard,
        limiter: &mut HelperRateLimiter,
    ) -> HelperResponse {
        // Strict per-command validation runs before authorization, rate
        // limiting and every side effect: a malformed request must not change
        // hardware state, consume a cooldown or reach process_madvise.
        if !req.validate(attached_fd.is_some()) {
            return HelperResponse::err(req.cmd, EINVAL);
        }
        match HelperCmd::from_u16(req.cmd) {
            Some(HelperCmd::Ping) => {
                let mut response = HelperResponse::ok(HelperCmd::Ping);
                response.value = 1;
                response
            }
            Some(HelperCmd::MadvCold) => {
                if limiter.allow(req, cred_uid, guard.active_owner_uid, Instant::now()) {
                    handle_madv(req, cred_uid, attached_fd, MADV_COLD)
                } else {
                    HelperResponse::err(req.cmd, EAGAIN)
                }
            }
            Some(HelperCmd::MadvPageout) => {
                if limiter.allow(req, cred_uid, guard.active_owner_uid, Instant::now()) {
                    handle_madv(req, cred_uid, attached_fd, MADV_PAGEOUT)
                } else {
                    HelperResponse::err(req.cmd, EAGAIN)
                }
            }
            Some(HelperCmd::ZramCompact) => {
                if !authorize_global_action(guard, cred_uid) {
                    HelperResponse::err(req.cmd, EPERM)
                } else if limiter.allow(req, cred_uid, guard.active_owner_uid, Instant::now()) {
                    handle_zram_compact(req)
                } else {
                    HelperResponse::err(req.cmd, EAGAIN)
                }
            }
            Some(HelperCmd::ZramRecompress) => {
                if !authorize_global_action(guard, cred_uid) {
                    HelperResponse::err(req.cmd, EPERM)
                } else if limiter.allow(req, cred_uid, guard.active_owner_uid, Instant::now()) {
                    handle_zram_recompress(req)
                } else {
                    HelperResponse::err(req.cmd, EAGAIN)
                }
            }
            Some(HelperCmd::SetGamingHw) => {
                // Unauthorized callers get EPERM without consuming the apply
                // cooldown; the owner heartbeat and restore are exempt inside
                // the limiter.
                let authorized =
                    (cred_uid == 0 || cred_uid >= 1000) && !guard.owner_conflict(cred_uid);
                if authorized
                    && !limiter.allow(req, cred_uid, guard.active_owner_uid, Instant::now())
                {
                    HelperResponse::err(req.cmd, EAGAIN)
                } else {
                    handle_set_gaming_hw(req, cred_uid, guard)
                }
            }
            None => HelperResponse::err(req.cmd, EINVAL),
        }
    }

    fn send_response(client: &OwnedFd, response: &HelperResponse) {
        let payload = response.as_bytes();
        let _ = seqpacket_send_fd(client.as_raw_fd(), payload, None);
    }

    fn handle_client(client: OwnedFd, guard: &mut HwBoostGuard, limiter: &mut HelperRateLimiter) {
        let mut buffer = [0u8; 4096];
        let (received, attached_fd) = match seqpacket_recv_fd(client.as_raw_fd(), &mut buffer) {
            Ok(result) => result,
            Err(_) => {
                // Truncated, oversized or malformed-control packets are
                // rejected by seqpacket_recv_fd without interpreting them;
                // answer EINVAL so a waiting client backs off instead of
                // timing out. Sending to a vanished peer simply fails.
                send_response(&client, &HelperResponse::err(0, EINVAL));
                return;
            }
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
        let response = handle_request(&req, cred.uid, attached_fd, guard, limiter);
        send_response(&client, &response);
    }

    fn run() -> io::Result<()> {
        // RULE explicit-file-mode: global hardware mutation is not for every
        // local account. The socket is 0660 in the syszen-hw group, matching the
        // network helper; systemd sets SocketGroup for the socket-activated path
        // and this mode is what a manual run gets.
        let listen_fd = seqpacket_listen(HELPER_SOCKET_PATH, 0o660)?;
        let signal_fd = SignalFd::new(&[SIGTERM, SIGINT])?;
        let epoll = Epoll::new()?;
        epoll.add(listen_fd.as_raw_fd(), EPOLLIN, TOKEN_LISTEN)?;
        epoll.add(signal_fd.as_raw_fd(), EPOLLIN, TOKEN_SIGNAL)?;

        let mut guard = HwBoostGuard::new();
        guard.recover_journal();
        let mut limiter = HelperRateLimiter::new();
        let mut events = [(); 16].map(|_| EpollEvent { events: 0, data: 0 });

        loop {
            let ready = match epoll.wait(&mut events, 5000) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    guard.check_heartbeat_timeout();
                    continue;
                }
                Err(error) => {
                    // The epoll loop is the only place that restores on the way
                    // out; returning without it would leave the hardware boost
                    // applied with nobody to roll it back.
                    let _ = guard.restore();
                    return Err(error);
                }
            };

            guard.check_heartbeat_timeout();

            for event in events.iter().take(ready) {
                if event.data == TOKEN_SIGNAL {
                    while signal_fd.read_signal().is_some() {}
                    let _ = guard.restore();
                    return Ok(());
                }
                if event.data != TOKEN_LISTEN {
                    continue;
                }
                if event.events & EPOLLIN == 0 {
                    if event.events & (EPOLLERR | EPOLLHUP) != 0 {
                        let _ = guard.restore();
                        return Err(io::Error::other("listen socket error"));
                    }
                    continue;
                }
                match seqpacket_accept(listen_fd.as_raw_fd(), Duration::from_millis(100)) {
                    Ok(Some(client)) => handle_client(client, &mut guard, &mut limiter),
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

    pub(super) fn entry() -> std::process::ExitCode {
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
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        const TEST_BOOT_ID: &str = "11111111-2222-3333-4444-555555555555";

        fn temp_root(name: &str) -> PathBuf {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "syszen-helper-test-{}-{}-{name}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            fs::canonicalize(path).unwrap()
        }

        fn write_file(path: &Path, value: &str) {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, value).unwrap();
        }

        fn write_journal(root: &Path, text: &str) -> PathBuf {
            let path = root.join("state/hw-state");
            write_file(&path, text);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }

        fn fake_boosted_hardware(root: &Path) -> (PathBuf, PathBuf) {
            let epp = root
                .join("sys/devices/system/cpu/cpu0/cpufreq/policy0/energy_performance_preference");
            write_file(&epp, "performance\n");
            let gpu = root.join("sys/devices/pci0000:00/0000:03:00.0");
            write_file(&gpu.join("vendor"), "0x1002\n");
            write_file(&gpu.join("power_dpm_force_performance_level"), "manual\n");
            write_file(
                &gpu.join("pp_power_profile_mode"),
                "0 BOOTUP_DEFAULT:\n1 3D_FULL_SCREEN*:\n",
            );
            write_file(&root.join("proc/sys/vm/watermark_scale_factor"), "50\n");
            write_file(
                &root.join("sys/kernel/mm/transparent_hugepage/defrag"),
                "always defer [defer+madvise] madvise never\n",
            );
            (epp, gpu)
        }

        fn journal_text(epp: &Path, gpu: &Path, boot_id: &str) -> String {
            format!(
                "syszen-hw 1\nboot {boot_id}\nowner 1000\n\
                 epp balance_power performance {}\n\
                 gpu auto manual 0 1 {}\n\
                 wm 10 50\nthp always defer+madvise\n",
                epp.display(),
                gpu.display()
            )
        }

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
        fn parse_mm_stat_reads_the_two_counters_only() {
            // Fields: orig_data_size compr_data_size mem_used_total mem_used_max ...
            assert_eq!(
                parse_mm_stat("1024 512 384 400 0 0 0 0 0\n"),
                Some((512, 384))
            );
            assert_eq!(parse_mm_stat("1024 512"), None);
            assert_eq!(parse_mm_stat("1024 notanumber 384"), None);
            assert_eq!(parse_mm_stat(""), None);
            assert_eq!(parse_mm_stat("   "), None);
        }

        #[test]
        fn recomp_algorithms_must_have_a_selected_name() {
            assert!(has_active_recomp_algorithm("[lz4] lzo-rle zstd"));
            assert!(has_active_recomp_algorithm("lzo lz4 [zstd]"));
            assert!(!has_active_recomp_algorithm("lz4 lzo-rle"));
            assert!(!has_active_recomp_algorithm("lz4 [] zstd"));
            assert!(!has_active_recomp_algorithm("[unterminated"));
            assert!(!has_active_recomp_algorithm(""));
        }

        #[test]
        fn token_boot_id_and_bdf_validators_are_strict() {
            assert!(valid_token("abc_123.4+5-6"));
            assert!(!valid_token(""));
            assert!(!valid_token("has space"));
            assert!(!valid_token(&"x".repeat(33)));
            assert!(!valid_token("semi;colon"));

            assert!(valid_boot_id("12345678-1234-1234-1234-1234567890ab"));
            assert!(!valid_boot_id("123456781234123412341234567890ab"));
            assert!(!valid_boot_id("12345678-1234-1234-1234-1234567890a"));
            assert!(!valid_boot_id("zzzzzzzz-1234-1234-1234-1234567890ab"));
            assert!(!valid_boot_id(""));

            assert!(valid_bdf("0000:03:00.0"));
            assert!(!valid_bdf("0000-03-00.0"));
            assert!(!valid_bdf("0000:03:00"));
            assert!(!valid_bdf("0000:03:00.zz"));
        }

        #[test]
        fn journal_paths_must_stay_under_the_prefix() {
            let prefix = Path::new("/sys/devices");
            assert!(valid_journal_path(
                Path::new("/sys/devices/system/cpu/cpu0/x"),
                prefix
            ));
            assert!(!valid_journal_path(
                Path::new("/sys/class/net/eth0/x"),
                prefix
            ));
            assert!(!valid_journal_path(
                Path::new("/sys/devices/../etc/passwd"),
                prefix
            ));
            assert!(!valid_journal_path(
                Path::new("sys/devices/relative"),
                prefix
            ));
            assert!(!valid_journal_path(Path::new("/sys/devices/a b"), prefix));
        }

        #[test]
        fn written_lists_roundtrip_and_reject_duplicates() {
            assert_eq!(parse_written_list("-", |_| true), Some(Vec::new()));
            assert_eq!(
                parse_written_list("a,b,c", |_| true),
                Some(vec!["a".to_string(), "b".to_string(), "c".to_string()])
            );
            // Duplicates are rejected instead of silently collapsing.
            assert_eq!(parse_written_list("a,a", |_| true), None);
            // A rejected value rejects the whole line.
            assert_eq!(parse_written_list("a,bad", |v| v != "bad"), None);
            // Empty component is not a token.
            assert_eq!(parse_written_list("a,,b", |_| true), None);
            // Overflow past MAX_WRITTEN_VALUES is rejected.
            let too_many = (0..=MAX_WRITTEN_VALUES)
                .map(|i| format!("v{i}"))
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(parse_written_list(&too_many, |_| true), None);

            assert_eq!(format_written_list(&[]), "-");
            assert_eq!(
                format_written_list(&["x".to_string(), "y".to_string()]),
                "x,y"
            );

            let mut values = Vec::new();
            add_written(&mut values, "x");
            add_written(&mut values, "x");
            assert_eq!(values, vec!["x".to_string()]);
            for i in 0..MAX_WRITTEN_VALUES {
                add_written(&mut values, &format!("n{i}"));
            }
            // The oldest entries are dropped, never the newest: "x" is evicted
            // once the list would exceed the bound.
            assert_eq!(values.len(), MAX_WRITTEN_VALUES);
            assert!(!values.iter().any(|v| v == "x"));
            assert_eq!(values[0], "n0");
            assert_eq!(
                values.last().unwrap(),
                &format!("n{}", MAX_WRITTEN_VALUES - 1)
            );
            remove_written(&mut values, "n0");
            assert!(!values.iter().any(|v| v == "n0"));
            remove_written(&mut values, "absent");
            assert_eq!(values.len(), MAX_WRITTEN_VALUES - 1);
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

        /// Builds a root that matches the real sysfs layout HwPaths::test expects:
        /// policies live directly under `cpufreq/policyN`, and `cardN/device` is a
        /// symlink into the PCI device tree.
        fn real_layout_root(root: &Path) -> (PathBuf, PathBuf) {
            let epp =
                root.join("sys/devices/system/cpu/cpufreq/policy0/energy_performance_preference");
            write_file(&epp, "performance\n");
            let gpu = root.join("sys/devices/pci0000:00/0000:03:00.0");
            write_file(&gpu.join("vendor"), "0x1002\n");
            write_file(&gpu.join("power_dpm_force_performance_level"), "manual\n");
            write_file(
                &gpu.join("pp_power_profile_mode"),
                "0 BOOTUP_DEFAULT:\n1 3D_FULL_SCREEN*:\n",
            );
            let card = root.join("sys/class/drm/card0");
            fs::create_dir_all(&card).unwrap();
            std::os::unix::fs::symlink(&gpu, card.join("device")).unwrap();
            write_file(&root.join("proc/sys/vm/watermark_scale_factor"), "50\n");
            write_file(
                &root.join("sys/kernel/mm/transparent_hugepage/defrag"),
                "always defer [defer+madvise] madvise never\n",
            );
            (epp, gpu)
        }

        #[test]
        fn savers_capture_the_original_hardware_state_once() {
            let root = temp_root("savers");
            let (epp, gpu) = real_layout_root(&root);
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));

            guard.ensure_epp_saved();
            assert!(guard.epp_saved);
            assert_eq!(guard.saved_epp.len(), 1);
            assert_eq!(guard.saved_epp[0].0, epp);
            assert_eq!(guard.saved_epp[0].1, "performance");
            assert!(guard.saved_epp[0].2.is_empty(), "nothing written yet");

            guard.ensure_gpu_saved();
            assert!(guard.gpu_saved);
            assert_eq!(guard.saved_gpu.len(), 1);
            assert_eq!(guard.saved_gpu[0].0, gpu);
            assert_eq!(guard.saved_gpu[0].1, "manual");
            assert_eq!(guard.saved_gpu[0].2, "1", "starred profile index");

            guard.ensure_watermark_saved();
            assert!(guard.watermark_saved);
            assert_eq!(guard.saved_watermark.as_deref(), Some("50"));

            guard.ensure_thp_saved();
            assert!(guard.thp_saved);
            assert_eq!(guard.saved_thp_defrag.as_deref(), Some("defer+madvise"));

            // A second pass must not duplicate entries or lose the originals.
            guard.ensure_epp_saved();
            guard.ensure_gpu_saved();
            guard.ensure_watermark_saved();
            guard.ensure_thp_saved();
            assert_eq!(guard.saved_epp.len(), 1);
            assert_eq!(guard.saved_gpu.len(), 1);
            assert_eq!(guard.saved_watermark.as_deref(), Some("50"));
        }

        #[test]
        fn savers_report_absence_when_hardware_is_unavailable() {
            let root = temp_root("no-hw");
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.ensure_epp_saved();
            guard.ensure_gpu_saved();
            guard.ensure_watermark_saved();
            guard.ensure_thp_saved();
            // epp_saved/gpu_saved only record that the save pass ran; the
            // watermark/thp flags mirror whether an original was captured.
            assert!(guard.saved_epp.is_empty(), "no policy wrote a preference");
            assert!(guard.saved_gpu.is_empty(), "no AMD card under the prefix");
            assert!(guard.saved_watermark.is_none());
            assert!(!guard.watermark_saved);
            assert!(guard.saved_thp_defrag.is_none());
            assert!(!guard.thp_saved);
        }

        #[test]
        fn journal_snapshot_covers_only_what_we_wrote() {
            let root = temp_root("snapshot");
            let (epp, gpu) = real_layout_root(&root);
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            assert!(guard.journal_snapshot().is_none(), "nothing saved yet");

            guard.ensure_epp_saved();
            guard.ensure_watermark_saved();
            assert!(
                guard.journal_snapshot().is_none(),
                "saved but unwritten must not be journaled"
            );

            guard.saved_epp[0].2 = vec!["powersave".to_owned()];
            let snapshot = guard.journal_snapshot().expect("our write is journaled");
            assert_eq!(snapshot.boot_id, TEST_BOOT_ID);
            assert_eq!(
                snapshot.epp,
                vec![(epp, "performance".to_owned(), vec!["powersave".to_owned()])]
            );
            assert!(snapshot.gpu.is_empty());
            assert!(
                snapshot.watermark.is_none(),
                "unwritten watermark is dropped"
            );
            assert!(snapshot.thp.is_none());

            // A gpu write is journaled with both of its written knobs.
            guard.saved_gpu.push((
                gpu,
                "manual".to_owned(),
                "1".to_owned(),
                vec!["auto".to_owned()],
                Vec::new(),
            ));
            let snapshot = guard.journal_snapshot().expect("gpu write is journaled");
            assert_eq!(snapshot.gpu.len(), 1);
            assert_eq!(snapshot.gpu[0].3, vec!["auto".to_owned()]);
            assert!(snapshot.gpu[0].4.is_empty());
        }

        #[test]
        fn sync_journal_requires_a_boot_id_and_cleans_up_after_itself() {
            let root = temp_root("sync");
            let (_epp, _gpu) = real_layout_root(&root);
            let journal = root.join("state/hw-state");
            fs::create_dir_all(journal.parent().unwrap()).unwrap();

            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.ensure_epp_saved();
            guard.saved_epp[0].2 = vec!["powersave".to_owned()];
            assert!(guard.sync_journal().is_ok());
            let text = fs::read_to_string(&journal).expect("journal written");
            assert!(text.starts_with("syszen-hw 1\n"), "{text}");
            assert!(text.contains(TEST_BOOT_ID), "{text}");
            assert!(
                !journal.with_extension("tmp").exists(),
                "tmp file is renamed away"
            );

            // Nothing new to record: the cached bytes mean no rewrite happens.
            assert!(guard.sync_journal().is_ok());

            // Dropping our ownership of the write removes the journal again.
            guard.saved_epp.clear();
            assert!(guard.journal_snapshot().is_none());
            assert!(guard.sync_journal().is_ok());
            assert!(!journal.exists(), "journal removed when nothing is held");

            // An unknown boot id is fatal instead of guessing.
            let mut bad = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            bad.paths.boot_id = None;
            bad.ensure_epp_saved();
            bad.saved_epp[0].2 = vec!["powersave".to_owned()];
            let error = bad.sync_journal().expect_err("boot id is mandatory");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }

        #[test]
        fn gaming_hw_handler_round_trip() {
            let root = temp_root("gaming-hw-round-trip");
            let (epp, gpu) = real_layout_root(&root);
            let paths = HwPaths::test(&root, TEST_BOOT_ID);
            let journal = paths.journal.clone().unwrap();
            let journal_tmp = journal.with_extension("tmp");
            let dma = paths.dma_latency.clone();
            let knobs = [
                (
                    epp.clone(),
                    "balance_power\n",
                    "performance",
                    "balance_power",
                ),
                (
                    gpu.join("power_dpm_force_performance_level"),
                    "auto\n",
                    "manual",
                    "auto",
                ),
                (
                    gpu.join("pp_power_profile_mode"),
                    "0 BOOTUP_DEFAULT*:\n1 3D_FULL_SCREEN:\n",
                    "1",
                    "0",
                ),
                (paths.watermark.clone(), "10\n", "50", "10"),
                (
                    paths.thp_defrag.clone(),
                    "[always] defer defer+madvise madvise never\n",
                    "defer+madvise",
                    "always",
                ),
            ];
            for (path, initial, _, _) in &knobs {
                write_file(path, initial);
            }
            fs::create_dir_all(dma.parent().unwrap()).unwrap();
            fs::write(&dma, [0; 4]).unwrap();
            fs::create_dir_all(journal.parent().unwrap()).unwrap();
            let mut guard = HwBoostGuard::new_with_paths(paths);

            let restore = HelperRequest::new(HelperCmd::SetGamingHw);
            let mut gaming = restore;
            gaming.flags = HW_FLAG_ACTIVE
                | HW_FLAG_EPP_PERF
                | HW_FLAG_GPU_BOOST
                | HW_FLAG_WATERMARK
                | HW_FLAG_THP_DEFRAG
                | HW_FLAG_DMA_LATENCY;
            gaming.arg0 = GpuProfile::FullScreen3D as u64;
            gaming.watermark_scale = 50;
            gaming.dma_latency_us = 25;
            assert!(gaming.validate(false));
            assert!(restore.is_hw_restore());

            let expected_journal = journal_text(&epp, &gpu, TEST_BOOT_ID);
            for phase in ["Gaming", "heartbeat"] {
                let previous_heartbeat = Instant::now() - HEARTBEAT_TIMEOUT;
                guard.last_heartbeat = previous_heartbeat;
                let response = handle_set_gaming_hw(&gaming, 1000, &mut guard);
                assert_eq!(response.cmd, gaming.cmd, "{phase}");
                assert_eq!((response.status, response.err_no), (0, 0), "{phase}");
                assert_eq!(response.value, u64::from(gaming.flags), "{phase}");
                assert_eq!(guard.active_owner_uid, Some(1000), "{phase}");
                assert!(guard.last_heartbeat > previous_heartbeat, "{phase}");
                for (path, _, boosted, _) in &knobs {
                    assert_eq!(
                        read_trim(path).as_deref(),
                        Some(*boosted),
                        "{phase}: {path:?}"
                    );
                }
                assert!(guard.dma_latency_fd.is_some(), "{phase}");
                assert!(
                    fs::read(&dma).unwrap().ends_with(&25i32.to_ne_bytes()),
                    "{phase}"
                );
                assert_eq!(
                    fs::read_to_string(&journal).unwrap(),
                    expected_journal,
                    "{phase}"
                );
                assert!(!journal_tmp.exists(), "{phase}");
            }

            let response = handle_set_gaming_hw(&restore, 1000, &mut guard);
            assert_eq!(response.cmd, restore.cmd);
            assert_eq!(
                (response.status, response.err_no, response.value),
                (0, 0, 0)
            );
            for (path, _, _, original) in &knobs {
                assert_eq!(read_trim(path).as_deref(), Some(*original), "{path:?}");
            }
            assert!(guard.active_owner_uid.is_none());
            assert!(guard.dma_latency_fd.is_none());
            assert!(guard.journal_snapshot().is_none());
            assert!(!journal.exists());
            assert!(!journal_tmp.exists());
            drop(guard);
            fs::remove_dir_all(root).unwrap();
        }

        #[test]
        fn gaming_hw_restore_reports_pending_hardware_and_retries() {
            let root = temp_root("restore-pending");
            let epp =
                root.join("sys/devices/system/cpu/cpufreq/policy0/energy_performance_preference");
            let paths = HwPaths::test(&root, TEST_BOOT_ID);
            let journal = paths.journal.clone().unwrap();
            let watermark = paths.watermark.clone();
            write_file(&epp, "balance_power");
            write_file(&watermark, "50");
            fs::create_dir_all(journal.parent().unwrap()).unwrap();
            let mut guard = HwBoostGuard::new_with_paths(paths);
            let restore = HelperRequest::new(HelperCmd::SetGamingHw);
            let mut boost = restore;
            boost.flags = HW_FLAG_ACTIVE | HW_FLAG_EPP_PERF | HW_FLAG_WATERMARK;
            boost.watermark_scale = 100;
            guard.apply(&boost, 1000).unwrap();
            write_file(&watermark, "80");

            fs::remove_file(&epp).unwrap();
            fs::create_dir(&epp).unwrap();
            let failed = handle_set_gaming_hw(&restore, 1000, &mut guard);
            assert!(guard.journal_snapshot().is_some());
            assert!(journal.is_file());

            fs::remove_dir(&epp).unwrap();
            write_file(&epp, "performance");
            let retried = handle_set_gaming_hw(&restore, 1000, &mut guard);
            assert_eq!(read_trim(&epp).as_deref(), Some("balance_power"));
            assert_eq!(read_trim(&watermark).as_deref(), Some("80"));
            assert!(!journal.exists());
            drop(guard);
            fs::remove_dir_all(root).unwrap();

            assert_eq!(failed.status, -1);
            assert_eq!(retried.status, 0);
        }

        #[test]
        fn gaming_hw_restore_reports_failed_journal_removal_and_retries() {
            let root = temp_root("restore-journal");
            let epp =
                root.join("sys/devices/system/cpu/cpufreq/policy0/energy_performance_preference");
            let paths = HwPaths::test(&root, TEST_BOOT_ID);
            let journal = paths.journal.clone().unwrap();
            write_file(&epp, "balance_power");
            fs::create_dir_all(journal.parent().unwrap()).unwrap();
            let mut guard = HwBoostGuard::new_with_paths(paths);
            let restore = HelperRequest::new(HelperCmd::SetGamingHw);
            let mut boost = restore;
            boost.flags = HW_FLAG_ACTIVE | HW_FLAG_EPP_PERF;
            guard.apply(&boost, 1000).unwrap();

            let saved_journal = journal.with_extension("saved");
            fs::rename(&journal, &saved_journal).unwrap();
            fs::create_dir(&journal).unwrap();
            let failed = handle_set_gaming_hw(&restore, 1000, &mut guard);
            assert!(guard.journal_snapshot().is_none());
            assert!(journal.is_dir());
            assert_eq!(read_trim(&epp).as_deref(), Some("balance_power"));

            fs::remove_dir(&journal).unwrap();
            fs::rename(&saved_journal, &journal).unwrap();
            let retried = handle_set_gaming_hw(&restore, 1000, &mut guard);
            assert!(!journal.exists());
            drop(guard);
            fs::remove_dir_all(root).unwrap();

            assert_eq!(failed.status, -1);
            assert_eq!(retried.status, 0);
        }

        #[test]
        fn dma_latency_clamps_the_dose_and_reuses_the_open_fd() {
            let root = temp_root("dma");
            let path = root.join("dev/cpu_dma_latency");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, [0u8; 4]).unwrap();
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));

            assert!(
                guard.apply_dma_latency(50_000).is_ok(),
                "clamped, not rejected"
            );
            let stored = fs::read(&path).unwrap();
            assert_eq!(i32::from_ne_bytes(stored[..4].try_into().unwrap()), 1000);
            let fd = guard.dma_latency_fd.as_ref().map(|fd| fd.as_raw_fd());
            assert!(fd.is_some(), "the request fd is kept open");

            assert!(guard.apply_dma_latency(-7).is_ok());
            // A regular file advances its offset, so the newest dose is the tail;
            // the real /dev/cpu_dma_latency is a char device that replaces instead.
            let stored = fs::read(&path).unwrap();
            assert_eq!(
                i32::from_ne_bytes(stored[stored.len() - 4..].try_into().unwrap()),
                0
            );
            assert_eq!(
                guard.dma_latency_fd.as_ref().map(|fd| fd.as_raw_fd()),
                fd,
                "the second write reuses the same fd"
            );
        }

        #[test]
        fn restore_guard_preserves_external_changes() {
            let written = vec!["performance".to_owned()];
            assert!(should_restore(Some("performance"), &written));
            assert!(!should_restore(Some("balance_power"), &written));
            assert!(!should_restore(Some("performance"), &[]));
            assert!(!should_restore(None, &written));
        }

        #[test]
        fn owner_conflict_and_heartbeat_timeout() {
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::disabled());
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
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::disabled());
            guard.active_owner_uid = Some(1000);
            assert!(guard
                .finish_apply(None, Some(io::Error::other("nothing applied")))
                .is_err());
            assert_eq!(guard.active_owner_uid, None);

            guard.active_owner_uid = Some(1000);
            guard.saved_epp.push((
                PathBuf::from("/nonexistent/syszen-epp"),
                "balance_power".to_string(),
                vec!["performance".to_string()],
            ));
            assert!(guard
                .finish_apply(None, Some(io::Error::other("partial")))
                .is_err());
            assert_eq!(guard.active_owner_uid, None);
            assert!(!guard.has_applied_state());

            let mut existing = HwBoostGuard::new_with_paths(HwPaths::disabled());
            existing.active_owner_uid = Some(1000);
            assert!(existing
                .finish_apply(Some(1000), Some(io::Error::other("refresh")))
                .is_err());
            assert_eq!(existing.active_owner_uid, Some(1000));
        }

        #[test]
        fn journal_roundtrip_and_validation() {
            let journal = HwJournal {
                boot_id: TEST_BOOT_ID.to_owned(),
                owner: 1000,
                epp: vec![(
                    PathBuf::from(
                        "/sys/devices/system/cpu/cpu0/cpufreq/policy0/energy_performance_preference",
                    ),
                    "balance_power".to_owned(),
                    vec!["performance".to_owned()],
                )],
                gpu: vec![(
                    PathBuf::from("/sys/devices/pci0000:00/0000:03:00.0"),
                    "auto".to_owned(),
                    "0".to_owned(),
                    vec!["manual".to_owned()],
                    vec!["1".to_owned()],
                )],
                watermark: Some(("10".to_owned(), vec!["50".to_owned(), "80".to_owned()])),
                thp: Some(("always".to_owned(), vec!["defer+madvise".to_owned()])),
            };
            let text = serialize_journal(&journal);
            let parsed = parse_journal(
                &text,
                Path::new("/sys/devices/system/cpu"),
                Path::new("/sys/devices"),
            );
            assert_eq!(parsed, Some(journal));

            let duplicate =
                text.replace("wm 10", &format!("{}wm 10", text.lines().nth(3).unwrap()));
            assert!(parse_journal(
                &duplicate,
                Path::new("/sys/devices/system/cpu"),
                Path::new("/sys/devices")
            )
            .is_none());
            let traversal = text.replace("cpu/cpu0", "cpu/../cpu0");
            assert!(parse_journal(
                &traversal,
                Path::new("/sys/devices/system/cpu"),
                Path::new("/sys/devices")
            )
            .is_none());
            let foreign_written =
                text.replace("balance_power performance", "balance_power balance_power");
            assert!(parse_journal(
                &foreign_written,
                Path::new("/sys/devices/system/cpu"),
                Path::new("/sys/devices")
            )
            .is_none());
        }

        #[test]
        fn journal_recovery_restores_all_knobs_and_removes_state() {
            let root = temp_root("recover");
            let (epp, gpu) = fake_boosted_hardware(&root);
            let journal = write_journal(&root, &journal_text(&epp, &gpu, TEST_BOOT_ID));
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.recover_journal();
            assert_eq!(read_trim(&epp).as_deref(), Some("balance_power"));
            assert_eq!(
                read_trim(&gpu.join("power_dpm_force_performance_level")).as_deref(),
                Some("auto")
            );
            assert_eq!(
                parse_pp_active_index(
                    &fs::read_to_string(gpu.join("pp_power_profile_mode")).unwrap()
                ),
                None
            );
            assert_eq!(
                read_trim(&gpu.join("pp_power_profile_mode")).as_deref(),
                Some("0")
            );
            assert_eq!(
                read_trim(&root.join("proc/sys/vm/watermark_scale_factor")).as_deref(),
                Some("10")
            );
            assert_eq!(
                read_trim(&root.join("sys/kernel/mm/transparent_hugepage/defrag")).as_deref(),
                Some("always")
            );
            assert!(!journal.exists());
            drop(guard);
            let _ = fs::remove_dir_all(root);
        }

        #[test]
        fn journal_recovery_preserves_foreign_and_stale_boot_values() {
            let root = temp_root("foreign");
            let (epp, gpu) = fake_boosted_hardware(&root);
            write_file(&epp, "balance_performance\n");
            write_file(&root.join("proc/sys/vm/watermark_scale_factor"), "80\n");
            let journal = write_journal(&root, &journal_text(&epp, &gpu, TEST_BOOT_ID));
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.recover_journal();
            assert_eq!(read_trim(&epp).as_deref(), Some("balance_performance"));
            assert_eq!(
                read_trim(&root.join("proc/sys/vm/watermark_scale_factor")).as_deref(),
                Some("80")
            );
            assert!(!journal.exists());
            drop(guard);

            let (epp, gpu) = fake_boosted_hardware(&root);
            let journal = write_journal(
                &root,
                &journal_text(&epp, &gpu, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            );
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.recover_journal();
            assert_eq!(read_trim(&epp).as_deref(), Some("performance"));
            assert!(!journal.exists());
            drop(guard);
            let _ = fs::remove_dir_all(root);
        }

        // RULE fail-closed-without-crashloop / audit-2026-12-20 P2-1: an
        // unparsable hardware journal must be preserved (it may hold the only
        // originals) and apply must be refused, instead of the file being deleted.
        #[test]
        fn invalid_journal_is_retained_and_blocks_apply() {
            let root = temp_root("invalid");
            let (epp, _gpu) = fake_boosted_hardware(&root);
            write_file(&epp, "balance_performance\n");
            let journal = write_journal(&root, "syszen-hw 1\nboot {garbage\nnonsense\n");
            assert!(journal.exists());
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.recover_journal();
            assert!(journal.exists(), "the invalid journal must be preserved");
            assert!(guard.journal_blocked, "apply must be blocked");
            // A subsequent apply call is refused with an error rather than mutating.
            let req = HelperRequest::new(HelperCmd::SetGamingHw);
            assert!(guard.apply(&req, 1000).is_err());
            // And the preserved journal is not removed by a sync.
            assert!(journal.exists());
            drop(guard);
            let _ = fs::remove_dir_all(root);
        }

        // RULE optional-knob-non-fatal / audit-2026-12-20 P2-5: a missing optional
        // knob (watermark) must degrade to "skipped" instead of failing the whole
        // first apply and rolling back the boost on kernels where the knob is
        // absent. EPP must come up and stay up.
        #[test]
        fn apply_without_watermark_knob_still_boosts_epp() {
            let root = temp_root("nowm");
            // EPP exists; watermark and dma_latency deliberately do not.
            let (epp, _gpu) = fake_boosted_hardware(&root);
            fs::remove_file(root.join("proc/sys/vm/watermark_scale_factor")).unwrap();
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.recover_journal();

            let mut req = HelperRequest::new(HelperCmd::SetGamingHw);
            req.flags = HW_FLAG_ACTIVE | HW_FLAG_EPP_PERF | HW_FLAG_WATERMARK | HW_FLAG_DMA_LATENCY;
            req.watermark_scale = 50;
            req.dma_latency_us = 18;
            req.arg0 = 1;
            assert!(
                guard.apply(&req, 1000).is_ok(),
                "a missing optional knob must not fail the whole apply"
            );
            assert_eq!(read_trim(&epp).as_deref(), Some("performance"));
            drop(guard);
            let _ = fs::remove_dir_all(root);
        }

        #[test]
        fn journal_recovery_keeps_failed_restore_pending() {
            let root = temp_root("pending");
            let (epp, gpu) = fake_boosted_hardware(&root);
            let journal = write_journal(&root, &journal_text(&epp, &gpu, TEST_BOOT_ID));
            fs::set_permissions(&epp, fs::Permissions::from_mode(0o444)).unwrap();
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.recover_journal();
            assert_eq!(read_trim(&epp).as_deref(), Some("performance"));
            let pending = fs::read_to_string(&journal).unwrap();
            assert!(pending.contains("epp balance_power performance"));
            assert!(!pending.contains("\ngpu "));
            assert!(!pending.contains("\nwm "));
            assert!(!pending.contains("\nthp "));
            drop(guard);

            fs::set_permissions(&epp, fs::Permissions::from_mode(0o644)).unwrap();
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            guard.recover_journal();
            assert_eq!(read_trim(&epp).as_deref(), Some("balance_power"));
            assert!(!journal.exists());
            drop(guard);
            let _ = fs::remove_dir_all(root);
        }

        #[test]
        fn apply_is_fail_closed_without_journal_and_coalesces_heartbeats() {
            let root = temp_root("apply");
            let epp =
                root.join("sys/devices/system/cpu/cpufreq/policy0/energy_performance_preference");
            write_file(&epp, "balance_power\n");
            let mut request = HelperRequest::new(HelperCmd::SetGamingHw);
            request.flags = HW_FLAG_ACTIVE | HW_FLAG_EPP_PERF;
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::test(&root, TEST_BOOT_ID));
            assert!(guard.apply(&request, 1000).is_err());
            assert_eq!(read_trim(&epp).as_deref(), Some("balance_power"));

            fs::create_dir_all(root.join("state")).unwrap();
            guard.apply(&request, 1000).unwrap();
            assert_eq!(read_trim(&epp).as_deref(), Some("performance"));
            let journal = root.join("state/hw-state");
            let first = fs::read(&journal).unwrap();
            assert!(String::from_utf8_lossy(&first).contains("epp balance_power performance"));
            guard.apply(&request, 1000).unwrap();
            assert_eq!(fs::read(&journal).unwrap(), first);
            guard.restore().unwrap();
            assert_eq!(read_trim(&epp).as_deref(), Some("balance_power"));
            assert!(!journal.exists());
            drop(guard);
            let _ = fs::remove_dir_all(root);
        }

        #[test]
        fn handle_request_rejects_invalid_without_side_effects() {
            let mut guard = HwBoostGuard::new_with_paths(HwPaths::disabled());
            guard.active_owner_uid = Some(1000);
            let mut limiter = HelperRateLimiter::new();

            let mut bad_ping = HelperRequest::new(HelperCmd::Ping);
            bad_ping.max_bytes = 1;
            let response = handle_request(&bad_ping, 1000, None, &mut guard, &mut limiter);
            assert_eq!(response.status, -1);
            assert_eq!(response.err_no, EINVAL);
            assert_eq!(guard.active_owner_uid, Some(1000));

            let mut bad_hw = HelperRequest::new(HelperCmd::SetGamingHw);
            bad_hw.flags = 1 << 31;
            let response = handle_request(&bad_hw, 1000, None, &mut guard, &mut limiter);
            assert_eq!(response.status, -1);
            assert_eq!(response.err_no, EINVAL);
            assert_eq!(guard.active_owner_uid, Some(1000));

            let ping = HelperRequest::new(HelperCmd::Ping);
            let response = handle_request(&ping, 1000, None, &mut guard, &mut limiter);
            assert_eq!(response.status, 0);
            assert_eq!(response.value, 1);

            let restore = HelperRequest::new(HelperCmd::SetGamingHw);
            let response = handle_request(&restore, 1000, None, &mut guard, &mut limiter);
            assert_eq!(response.status, 0);
            assert_eq!(guard.active_owner_uid, None);
        }

        #[test]
        fn rate_limiter_exempts_ping_heartbeat_and_restore() {
            let base = Instant::now();
            let mut limiter = HelperRateLimiter::new();

            let ping = HelperRequest::new(HelperCmd::Ping);
            for _ in 0..100 {
                assert!(limiter.allow(&ping, 1000, None, base));
            }

            let mut hw = HelperRequest::new(HelperCmd::SetGamingHw);
            hw.flags = HW_FLAG_ACTIVE | HW_FLAG_EPP_PERF;
            hw.watermark_scale = 50;
            assert!(limiter.allow(&hw, 1000, None, base));
            assert!(!limiter.allow(&hw, 1000, None, base + Duration::from_millis(100)));
            // The current owner heartbeat is never throttled.
            assert!(limiter.allow(&hw, 1000, Some(1000), base + Duration::from_millis(100)));
            let restore = HelperRequest::new(HelperCmd::SetGamingHw);
            assert!(limiter.allow(
                &restore,
                1000,
                Some(1000),
                base + Duration::from_millis(100)
            ));

            let mut compact = HelperRequest::new(HelperCmd::ZramCompact);
            compact.max_bytes = 128 * 1024 * 1024;
            assert!(limiter.allow(&compact, 1000, None, base));
            assert!(!limiter.allow(&compact, 1000, None, base + Duration::from_secs(60)));
            // Recompress has its own cooldown, so a legitimate same-tick pair
            // of compact plus recompress is not blocked.
            let recompress = HelperRequest::new(HelperCmd::ZramRecompress);
            assert!(limiter.allow(&recompress, 1000, None, base + Duration::from_secs(60)));
            assert!(limiter.allow(&compact, 1000, None, base + ZRAM_COOLDOWN));
        }

        #[test]
        fn rate_limiter_bounds_madvise_per_peer_and_refills() {
            let base = Instant::now();
            let mut limiter = HelperRateLimiter::new();
            let mut madv = HelperRequest::new(HelperCmd::MadvPageout);
            madv.pid = 4242;
            madv.starttime = 999_111;
            madv.max_bytes = HELPER_MAX_MADV_BYTES;

            // A full aggressive burst fits; sustained flooding does not.
            for _ in 0..27 {
                assert!(limiter.allow(&madv, 1000, None, base));
            }
            assert!(!limiter.allow(&madv, 1000, None, base));
            // Another peer has its own bucket and cannot starve this one.
            assert!(limiter.allow(&madv, 1001, None, base));
            assert!(limiter.allow(&madv, 1000, None, base + Duration::from_secs(10)));
        }

        #[test]
        fn epp_discovery_keeps_only_numbered_policies_under_the_prefix() {
            let root = temp_root("epp-discovery");
            let prefix = root.join("sys/devices/system/cpu");
            // The real tree keeps the policies directly under the cpufreq root.
            let cpufreq = prefix.join("cpufreq");
            write_file(
                &cpufreq.join("policy0/energy_performance_preference"),
                "balance_power\n",
            );
            write_file(
                &cpufreq.join("policy1/energy_performance_preference"),
                "performance\n",
            );
            // A non-numeric suffix and a policy without the preference file must
            // both be ignored.
            write_file(
                &cpufreq.join("policyX/energy_performance_preference"),
                "performance\n",
            );
            write_file(&cpufreq.join("policy9/other"), "x\n");

            let found = epp_paths_in(&cpufreq, &prefix);
            assert_eq!(
                found.len(),
                2,
                "both numbered policies are found: {found:?}"
            );
            assert!(found[0].ends_with("policy0/energy_performance_preference"));
            assert!(found[1].ends_with("policy1/energy_performance_preference"));
            assert!(found.iter().all(|path| path.starts_with(&prefix)));
            assert_eq!(found, epp_paths_in(&cpufreq, &prefix));

            assert!(
                epp_paths_in(&root.join("missing"), &prefix).is_empty(),
                "an unreadable root yields no paths"
            );
            assert!(
                epp_paths_in(&cpufreq, &root.join("outside-prefix")).is_empty(),
                "paths outside the prefix are rejected"
            );
        }

        #[test]
        fn amd_gpu_discovery_requires_vendor_and_control_files() {
            let root = temp_root("gpu-discovery");
            let prefix = root.join("sys/devices");
            let amd = prefix.join("pci0000:00/0000:03:00.0");
            write_file(&amd.join("vendor"), "0x1002\n");
            write_file(&amd.join("power_dpm_force_performance_level"), "auto\n");
            write_file(&amd.join("pp_power_profile_mode"), "0 BOOTUP_DEFAULT:\n");
            let drm = root.join("sys/class/drm");
            // In real sysfs cardN/device is a symlink to the PCI device.
            let card0 = drm.join("card0");
            fs::create_dir_all(&card0).unwrap();
            std::os::unix::fs::symlink(&amd, card0.join("device")).unwrap();
            // A non-AMD card that has every control file is still rejected.
            let intel = prefix.join("pci0000:00/0000:00:02.0");
            write_file(&intel.join("vendor"), "0x8086\n");
            write_file(&intel.join("power_dpm_force_performance_level"), "auto\n");
            write_file(&intel.join("pp_power_profile_mode"), "0 A:\n");
            let card1 = drm.join("card1");
            fs::create_dir_all(&card1).unwrap();
            std::os::unix::fs::symlink(&intel, card1.join("device")).unwrap();
            // An AMD card without the profile file is rejected as well.
            let partial = prefix.join("pci0000:00/0000:04:00.0");
            write_file(&partial.join("vendor"), "0x1002\n");
            write_file(&partial.join("power_dpm_force_performance_level"), "auto\n");
            let card2 = drm.join("card2");
            fs::create_dir_all(&card2).unwrap();
            std::os::unix::fs::symlink(&partial, card2.join("device")).unwrap();

            let devices = amd_gpu_devices_in(&drm, &prefix);
            assert_eq!(devices, vec![amd.clone()], "only the complete AMD card");
            assert!(devices[0].ends_with("0000:03:00.0"));
            assert!(
                amd_gpu_devices_in(&root.join("missing"), &prefix).is_empty(),
                "an unreadable root yields no devices"
            );
            assert!(
                amd_gpu_devices_in(&drm, &root.join("elsewhere")).is_empty(),
                "devices outside the prefix are rejected"
            );
        }

        #[test]
        fn journal_parser_rejects_malformed_sections() {
            let epp_prefix = Path::new("/sys/devices/system/cpu");
            let gpu_prefix = Path::new("/sys/devices");
            let good = "syszen-hw 1\nboot 0f0e0d0c-0b0a-4908-8706-050403020100\nowner 1000\n\
                        epp balance_power performance /sys/devices/system/cpu/cpu0/cpufreq/policy0/energy_performance_preference\n\
                        gpu auto manual 0 1 /sys/devices/pci0000:00/0000:03:00.0\n\
                        wm 10 50\nthp always defer+madvise\n";
            assert!(parse_journal(good, epp_prefix, gpu_prefix).is_some());

            let cases = [
                // Wrong header version.
                good.replace("syszen-hw 1", "syszen-hw 2"),
                // Missing owner line.
                good.replace("owner 1000\n", "owner\n"),
                // Watermark written value outside 10..=200.
                good.replace("wm 10 50", "wm 10 9"),
                // Watermark original that would be re-formatted.
                good.replace("wm 10 50", "wm 0010 50"),
                // THP written value that is not defer+madvise.
                good.replace("thp always defer+madvise", "thp always madvise"),
                // GPU profile value outside the allow-list.
                good.replace("gpu auto manual 0 1", "gpu auto manual 0 2"),
                // GPU level that would be re-formatted.
                good.replace("gpu auto manual 0 1", "gpu auto manual 00 1"),
                // EPP path outside its prefix.
                good.replace("cpu/cpu0/cpufreq", "cpu/../cpu0/cpufreq"),
                // EPP written value that is not performance.
                good.replace(
                    "epp balance_power performance",
                    "epp balance_power balance_power",
                ),
                // Out-of-order sections.
                good.replace(
                    "wm 10 50\nthp always defer+madvise",
                    "thp always defer+madvise\nwm 10 50",
                ),
                // Unknown section keyword.
                good.replace("wm 10 50", "xx 10 50"),
                // Empty line inside the record.
                good.replace("owner 1000\n", "owner 1000\n\n"),
                // Carriage returns and NUL bytes are refused outright.
                good.replace("\n", "\r\n"),
                good.replace("owner", "ow\0ner"),
            ];
            for case in cases {
                assert!(
                    parse_journal(&case, epp_prefix, gpu_prefix).is_none(),
                    "journal must be refused: {case:?}"
                );
            }
        }

        #[test]
        fn value_helpers_distinguish_missing_files_from_io() {
            let root = temp_root("value-helpers");
            let file = root.join("knob");
            assert_eq!(
                read_trim_state(&file).unwrap(),
                None,
                "a missing override reads as absent, not as an error"
            );
            write_value(&file, "balance_power").unwrap();
            assert_eq!(fs::read_to_string(&file).unwrap(), "balance_power\n");
            assert_eq!(
                read_trim_state(&file).unwrap(),
                Some("balance_power".to_owned())
            );
            write_value(&file, "performance").unwrap();
            assert_eq!(read_trim(&file).as_deref(), Some("performance"));
            let nested_missing = root.join("no-such-parent/knob");
            assert!(
                write_value(&nested_missing, "x").is_err(),
                "writing into a missing parent reports the io error"
            );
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
