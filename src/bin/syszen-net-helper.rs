// Привилегированный Network Guard helper syszen.
// Только std и syszen; клиент отправляет ограниченное желаемое состояние,
// а все argv и sysfs-записи helper выводит сам.

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fmt::Write as FmtWrite;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use syszen::net::{
        decode_net_request, encode_net_response, valid_scope_path, NetGuardCommand,
        NetGuardDesired, NetGuardResponse, NET_HELPER_REQUEST_BUDGET_MS, NET_HELPER_SOCKET_PATH,
        NET_MAX_REQUEST_BYTES,
    };
    use syszen::procfs::{read_pid_session_id, read_pid_starttime, read_pid_uid};
    use syszen::sys::{
        current_euid, kill_process_group_raw, peer_cred, poll_readiness, read_nonblocking,
        seqpacket_accept, seqpacket_listen, seqpacket_recv_fd, seqpacket_send_fd,
        set_fd_nonblocking, write_nonblocking, Epoll, EpollEvent, PollFd, SignalFd, UCred,
        EPOLLERR, EPOLLHUP, EPOLLIN, O_NOFOLLOW, POLLIN, POLLOUT, SIGINT, SIGTERM,
    };

    const TOKEN_LISTEN: u64 = 1;
    const TOKEN_SIGNAL: u64 = 2;
    const EPERM: i32 = 1;
    const EIO: i32 = 5;
    const EAGAIN: i32 = 11;
    const EINVAL: i32 = 22;
    const EOPNOTSUPP: i32 = 95;
    const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(60);
    const APPLY_COOLDOWN: Duration = Duration::from_secs(1);
    const RESTORE_RETRY: Duration = Duration::from_secs(30);
    const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
    const COMMAND_OUTPUT_GRACE: Duration = Duration::from_millis(250);

    // Overall deadline for the request currently being handled. The helper is
    // single-threaded, so a thread-local is enough to let every nested command
    // observe the same budget without threading a parameter through the whole
    // snapshot/apply/verify tree. When the budget is spent, further external
    // commands fail with TimedOut instead of running past the client deadline.
    thread_local! {
        static REQUEST_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    }

    fn with_request_budget<R>(budget: Duration, body: impl FnOnce() -> R) -> R {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                REQUEST_DEADLINE.with(|deadline| deadline.set(None));
            }
        }
        REQUEST_DEADLINE.with(|deadline| deadline.set(Some(Instant::now() + budget)));
        let _clear = Clear;
        body()
    }

    // Remaining request budget, or None when no request scope is active.
    fn request_remaining() -> Option<Duration> {
        REQUEST_DEADLINE.with(|deadline| {
            deadline.get().map(|at| {
                let now = Instant::now();
                if now >= at {
                    Duration::ZERO
                } else {
                    at - now
                }
            })
        })
    }
    const POLL_SLICE: Duration = Duration::from_millis(20);
    const COMMAND_OUTPUT_CLOSE_GRACE: Duration = Duration::from_millis(250);
    const MAX_COMMAND_OUTPUT_BYTES: usize = 256 * 1024;
    const IFB_ALIAS: &str = "syszen-net-v1";
    const INGRESS_FILTER_PREF: &str = "23130";
    const NET_STATE_PATH: &str = "/var/lib/syszen/net-state";
    const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
    const MAX_JOURNAL_BYTES: usize = 16 * 1024;
    const IFB_NAME: &str = "syszen-ifb0";
    const TC: &str = "/usr/bin/tc";
    const NFT: &str = "/usr/bin/nft";
    const IP: &str = "/usr/bin/ip";
    const IW: &str = "/usr/bin/iw";

    type NetResult<T> = Result<T, (i32, &'static str)>;

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    struct BeforeState {
        qdisc: Option<QdiscSnapshot>,
        nft_owned: bool,
        rps_before: Option<u128>,
        wifi_before: Option<bool>,
        ingress_owned: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MechanismState {
        Pending,
        Applying,
        Applied,
        RollingBack,
        Restored,
        Degraded,
        Skipped,
    }

    impl MechanismState {
        fn as_str(self) -> &'static str {
            match self {
                Self::Pending => "pending",
                Self::Applying => "applying",
                Self::Applied => "applied",
                Self::RollingBack => "rolling_back",
                Self::Restored => "restored",
                Self::Degraded => "degraded",
                Self::Skipped => "skipped",
            }
        }

        /// True when the helper may already have mutated this mechanism, so
        /// restore must actively undo/probe it. `Pending` means apply never got
        /// that far, and skipping it keeps an unrelated failure from being
        /// reported as a degraded restore.
        fn touched(self) -> bool {
            matches!(
                self,
                Self::Applying | Self::Applied | Self::RollingBack | Self::Degraded
            )
        }

        fn parse(value: &str) -> Option<Self> {
            match value {
                "pending" => Some(Self::Pending),
                "applying" => Some(Self::Applying),
                "applied" => Some(Self::Applied),
                "rolling_back" => Some(Self::RollingBack),
                "restored" => Some(Self::Restored),
                "degraded" => Some(Self::Degraded),
                "skipped" => Some(Self::Skipped),
                _ => None,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Mechanism {
        Nft,
        Qdisc,
        Rps,
        Wifi,
        Ingress,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct MechanismProgress {
        nft: MechanismState,
        qdisc: MechanismState,
        rps: MechanismState,
        wifi: MechanismState,
        ingress: MechanismState,
    }

    impl MechanismProgress {
        fn owned(mechanism: Mechanism, desired: &NetGuardDesired, before: &BeforeState) -> bool {
            match mechanism {
                Mechanism::Nft => before.nft_owned,
                Mechanism::Qdisc => before.qdisc.is_some(),
                Mechanism::Rps => desired.rps_mask != 0,
                Mechanism::Wifi => before.wifi_before == Some(true),
                Mechanism::Ingress => before.ingress_owned,
            }
        }

        fn pending_for(desired: &NetGuardDesired, before: &BeforeState) -> Self {
            let state = |mechanism| {
                if Self::owned(mechanism, desired, before) {
                    MechanismState::Pending
                } else {
                    MechanismState::Skipped
                }
            };
            Self {
                nft: state(Mechanism::Nft),
                qdisc: state(Mechanism::Qdisc),
                rps: state(Mechanism::Rps),
                wifi: state(Mechanism::Wifi),
                ingress: state(Mechanism::Ingress),
            }
        }

        fn for_phase(desired: &NetGuardDesired, before: &BeforeState, phase: &str) -> Self {
            let mut progress = Self::pending_for(desired, before);
            match phase {
                "prepared" => {}
                "rolled_back" => progress.mark_owned(MechanismState::Restored),
                _ => progress.mark_owned(MechanismState::Applied),
            }
            progress
        }

        fn legacy_for(desired: &NetGuardDesired, before: &BeforeState, phase: &str) -> Self {
            // Legacy journals have no per-mechanism progress. Anything past
            // `prepared` may have mutated every owned mechanism, so recovery
            // must probe and restore all of them.
            Self::for_phase(desired, before, phase)
        }

        fn mark_owned(&mut self, state: MechanismState) {
            for field in [
                &mut self.nft,
                &mut self.qdisc,
                &mut self.rps,
                &mut self.wifi,
                &mut self.ingress,
            ] {
                if *field != MechanismState::Skipped {
                    *field = state;
                }
            }
        }

        fn any_degraded(&self) -> bool {
            self.entries()
                .iter()
                .any(|(_, state)| *state == MechanismState::Degraded)
        }

        fn set(&mut self, mechanism: Mechanism, state: MechanismState) {
            match mechanism {
                Mechanism::Nft => self.nft = state,
                Mechanism::Qdisc => self.qdisc = state,
                Mechanism::Rps => self.rps = state,
                Mechanism::Wifi => self.wifi = state,
                Mechanism::Ingress => self.ingress = state,
            }
        }

        fn entries(&self) -> [(Mechanism, MechanismState); 5] {
            [
                (Mechanism::Nft, self.nft),
                (Mechanism::Qdisc, self.qdisc),
                (Mechanism::Rps, self.rps),
                (Mechanism::Wifi, self.wifi),
                (Mechanism::Ingress, self.ingress),
            ]
        }

        fn is_consistent_with(
            &self,
            desired: &NetGuardDesired,
            before: &BeforeState,
            phase: &str,
        ) -> bool {
            if self.entries().iter().any(|(mechanism, state)| {
                Self::owned(*mechanism, desired, before) != (*state != MechanismState::Skipped)
            }) {
                return false;
            }
            let all = |allowed: &[MechanismState]| {
                self.entries()
                    .iter()
                    .all(|(_, state)| allowed.contains(state))
            };
            match phase {
                "prepared" => all(&[MechanismState::Pending, MechanismState::Skipped]),
                "applied" => all(&[MechanismState::Applied, MechanismState::Skipped]),
                "rolled_back" => all(&[MechanismState::Restored, MechanismState::Skipped]),
                "intent" | "applying" | "rolling_back" | "degraded" | "recovering" => true,
                _ => false,
            }
        }
    }

    #[derive(Debug, Clone)]
    struct AppliedState {
        owner: u32,
        desired: NetGuardDesired,
        before: BeforeState,
        progress: MechanismProgress,
        degraded: bool,
        last_seen: Instant,
    }

    impl AppliedState {
        fn checkpoint(&mut self, mechanism: Mechanism, state: MechanismState, phase: &str) -> bool {
            self.progress.set(mechanism, state);
            write_journal(self, phase)
        }
    }

    fn errno_of(error: &io::Error) -> i32 {
        error.raw_os_error().unwrap_or(EIO)
    }

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    struct CommandOutput {
        success: bool,
        stdout: String,
        stderr: String,
    }

    // Pipes are owned so that dropping the option closes the descriptor.
    struct PipeState {
        fd: Option<OwnedFd>,
        data: Vec<u8>,
        overflow: bool,
    }

    impl PipeState {
        fn new(fd: Option<OwnedFd>) -> Self {
            Self {
                fd,
                data: Vec::new(),
                overflow: false,
            }
        }

        fn drain(&mut self, error: &mut Option<io::Error>) {
            let Some(fd) = self.fd.as_ref() else {
                return;
            };
            let raw = fd.as_raw_fd();
            let mut buffer = [0u8; 8192];
            loop {
                match read_nonblocking(raw, &mut buffer) {
                    Ok(Some(0)) => break,
                    Ok(Some(read)) => {
                        if self.data.len() < MAX_COMMAND_OUTPUT_BYTES {
                            let take = (MAX_COMMAND_OUTPUT_BYTES - self.data.len()).min(read);
                            self.data.extend_from_slice(&buffer[..take]);
                            self.overflow |= take < read;
                        } else {
                            self.overflow = true;
                        }
                    }
                    Ok(None) => {
                        self.fd = None;
                        break;
                    }
                    Err(cause) => {
                        if error.is_none() {
                            *error = Some(cause);
                        }
                        self.fd = None;
                        break;
                    }
                }
            }
        }
    }

    fn kill_process_group(pid: u32) {
        // Direct kill(-pgid) removes a fork/exec from a root helper and closes
        // the PID-reuse window that /usr/bin/kill reintroduced.
        let _ = kill_process_group_raw(pid);
    }

    fn run_cmd_output(
        program: &str,
        argv: &[String],
        stdin: Option<&str>,
    ) -> io::Result<CommandOutput> {
        // Clamp the per-command deadline to what is left of the overall request
        // budget: once the transaction is out of time, further commands fail fast
        // instead of overrunning the client's deadline.
        let timeout = match request_remaining() {
            Some(Duration::ZERO) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{program} skipped: request budget exhausted"),
                ));
            }
            Some(remaining) => remaining.min(COMMAND_TIMEOUT),
            None => COMMAND_TIMEOUT,
        };
        run_cmd_output_with_timeout(program, argv, stdin, timeout)
    }

    // Runs one external command under a hard deadline without spawning any
    // OS thread. The helper runs with TasksMax=16 and panic = "abort", so a
    // failed thread::spawn in another thread would abort the process in the
    // middle of a privileged mutation; poll(2) over non-blocking pipes keeps
    // the whole exchange on the calling thread.
    fn run_cmd_output_with_timeout(
        program: &str,
        argv: &[String],
        stdin: Option<&str>,
        timeout: Duration,
    ) -> io::Result<CommandOutput> {
        let mut command = Command::new(program);
        command
            .args(argv)
            .process_group(0)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn()?;
        let group_pid = child.id();

        let mut stdin_fd = child
            .stdin
            .take()
            .map(|pipe| unsafe { OwnedFd::from_raw_fd(pipe.into_raw_fd()) });
        let mut stdout = PipeState::new(
            child
                .stdout
                .take()
                .map(|pipe| unsafe { OwnedFd::from_raw_fd(pipe.into_raw_fd()) }),
        );
        let mut stderr = PipeState::new(
            child
                .stderr
                .take()
                .map(|pipe| unsafe { OwnedFd::from_raw_fd(pipe.into_raw_fd()) }),
        );
        for fd in [stdin_fd.as_ref(), stdout.fd.as_ref(), stderr.fd.as_ref()]
            .into_iter()
            .flatten()
        {
            set_fd_nonblocking(fd.as_raw_fd())?;
        }

        let input = stdin.unwrap_or("").as_bytes();
        let mut written = 0usize;
        let mut stdin_error: Option<io::Error> = None;
        let mut pipe_error: Option<io::Error> = None;
        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let mut wait_error: Option<io::Error> = None;

        let status = loop {
            if let Some(fd) = stdin_fd.as_ref() {
                let raw = fd.as_raw_fd();
                while written < input.len() {
                    match write_nonblocking(raw, &input[written..]) {
                        Ok(0) => break,
                        Ok(count) => written += count,
                        Err(cause) if cause.kind() == io::ErrorKind::WouldBlock => break,
                        Err(cause) => {
                            // The child stopped reading; keep its exit status
                            // authoritative and stop writing.
                            stdin_error = Some(cause);
                            written = input.len();
                            break;
                        }
                    }
                }
                if written >= input.len() {
                    stdin_fd = None;
                }
            }
            stdout.drain(&mut pipe_error);
            stderr.drain(&mut pipe_error);
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {}
                Err(cause) => {
                    wait_error = Some(cause);
                    break None;
                }
            }
            let now = Instant::now();
            if now >= deadline {
                timed_out = true;
                break None;
            }
            let slice = (deadline - now).min(POLL_SLICE);
            let mut fds: Vec<PollFd> = Vec::with_capacity(3);
            if let Some(fd) = stdin_fd.as_ref() {
                fds.push(PollFd {
                    fd: fd.as_raw_fd(),
                    events: POLLOUT,
                    revents: 0,
                });
            }
            if let Some(fd) = stdout.fd.as_ref() {
                fds.push(PollFd {
                    fd: fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
            }
            if let Some(fd) = stderr.fd.as_ref() {
                fds.push(PollFd {
                    fd: fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
            }
            if fds.is_empty() {
                thread::sleep(slice);
            } else if let Err(cause) = poll_readiness(&mut fds, slice) {
                wait_error = Some(cause);
                break None;
            }
        };

        if timed_out || wait_error.is_some() {
            kill_process_group(group_pid);
            let _ = child.kill();
        }
        let status = match status {
            Some(status) => Some(status),
            None => child.wait().ok(),
        };

        // Grandchildren may hold the pipes open after the leader exited, so
        // drain them under a bounded grace period, then kill the group and
        // drain once more until the descriptors really report EOF.
        let grace_deadline = Instant::now() + COMMAND_OUTPUT_GRACE;
        if !drain_until_closed(&mut stdout, &mut stderr, &mut pipe_error, grace_deadline) {
            kill_process_group(group_pid);
            drain_until_closed(
                &mut stdout,
                &mut stderr,
                &mut pipe_error,
                Instant::now() + COMMAND_OUTPUT_CLOSE_GRACE,
            );
        }

        if let Some(cause) = wait_error {
            return Err(cause);
        }
        if timed_out {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{program} timed out"),
            ));
        }
        let status = status.ok_or_else(|| io::Error::other(format!("{program} wait failed")))?;
        if let Some(cause) = stdin_error {
            if status.success() {
                return Err(cause);
            }
        }
        if let Some(cause) = pipe_error {
            return Err(cause);
        }
        if stdout.fd.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{program} stdout did not close"),
            ));
        }
        if stderr.fd.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{program} stderr did not close"),
            ));
        }
        if stdout.overflow || stderr.overflow {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{program} output too large"),
            ));
        }
        Ok(CommandOutput {
            success: status.success(),
            stdout: String::from_utf8_lossy(&stdout.data).into_owned(),
            stderr: String::from_utf8_lossy(&stderr.data).into_owned(),
        })
    }

    // Drains both pipes until they report EOF or the deadline expires.
    // Returns true when both descriptors are closed.
    fn drain_until_closed(
        stdout: &mut PipeState,
        stderr: &mut PipeState,
        error: &mut Option<io::Error>,
        deadline: Instant,
    ) -> bool {
        loop {
            stdout.drain(error);
            stderr.drain(error);
            if stdout.fd.is_none() && stderr.fd.is_none() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let slice = (deadline - now).min(POLL_SLICE);
            let mut fds: Vec<PollFd> = Vec::with_capacity(2);
            for fd in [stdout.fd.as_ref(), stderr.fd.as_ref()]
                .into_iter()
                .flatten()
            {
                fds.push(PollFd {
                    fd: fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
            }
            if fds.is_empty() {
                return true;
            }
            if poll_readiness(&mut fds, slice).is_err() {
                return false;
            }
        }
    }

    fn run_cmd(program: &str, argv: &[String], stdin: Option<&str>) -> io::Result<String> {
        let output = run_cmd_output(program, argv, stdin)?;
        if output.success {
            Ok(output.stdout)
        } else {
            Err(io::Error::other(format!(
                "{program} failed: {}",
                output.stderr.trim()
            )))
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ObjectProbe {
        Absent,
        Present(String),
        Foreign,
        Unknown,
    }

    fn probe_cmd(program: &str, argv: &[String], absent_markers: &[&str]) -> ObjectProbe {
        match run_cmd_output(program, argv, None) {
            Ok(output) if output.success => ObjectProbe::Present(output.stdout),
            Ok(output)
                if absent_markers
                    .iter()
                    .any(|marker| output.stderr.contains(*marker)) =>
            {
                ObjectProbe::Absent
            }
            _ => ObjectProbe::Unknown,
        }
    }

    fn read_trim(path: &Path) -> Option<String> {
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
    }

    fn parse_mask_hex(text: &str) -> Option<u128> {
        let compact: String = text.chars().filter(|c| *c != ',').collect();
        u128::from_str_radix(compact.trim(), 16).ok()
    }

    fn parse_cpulist(text: &str) -> Option<u128> {
        let mut mask = 0u128;
        for part in text.trim().split(',') {
            if part.is_empty() {
                return None;
            }
            if let Some((start, end)) = part.split_once('-') {
                let start: u32 = start.parse().ok()?;
                let end: u32 = end.parse().ok()?;
                if start > end || end >= 128 {
                    return None;
                }
                for cpu in start..=end {
                    mask |= 1u128 << cpu;
                }
            } else {
                let cpu: u32 = part.parse().ok()?;
                if cpu >= 128 {
                    return None;
                }
                mask |= 1u128 << cpu;
            }
        }
        Some(mask)
    }

    fn online_mask() -> u128 {
        read_trim(Path::new("/sys/devices/system/cpu/online"))
            .and_then(|text| parse_cpulist(&text))
            .unwrap_or(0)
    }

    fn scope_allowed_for_uid(scope: &str, uid: u32) -> bool {
        if !valid_scope_path(scope) {
            return false;
        }
        if uid == 0 {
            return true;
        }
        let prefix = format!("user.slice/user-{uid}.slice/user@{uid}.service/");
        scope.starts_with(&prefix)
    }

    fn cake_tail() -> Vec<String> {
        args(&["diffserv4", "flows", "wash", "ack-filter"])
    }

    fn cake_args(desired: &NetGuardDesired) -> Vec<String> {
        let mut argv = args(&[
            "qdisc",
            "replace",
            "dev",
            &desired.interface,
            "root",
            "handle",
            "5a5a:",
            "cake",
        ]);
        if desired.bufferbloat_guard {
            argv.push("bandwidth".to_string());
            let mbit = (desired.up_mbps.saturating_mul(95) / 100).max(1);
            argv.push(format!("{mbit}mbit"));
        }
        // Without the bandwidth parameter cake defaults to "unlimited";
        // passing "bandwidth unlimited" on the tc CLI is rejected, and
        // `qdisc replace` silently keeps the previous rate when the
        // parameter is omitted.
        argv.extend(cake_tail());
        argv
    }

    // With shaping disabled the qdisc must be recreated: on the same handle
    // `replace` inherits the previous bandwidth instead of dropping it.
    fn apply_cake_qdisc(desired: &NetGuardDesired) -> NetResult<()> {
        if !desired.bufferbloat_guard {
            let _ = run_cmd(
                TC,
                &args(&["qdisc", "del", "dev", &desired.interface, "root"]),
                None,
            );
            let mut add = args(&[
                "qdisc",
                "add",
                "dev",
                &desired.interface,
                "root",
                "handle",
                "5a5a:",
                "cake",
            ]);
            // The same parameters are required after the recreate: a bare `cake`
            // would come back as diffserv3 without wash/ack-filter and the
            // readback below would (correctly) reject it.
            add.extend(cake_tail());
            run_cmd(TC, &add, None).map_err(|error| (errno_of(&error), "cake_apply_failed"))?;
            return Ok(());
        }
        run_cmd(TC, &cake_args(desired), None)
            .map_err(|error| (errno_of(&error), "cake_apply_failed"))?;
        Ok(())
    }

    fn nft_script(desired: &NetGuardDesired) -> String {
        let mut scopes = desired.scopes.clone();
        scopes.sort();
        let mut out = String::new();
        // RULE idempotent-nft-replace: `add table` + `flush table` (declarative,
        // unlike `create table`) makes the same script correct for the first apply
        // and for a scope-only update of an existing table — verified with
        // `nft -c` twice in a row. `create table` failed the second time and left
        // the DSCP scope list stale. Flushing the whole table is safe: every rule
        // in it carries our `syszen-net-v1` marker (ownership probed before this
        // runs), and flush+re-add is one nft transaction, so rules move from the
        // old set straight to the new one with no unclassified gap.
        let _ = writeln!(out, "add table inet syszen_net");
        let _ = writeln!(out, "flush table inet syszen_net");
        let _ = writeln!(out, "table inet syszen_net {{");
        let _ = writeln!(out, "  chain output {{");
        let _ = writeln!(
            out,
            "    type filter hook output priority mangle; policy accept;"
        );
        for scope in scopes {
            let level = scope.split('/').count();
            let _ = writeln!(
                out,
                "    socket cgroupv2 level {level} {scope:?} ip dscp set cs1 comment \"syszen-net-v1\""
            );
            let _ = writeln!(
                out,
                "    socket cgroupv2 level {level} {scope:?} ip6 dscp set cs1 comment \"syszen-net-v1\""
            );
        }
        let _ = writeln!(out, "  }}");
        let _ = writeln!(out, "}}");
        out
    }

    fn parse_qdisc_root(output: &str) -> Option<(String, String)> {
        output.lines().find_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 && parts[0] == "qdisc" && parts[3] == "root" {
                Some((parts[1].to_string(), parts[2].to_string()))
            } else {
                None
            }
        })
    }

    fn root_qdisc_is(output: &str, kind: &str, handle: &str) -> bool {
        parse_qdisc_root(output).is_some_and(|(current_kind, current_handle)| {
            current_kind == kind && current_handle == handle
        })
    }

    fn cake_output_matches(output: &str, desired: &NetGuardDesired, ingress: bool) -> bool {
        let Some(line) = output.lines().find(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            parts.len() >= 4 && parts[0] == "qdisc" && parts[3] == "root"
        }) else {
            return false;
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        let expected_handle = if ingress { "5a5b:" } else { "5a5a:" };
        if parts[1] != "cake" || parts[2] != expected_handle {
            return false;
        }
        let has = |token: &str| parts.contains(&token);
        if !has("diffserv4") || !has("flows") || !has("wash") {
            return false;
        }
        if ingress {
            if !has("ingress") {
                return false;
            }
        } else if !has("ack-filter") {
            return false;
        }
        let bandwidth = parts
            .windows(2)
            .find(|window| window[0] == "bandwidth")
            .map(|window| window[1]);
        if desired.bufferbloat_guard {
            let mbit = if ingress {
                (desired.down_mbps.saturating_mul(90) / 100).max(1)
            } else {
                (desired.up_mbps.saturating_mul(95) / 100).max(1)
            };
            let expected_mbit = format!("{mbit}Mbit");
            let expected_lower = format!("{mbit}mbit");
            bandwidth.is_some_and(|value| value == expected_mbit || value == expected_lower)
        } else {
            matches!(bandwidth, None | Some("unlimited"))
        }
    }

    const FQ_DEFAULT_PRIOMAP: [u64; 16] = [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];
    const FQ_DEFAULT_WEIGHTS: [u64; 3] = [589_824, 196_608, 65_536];

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct FqParams {
        limit: u64,
        flow_limit: u64,
        buckets: u64,
        orphan_mask: u64,
        pacing: bool,
        priomap: [u64; 16],
        weights: [u64; 3],
        quantum: u64,
        initial_quantum: u64,
        maxrate_bytes_per_sec: Option<u64>,
        low_rate_threshold_bytes_per_sec: u64,
        refill_delay_us: u64,
        ce_threshold_us: Option<u64>,
        timer_slack_ns: u64,
        horizon_us: u64,
        horizon_drop: bool,
        offload_horizon_us: u64,
    }

    impl FqParams {
        // Quantum is derived from MTU (2*(MTU+14)); everything else is the
        // sch_fq default table from the kernel source.
        fn kernel_default(mtu: u64) -> Self {
            let quantum = mtu.saturating_add(14).saturating_mul(2);
            Self {
                limit: 10_000,
                flow_limit: 100,
                buckets: 1024,
                orphan_mask: 1023,
                pacing: true,
                priomap: FQ_DEFAULT_PRIOMAP,
                weights: FQ_DEFAULT_WEIGHTS,
                quantum,
                initial_quantum: quantum.saturating_mul(5),
                maxrate_bytes_per_sec: None,
                low_rate_threshold_bytes_per_sec: 68_750,
                refill_delay_us: 40_000,
                ce_threshold_us: None,
                timer_slack_ns: 10_000,
                horizon_us: 10_000_000,
                horizon_drop: true,
                offload_horizon_us: 0,
            }
        }

        fn is_valid(&self) -> bool {
            (1..=1_000_000).contains(&self.limit)
                && (1..=1_000_000).contains(&self.flow_limit)
                && (2..=65_536).contains(&self.buckets)
                && self.buckets.is_power_of_two()
                && self.orphan_mask < self.buckets
                && self.priomap.iter().all(|value| *value <= 2)
                && self
                    .weights
                    .iter()
                    .all(|value| (1..=100_000_000).contains(value))
                && (1..=1_048_576).contains(&self.quantum)
                && (1..=4_194_304).contains(&self.initial_quantum)
                && self
                    .maxrate_bytes_per_sec
                    .is_none_or(|rate| (1..=125_000_000_000).contains(&rate))
                && (1..=125_000_000_000).contains(&self.low_rate_threshold_bytes_per_sec)
                && self.refill_delay_us <= 10_000_000
                && self
                    .ce_threshold_us
                    .is_none_or(|value| (1..=10_000_000).contains(&value))
                && self.timer_slack_ns <= 1_000_000_000
                && (1..=60_000_000).contains(&self.horizon_us)
                && self.offload_horizon_us == 0
        }

        fn encode(&self) -> String {
            format!(
                "limit={},flow_limit={},buckets={},orphan_mask={},pacing={},priomap={},weights={},quantum={},initial_quantum={},maxrate={},low_rate_threshold={},refill_delay={},ce_threshold={},timer_slack={},horizon={},horizon_mode={},offload_horizon={}",
                self.limit,
                self.flow_limit,
                self.buckets,
                self.orphan_mask,
                self.pacing as u8,
                self.priomap
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>()
                    .join("."),
                self.weights
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>()
                    .join("."),
                self.quantum,
                self.initial_quantum,
                self.maxrate_bytes_per_sec
                    .map_or_else(|| "none".to_string(), |value| value.to_string()),
                self.low_rate_threshold_bytes_per_sec,
                self.refill_delay_us,
                self.ce_threshold_us
                    .map_or_else(|| "none".to_string(), |value| value.to_string()),
                self.timer_slack_ns,
                self.horizon_us,
                if self.horizon_drop { "drop" } else { "cap" },
                self.offload_horizon_us,
            )
        }

        fn decode(value: &str) -> Option<Self> {
            let fields: Vec<&str> = value.split(',').collect();
            if fields.len() != 17 {
                return None;
            }
            let field =
                |index: usize, key: &str| fields.get(index)?.strip_prefix(key)?.strip_prefix('=');
            let number = |index: usize, key: &str| field(index, key)?.parse::<u64>().ok();
            let optional_number = |index: usize, key: &str| match field(index, key)? {
                "none" => Some(None),
                value => value.parse::<u64>().ok().map(Some),
            };
            let priomap_values: Vec<u64> = field(5, "priomap")?
                .split('.')
                .map(|part| part.parse().ok())
                .collect::<Option<Vec<_>>>()?;
            let weights_values: Vec<u64> = field(6, "weights")?
                .split('.')
                .map(|part| part.parse().ok())
                .collect::<Option<Vec<_>>>()?;
            if priomap_values.len() != 16 || weights_values.len() != 3 {
                return None;
            }
            let mut priomap = [0; 16];
            priomap.copy_from_slice(&priomap_values);
            let mut weights = [0; 3];
            weights.copy_from_slice(&weights_values);
            let params = Self {
                limit: number(0, "limit")?,
                flow_limit: number(1, "flow_limit")?,
                buckets: number(2, "buckets")?,
                orphan_mask: number(3, "orphan_mask")?,
                pacing: parse_bool01(field(4, "pacing")?)?,
                priomap,
                weights,
                quantum: number(7, "quantum")?,
                initial_quantum: number(8, "initial_quantum")?,
                maxrate_bytes_per_sec: optional_number(9, "maxrate")?,
                low_rate_threshold_bytes_per_sec: number(10, "low_rate_threshold")?,
                refill_delay_us: number(11, "refill_delay")?,
                ce_threshold_us: optional_number(12, "ce_threshold")?,
                timer_slack_ns: number(13, "timer_slack")?,
                horizon_us: number(14, "horizon")?,
                horizon_drop: match field(15, "horizon_mode")? {
                    "drop" => true,
                    "cap" => false,
                    _ => return None,
                },
                offload_horizon_us: number(16, "offload_horizon")?,
            };
            params.is_valid().then_some(params)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum QdiscSnapshot {
        Fq {
            handle: String,
            params: Box<FqParams>,
        },
        PfifoFast {
            handle: String,
        },
        Noqueue {
            handle: String,
        },
    }

    impl QdiscSnapshot {
        fn kind(&self) -> &'static str {
            match self {
                Self::Fq { .. } => "fq",
                Self::PfifoFast { .. } => "pfifo_fast",
                Self::Noqueue { .. } => "noqueue",
            }
        }

        fn handle(&self) -> &str {
            match self {
                Self::Fq { handle, .. } | Self::PfifoFast { handle } | Self::Noqueue { handle } => {
                    handle
                }
            }
        }

        // Handle 0: is the kernel-default qdisc; it can only be restored by
        // deleting our cake qdisc when the live defaults still match. An
        // explicit handle is always restorable exactly.
        fn is_restorable(&self, default_qdisc: Option<&str>, mtu: Option<u64>) -> bool {
            if self.handle() != "0:" {
                return true;
            }
            match self {
                Self::Noqueue { .. } => true,
                Self::PfifoFast { .. } => default_qdisc == Some("pfifo_fast"),
                Self::Fq { params, .. } => {
                    default_qdisc == Some("fq")
                        && mtu.is_some_and(|mtu| {
                            (68..=65_536).contains(&mtu)
                                && **params == FqParams::kernel_default(mtu)
                        })
                }
            }
        }

        fn restore_args(&self, interface: &str) -> Vec<String> {
            if self.handle() == "0:" {
                return args(&["qdisc", "del", "dev", interface, "root"]);
            }
            let mut out = args(&[
                "qdisc",
                "replace",
                "dev",
                interface,
                "root",
                "handle",
                self.handle(),
            ]);
            match self {
                Self::PfifoFast { .. } => out.push("pfifo_fast".to_string()),
                Self::Noqueue { .. } => out.push("noqueue".to_string()),
                Self::Fq { params, .. } => {
                    out.push("fq".to_string());
                    out.extend([
                        "limit".to_string(),
                        params.limit.to_string(),
                        "flow_limit".to_string(),
                        params.flow_limit.to_string(),
                        "quantum".to_string(),
                        params.quantum.to_string(),
                        "initial_quantum".to_string(),
                        params.initial_quantum.to_string(),
                    ]);
                    if let Some(rate) = params.maxrate_bytes_per_sec {
                        out.extend([
                            "maxrate".to_string(),
                            format!("{}bit", rate.saturating_mul(8)),
                        ]);
                    }
                    out.extend([
                        "buckets".to_string(),
                        params.buckets.to_string(),
                        if params.pacing { "pacing" } else { "nopacing" }.to_string(),
                        "refill_delay".to_string(),
                        format!("{}us", params.refill_delay_us),
                        "bands".to_string(),
                        "3".to_string(),
                        "priomap".to_string(),
                    ]);
                    out.extend(params.priomap.iter().map(|value| value.to_string()));
                    out.push("weights".to_string());
                    out.extend(params.weights.iter().map(|value| value.to_string()));
                    out.extend([
                        "low_rate_threshold".to_string(),
                        format!(
                            "{}bit",
                            params.low_rate_threshold_bytes_per_sec.saturating_mul(8)
                        ),
                        "orphan_mask".to_string(),
                        params.orphan_mask.to_string(),
                        "timer_slack".to_string(),
                        format!("{}ns", params.timer_slack_ns),
                    ]);
                    if let Some(ce_threshold) = params.ce_threshold_us {
                        out.extend(["ce_threshold".to_string(), format!("{ce_threshold}us")]);
                    }
                    out.extend([
                        "horizon".to_string(),
                        format!("{}us", params.horizon_us),
                        if params.horizon_drop {
                            "horizon_drop".to_string()
                        } else {
                            "horizon_cap".to_string()
                        },
                        "offload_horizon".to_string(),
                        format!("{}us", params.offload_horizon_us),
                    ]);
                }
            }
            out
        }
    }

    fn valid_qdisc_handle(handle: &str) -> bool {
        let Some(major) = handle.strip_suffix(':') else {
            return false;
        };
        !major.is_empty()
            && major.len() <= 4
            && (major == "0" || !major.starts_with('0'))
            && major
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'))
            && u32::from_str_radix(major, 16).is_ok_and(|value| value <= 0xffff)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum JsonValue {
        Null,
        Bool(bool),
        Number(i128),
        String(String),
        Array(Vec<JsonValue>),
        Object(Vec<(String, JsonValue)>),
    }

    struct JsonParser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }

    // Untrusted `tc -j` output: bound nesting so a hostile or corrupt payload
    // cannot exhaust the stack of the single helper thread.
    const JSON_MAX_DEPTH: usize = 32;

    impl<'a> JsonParser<'a> {
        fn parse(text: &'a str) -> Option<JsonValue> {
            let mut parser = Self {
                bytes: text.as_bytes(),
                pos: 0,
                depth: 0,
            };
            let value = parser.value()?;
            parser.whitespace();
            (parser.pos == parser.bytes.len()).then_some(value)
        }

        fn whitespace(&mut self) {
            while self
                .bytes
                .get(self.pos)
                .is_some_and(u8::is_ascii_whitespace)
            {
                self.pos += 1;
            }
        }

        fn peek(&mut self) -> Option<u8> {
            self.whitespace();
            self.bytes.get(self.pos).copied()
        }

        fn consume(&mut self, expected: u8) -> bool {
            if self.peek() == Some(expected) {
                self.pos += 1;
                true
            } else {
                false
            }
        }

        fn literal(&mut self, literal: &str, value: JsonValue) -> Option<JsonValue> {
            self.whitespace();
            if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
                self.pos += literal.len();
                Some(value)
            } else {
                None
            }
        }

        fn value(&mut self) -> Option<JsonValue> {
            match self.peek()? {
                b'{' | b'[' => {
                    if self.depth >= JSON_MAX_DEPTH {
                        return None;
                    }
                    self.depth += 1;
                    let value = if self.bytes[self.pos] == b'{' {
                        self.object()
                    } else {
                        self.array()
                    };
                    self.depth -= 1;
                    value
                }
                b'"' => self.string().map(JsonValue::String),
                b't' => self.literal("true", JsonValue::Bool(true)),
                b'f' => self.literal("false", JsonValue::Bool(false)),
                b'n' => self.literal("null", JsonValue::Null),
                b'-' | b'0'..=b'9' => self.number(),
                _ => None,
            }
        }

        fn hex4(&mut self) -> Option<u32> {
            let mut value = 0u32;
            for _ in 0..4 {
                let byte = *self.bytes.get(self.pos)?;
                self.pos += 1;
                value = value * 16
                    + match byte {
                        b'0'..=b'9' => u32::from(byte - b'0'),
                        b'a'..=b'f' => u32::from(byte - b'a' + 10),
                        b'A'..=b'F' => u32::from(byte - b'A' + 10),
                        _ => return None,
                    };
            }
            Some(value)
        }

        fn string(&mut self) -> Option<String> {
            if !self.consume(b'"') {
                return None;
            }
            let mut out = Vec::new();
            loop {
                let byte = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match byte {
                    b'"' => return String::from_utf8(out).ok(),
                    b'\\' => {
                        let escaped = *self.bytes.get(self.pos)?;
                        self.pos += 1;
                        match escaped {
                            b'"' => out.push(b'"'),
                            b'\\' => out.push(b'\\'),
                            b'/' => out.push(b'/'),
                            b'b' => out.push(0x08),
                            b'f' => out.push(0x0c),
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            b'u' => {
                                let first = self.hex4()?;
                                let code = if (0xd800..0xdc00).contains(&first) {
                                    if self.bytes.get(self.pos) != Some(&b'\\')
                                        || self.bytes.get(self.pos + 1) != Some(&b'u')
                                    {
                                        return None;
                                    }
                                    self.pos += 2;
                                    let second = self.hex4()?;
                                    if !(0xdc00..0xe000).contains(&second) {
                                        return None;
                                    }
                                    0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                                } else if (0xdc00..0xe000).contains(&first) {
                                    return None;
                                } else {
                                    first
                                };
                                let mut buffer = [0; 4];
                                out.extend_from_slice(
                                    char::from_u32(code)?.encode_utf8(&mut buffer).as_bytes(),
                                );
                            }
                            _ => return None,
                        }
                    }
                    0..=0x1f => return None,
                    _ => out.push(byte),
                }
            }
        }

        fn number(&mut self) -> Option<JsonValue> {
            self.whitespace();
            let start = self.pos;
            if self.bytes.get(self.pos) == Some(&b'-') {
                self.pos += 1;
            }
            let digits_start = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if digits_start == self.pos
                || (self.pos - digits_start > 1 && self.bytes[digits_start] == b'0')
            {
                return None;
            }
            std::str::from_utf8(&self.bytes[start..self.pos])
                .ok()?
                .parse::<i128>()
                .ok()
                .map(JsonValue::Number)
        }

        fn array(&mut self) -> Option<JsonValue> {
            if !self.consume(b'[') {
                return None;
            }
            let mut values = Vec::new();
            if self.consume(b']') {
                return Some(JsonValue::Array(values));
            }
            loop {
                values.push(self.value()?);
                if self.consume(b']') {
                    return Some(JsonValue::Array(values));
                }
                if !self.consume(b',') {
                    return None;
                }
            }
        }

        fn object(&mut self) -> Option<JsonValue> {
            if !self.consume(b'{') {
                return None;
            }
            let mut entries = Vec::new();
            if self.consume(b'}') {
                return Some(JsonValue::Object(entries));
            }
            loop {
                let key = self.string()?;
                if !self.consume(b':') {
                    return None;
                }
                let value = self.value()?;
                entries.push((key, value));
                if self.consume(b'}') {
                    return Some(JsonValue::Object(entries));
                }
                if !self.consume(b',') {
                    return None;
                }
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum QdiscSnapshotError {
        Parse,
        Unsupported,
    }

    fn json_entries(value: &JsonValue) -> Option<&[(String, JsonValue)]> {
        match value {
            JsonValue::Object(entries) => Some(entries),
            _ => None,
        }
    }

    fn json_get<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
        let mut found = None;
        for (entry_key, value) in entries {
            if entry_key == key {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
        found
    }

    fn json_keys_allowed(
        entries: &[(String, JsonValue)],
        required: &[&str],
        optional: &[&str],
    ) -> bool {
        required.iter().all(|key| json_get(entries, key).is_some())
            && entries.iter().all(|(key, _)| {
                required.contains(&key.as_str()) || optional.contains(&key.as_str())
            })
    }

    fn json_u64(value: &JsonValue) -> Option<u64> {
        match value {
            JsonValue::Number(number) => u64::try_from(*number).ok(),
            _ => None,
        }
    }

    fn json_u64_array<const N: usize>(value: &JsonValue) -> Option<[u64; N]> {
        let JsonValue::Array(values) = value else {
            return None;
        };
        if values.len() != N {
            return None;
        }
        let mut out = [0; N];
        for (target, value) in out.iter_mut().zip(values) {
            *target = json_u64(value)?;
        }
        Some(out)
    }

    // tc -j -d qdisc show dev <iface>: exactly one root entry, known kind,
    // exactly the documented option keys, values within restorable ranges.
    fn parse_qdisc_snapshot(output: &str) -> Result<QdiscSnapshot, QdiscSnapshotError> {
        let JsonValue::Array(objects) =
            JsonParser::parse(output).ok_or(QdiscSnapshotError::Parse)?
        else {
            return Err(QdiscSnapshotError::Parse);
        };
        let mut root = None;
        for object in &objects {
            let entries = json_entries(object).ok_or(QdiscSnapshotError::Parse)?;
            if json_get(entries, "root") == Some(&JsonValue::Bool(true)) {
                if root.is_some() {
                    return Err(QdiscSnapshotError::Parse);
                }
                root = Some(entries);
            }
        }
        let entries = root.ok_or(QdiscSnapshotError::Parse)?;
        if !json_keys_allowed(
            entries,
            &["kind", "handle", "root", "refcnt", "options"],
            &[],
        ) {
            return Err(QdiscSnapshotError::Unsupported);
        }
        let kind = match json_get(entries, "kind") {
            Some(JsonValue::String(kind)) => kind.clone(),
            _ => return Err(QdiscSnapshotError::Parse),
        };
        let handle = match json_get(entries, "handle") {
            Some(JsonValue::String(handle)) if valid_qdisc_handle(handle) => handle.clone(),
            Some(JsonValue::String(_)) => return Err(QdiscSnapshotError::Unsupported),
            _ => return Err(QdiscSnapshotError::Parse),
        };
        if json_get(entries, "refcnt")
            .and_then(json_u64)
            .is_none_or(|value| value == 0)
        {
            return Err(QdiscSnapshotError::Parse);
        }
        let raw_options = json_get(entries, "options")
            .and_then(json_entries)
            .ok_or(QdiscSnapshotError::Parse)?;
        // JSON keys are emitted with one trailing space ("priomap ").
        let options: Vec<(String, JsonValue)> = raw_options
            .iter()
            .map(|(key, value)| (key.trim_end().to_string(), value.clone()))
            .collect();
        let get = |key: &str| json_get(&options, key).ok_or(QdiscSnapshotError::Parse);
        match kind.as_str() {
            "fq" => {
                if !json_keys_allowed(
                    &options,
                    &[
                        "limit",
                        "flow_limit",
                        "buckets",
                        "orphan_mask",
                        "bands",
                        "priomap",
                        "weights",
                        "quantum",
                        "initial_quantum",
                        "low_rate_threshold",
                        "refill_delay",
                        "timer_slack",
                        "horizon",
                        "offload_horizon",
                    ],
                    &[
                        "pacing",
                        "maxrate",
                        "ce_threshold",
                        "horizon_drop",
                        "horizon_cap",
                    ],
                ) {
                    return Err(QdiscSnapshotError::Unsupported);
                }
                if json_u64(get("bands")?) != Some(3) {
                    return Err(QdiscSnapshotError::Unsupported);
                }
                let horizon_drop = match (
                    json_get(&options, "horizon_drop"),
                    json_get(&options, "horizon_cap"),
                ) {
                    (Some(JsonValue::Null), None) => true,
                    (None, Some(JsonValue::Null)) => false,
                    _ => return Err(QdiscSnapshotError::Unsupported),
                };
                let pacing = match json_get(&options, "pacing") {
                    None => true,
                    Some(JsonValue::Bool(value)) => *value,
                    _ => return Err(QdiscSnapshotError::Parse),
                };
                let number = |key: &str| json_u64(get(key)?).ok_or(QdiscSnapshotError::Parse);
                let optional_number = |key: &str| match json_get(&options, key) {
                    None => Ok(None),
                    Some(value) => json_u64(value).map(Some).ok_or(QdiscSnapshotError::Parse),
                };
                let params = FqParams {
                    limit: number("limit")?,
                    flow_limit: number("flow_limit")?,
                    buckets: number("buckets")?,
                    orphan_mask: number("orphan_mask")?,
                    pacing,
                    priomap: json_u64_array(get("priomap")?).ok_or(QdiscSnapshotError::Parse)?,
                    weights: json_u64_array(get("weights")?).ok_or(QdiscSnapshotError::Parse)?,
                    quantum: number("quantum")?,
                    initial_quantum: number("initial_quantum")?,
                    maxrate_bytes_per_sec: optional_number("maxrate")?,
                    low_rate_threshold_bytes_per_sec: number("low_rate_threshold")?,
                    refill_delay_us: number("refill_delay")?,
                    ce_threshold_us: optional_number("ce_threshold")?,
                    timer_slack_ns: number("timer_slack")?,
                    horizon_us: number("horizon")?,
                    horizon_drop,
                    offload_horizon_us: number("offload_horizon")?,
                };
                if !params.is_valid() {
                    return Err(QdiscSnapshotError::Unsupported);
                }
                Ok(QdiscSnapshot::Fq {
                    handle,
                    params: Box::new(params),
                })
            }
            "pfifo_fast" => {
                if !json_keys_allowed(&options, &["bands", "priomap", "multiqueue"], &[]) {
                    return Err(QdiscSnapshotError::Unsupported);
                }
                let priomap: [u64; 16] =
                    json_u64_array(get("priomap")?).ok_or(QdiscSnapshotError::Parse)?;
                if json_u64(get("bands")?) != Some(3)
                    || priomap != FQ_DEFAULT_PRIOMAP
                    || json_get(&options, "multiqueue") != Some(&JsonValue::Bool(false))
                {
                    return Err(QdiscSnapshotError::Unsupported);
                }
                Ok(QdiscSnapshot::PfifoFast { handle })
            }
            "noqueue" if options.is_empty() => Ok(QdiscSnapshot::Noqueue { handle }),
            _ => Err(QdiscSnapshotError::Unsupported),
        }
    }

    fn qdisc_json_probe(interface: &str) -> ObjectProbe {
        probe_cmd(
            TC,
            &args(&["-j", "-d", "qdisc", "show", "dev", interface]),
            &[],
        )
    }

    fn current_qdisc_snapshot(
        interface: &str,
    ) -> Option<Result<QdiscSnapshot, QdiscSnapshotError>> {
        match qdisc_json_probe(interface) {
            ObjectProbe::Present(output) => Some(parse_qdisc_snapshot(&output)),
            _ => None,
        }
    }

    #[cfg(test)]
    fn parse_qdisc_kind(output: &str) -> Option<String> {
        parse_qdisc_root(output).map(|(kind, _)| kind)
    }

    fn qdisc_probe(interface: &str) -> ObjectProbe {
        probe_cmd(TC, &args(&["qdisc", "show", "dev", interface]), &[])
    }

    // Only one chain has to exist and every rule must carry our marker: the
    // exact scope set is enforced on apply by `nft_script`, while ownership
    // here must survive a scope that has already exited. The kernel prints an
    // anonymous numeric cgroup id instead of the path once the cgroup is gone,
    // so a path-only match would classify our own table as foreign and leak it.
    fn nft_output_matches(output: &str) -> bool {
        if !output.contains("table inet syszen_net")
            || output.matches("chain output").count() != 1
            || !output.contains("type filter hook output priority mangle; policy accept;")
        {
            return false;
        }
        let rule_lines: Vec<&str> = output
            .lines()
            .map(str::trim)
            .filter(|line| {
                !line.is_empty()
                    && *line != "}"
                    && !line.starts_with("table ")
                    && !line.starts_with("chain ")
                    && !line.starts_with("type filter hook")
            })
            .collect();
        if rule_lines.is_empty() {
            return false;
        }
        rule_lines.iter().all(|line| {
            line.contains("socket cgroupv2 level ")
                && line.contains("dscp set cs1")
                && line.contains("comment \"syszen-net-v1\"")
                && (line.contains(" ip dscp") || line.contains(" ip6 dscp"))
        })
    }

    fn nft_probe() -> ObjectProbe {
        match probe_cmd(
            NFT,
            &args(&["list", "table", "inet", "syszen_net"]),
            &["No such file or directory", "does not exist"],
        ) {
            ObjectProbe::Present(output) if nft_output_matches(&output) => {
                ObjectProbe::Present(output)
            }
            ObjectProbe::Present(_) => ObjectProbe::Foreign,
            probe => probe,
        }
    }

    fn ifb_probe() -> ObjectProbe {
        match probe_cmd(
            IP,
            &args(&["-details", "link", "show", "dev", IFB_NAME]),
            &["does not exist", "Cannot find device"],
        ) {
            ObjectProbe::Present(output) if output.contains(IFB_ALIAS) => {
                ObjectProbe::Present(output)
            }
            ObjectProbe::Present(_) => ObjectProbe::Foreign,
            probe => probe,
        }
    }

    fn ingress_probe(interface: &str) -> ObjectProbe {
        let output = match qdisc_probe(interface) {
            ObjectProbe::Present(output) => output,
            _ => return ObjectProbe::Unknown,
        };
        let has_ingress = output.lines().any(|line| {
            let mut parts = line.split_whitespace();
            parts.next() == Some("qdisc")
                && parts.next() == Some("ingress")
                && parts.next() == Some("ffff:")
        });
        if !has_ingress {
            return ObjectProbe::Absent;
        }
        match run_cmd_output(
            TC,
            &args(&["filter", "show", "dev", interface, "parent", "ffff:"]),
            None,
        ) {
            Ok(filter)
                if filter.success
                    && filter
                        .stdout
                        .contains(&format!("pref {INGRESS_FILTER_PREF}"))
                    && filter.stdout.contains("mirred")
                    && filter.stdout.contains(IFB_NAME) =>
            {
                ObjectProbe::Present(output)
            }
            Ok(filter) if filter.success => ObjectProbe::Foreign,
            _ => ObjectProbe::Unknown,
        }
    }

    fn parse_power_save(output: &str) -> Option<bool> {
        if output.contains("Power save: on") {
            Some(true)
        } else if output.contains("Power save: off") {
            Some(false)
        } else {
            None
        }
    }

    fn wifi_power_save(interface: &str) -> Option<bool> {
        run_cmd(IW, &args(&["dev", interface, "get", "power_save"]), None)
            .ok()
            .and_then(|output| parse_power_save(&output))
    }

    fn is_wireless(interface: &str) -> bool {
        let root = PathBuf::from(format!("/sys/class/net/{interface}"));
        root.join("phy80211").exists() || root.join("wireless").exists()
    }

    fn rx_queue_count(interface: &str) -> usize {
        let queues = PathBuf::from(format!("/sys/class/net/{interface}/queues"));
        fs::read_dir(queues)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.file_name().to_string_lossy().starts_with("rx-"))
                    .count()
            })
            .unwrap_or(0)
    }

    fn rps_path(interface: &str) -> PathBuf {
        PathBuf::from(format!("/sys/class/net/{interface}/queues/rx-0/rps_cpus"))
    }

    fn default_route_interface() -> Option<String> {
        let text = fs::read_to_string("/proc/net/route").ok()?;
        parse_default_route(&text)
    }

    /// Picks the default route with the lowest metric. Both the destination and
    /// the netmask must be zero, otherwise a host or subnet route would win.
    fn parse_default_route(text: &str) -> Option<String> {
        let mut best: Option<(u32, String)> = None;
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
                continue;
            }
            let Ok(flags) = u32::from_str_radix(fields[3], 16) else {
                continue;
            };
            if flags & 1 == 0 {
                continue;
            }
            let Ok(metric) = fields[6].parse::<u32>() else {
                continue;
            };
            let replace = match &best {
                None => true,
                Some((best_metric, _)) => metric < *best_metric,
            };
            if replace {
                best = Some((metric, fields[0].to_string()));
            }
        }
        best.map(|(_, interface)| interface)
    }

    fn interface_root(interface: &str) -> PathBuf {
        PathBuf::from(format!("/sys/class/net/{interface}"))
    }

    fn is_physical_interface(interface: &str) -> bool {
        let root = interface_root(interface);
        root.join("device").exists() || root.join("phy80211").exists()
    }

    fn link_speed_mbps(interface: &str) -> Option<u32> {
        read_trim(&interface_root(interface).join("speed"))
            .and_then(|text| text.parse::<i64>().ok())
            .filter(|speed| *speed > 0)
            .map(|speed| speed as u32)
    }

    fn validate_live(desired: &NetGuardDesired, uid: u32) -> NetResult<()> {
        if !desired.validate() || (!desired.priority && !desired.scopes.is_empty()) {
            return Err((EINVAL, "invalid_desired"));
        }
        let mut sorted_scopes = desired.scopes.clone();
        sorted_scopes.sort();
        sorted_scopes.dedup();
        if sorted_scopes.len() != desired.scopes.len() {
            return Err((EINVAL, "duplicate_scope"));
        }
        if desired
            .scopes
            .iter()
            .any(|scope| !scope_allowed_for_uid(scope, uid))
        {
            return Err((EPERM, "scope_not_owned"));
        }
        if desired
            .scopes
            .iter()
            .any(|scope| !Path::new("/sys/fs/cgroup").join(scope).is_dir())
        {
            return Err((EINVAL, "scope_missing"));
        }
        let root = interface_root(&desired.interface);
        let live_ifindex = read_trim(&root.join("ifindex"))
            .and_then(|text| text.parse::<u32>().ok())
            .ok_or((EINVAL, "interface_missing"))?;
        if live_ifindex != desired.ifindex {
            return Err((EINVAL, "ifindex_mismatch"));
        }
        if default_route_interface().as_deref() != Some(desired.interface.as_str()) {
            return Err((EOPNOTSUPP, "interface_not_default_route"));
        }
        if !is_physical_interface(&desired.interface) {
            return Err((EOPNOTSUPP, "interface_not_physical"));
        }
        if read_trim(&root.join("operstate")).as_deref() == Some("down")
            || read_trim(&root.join("carrier")).as_deref() == Some("0")
        {
            return Err((EOPNOTSUPP, "link_down"));
        }
        if desired.wifi_latency && !is_wireless(&desired.interface) {
            return Err((EOPNOTSUPP, "wifi_not_wireless"));
        }
        if desired.bufferbloat_guard {
            if let Some(speed) = link_speed_mbps(&desired.interface) {
                if desired.up_mbps > u64::from(speed) || desired.down_mbps > u64::from(speed) {
                    return Err((EINVAL, "rate_exceeds_link"));
                }
            }
        }
        let online = online_mask();
        if online == 0 || desired.rps_mask & !online != 0 {
            return Err((EINVAL, "mask_not_online"));
        }
        if desired.rps_mask != 0 && rx_queue_count(&desired.interface) != 1 {
            return Err((EOPNOTSUPP, "rps_requires_single_rx_queue"));
        }
        Ok(())
    }

    fn snapshot_before(desired: &NetGuardDesired) -> NetResult<BeforeState> {
        let mut before = BeforeState::default();
        if desired.priority || desired.bufferbloat_guard {
            let output = match qdisc_json_probe(&desired.interface) {
                ObjectProbe::Present(output) => output,
                _ => return Err((EIO, "qdisc_read_failed")),
            };
            let snapshot = match parse_qdisc_snapshot(&output) {
                Ok(snapshot) => snapshot,
                Err(QdiscSnapshotError::Unsupported) => {
                    return Err((EOPNOTSUPP, "foreign_qdisc_params"));
                }
                Err(QdiscSnapshotError::Parse) => return Err((EIO, "qdisc_parse_failed")),
            };
            let default_qdisc = read_trim(Path::new("/proc/sys/net/core/default_qdisc"));
            let mtu = read_trim(&interface_root(&desired.interface).join("mtu"))
                .and_then(|text| text.parse::<u64>().ok());
            if !snapshot.is_restorable(default_qdisc.as_deref(), mtu) {
                return Err((EOPNOTSUPP, "foreign_qdisc_params"));
            }
            before.qdisc = Some(snapshot);
            before.nft_owned = desired.priority && !desired.scopes.is_empty();
            if before.nft_owned {
                match nft_probe() {
                    ObjectProbe::Absent => {}
                    ObjectProbe::Foreign => return Err((EOPNOTSUPP, "foreign_nft_table")),
                    _ => return Err((EIO, "nft_probe_failed")),
                }
            }
            before.ingress_owned = desired.bufferbloat_guard;
            if before.ingress_owned {
                match (ingress_probe(&desired.interface), ifb_probe()) {
                    (ObjectProbe::Absent, ObjectProbe::Absent) => {}
                    (ObjectProbe::Foreign, _) | (_, ObjectProbe::Foreign) => {
                        return Err((EOPNOTSUPP, "foreign_ingress"));
                    }
                    _ => return Err((EIO, "ingress_probe_failed")),
                }
            }
        }
        if desired.rps_mask != 0 {
            before.rps_before =
                read_trim(&rps_path(&desired.interface)).and_then(|text| parse_mask_hex(&text));
            if before.rps_before.is_none() {
                return Err((EIO, "rps_read_failed"));
            }
            if before.rps_before != Some(0) {
                return Err((EOPNOTSUPP, "foreign_rps"));
            }
        }
        if desired.wifi_latency && is_wireless(&desired.interface) {
            before.wifi_before = wifi_power_save(&desired.interface);
            if before.wifi_before.is_none() {
                return Err((EOPNOTSUPP, "wifi_power_save_unavailable"));
            }
        }
        Ok(before)
    }

    fn apply_mechanisms(state: &mut AppliedState) -> NetResult<()> {
        let desired = state.desired.clone();
        for mechanism in [
            Mechanism::Nft,
            Mechanism::Qdisc,
            Mechanism::Rps,
            Mechanism::Wifi,
            Mechanism::Ingress,
        ] {
            if !MechanismProgress::owned(mechanism, &desired, &state.before) {
                continue;
            }
            // Fail closed before mutating a mechanism whose intent cannot be
            // journaled; earlier mechanisms are rolled back by the caller.
            if !state.checkpoint(mechanism, MechanismState::Applying, "applying") {
                return Err((EIO, "journal_checkpoint_failed"));
            }
            match apply_mechanism(mechanism, &desired) {
                Ok(()) => {
                    if !state.checkpoint(mechanism, MechanismState::Applied, "applying") {
                        return Err((EIO, "journal_checkpoint_failed"));
                    }
                }
                Err(error) => {
                    let _ = state.checkpoint(mechanism, MechanismState::Degraded, "degraded");
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn apply_mechanism(mechanism: Mechanism, desired: &NetGuardDesired) -> NetResult<()> {
        match mechanism {
            Mechanism::Nft => {
                run_cmd(NFT, &args(&["-f", "-"]), Some(&nft_script(desired)))
                    .map_err(|error| (errno_of(&error), "nft_apply_failed"))?;
                if !matches!(nft_probe(), ObjectProbe::Present(_)) {
                    return Err((EIO, "nft_readback_failed"));
                }
                Ok(())
            }
            Mechanism::Qdisc => {
                apply_cake_qdisc(desired)?;
                let cake_ok = match qdisc_probe(&desired.interface) {
                    ObjectProbe::Present(output) => cake_output_matches(&output, desired, false),
                    _ => false,
                };
                if !cake_ok {
                    return Err((EIO, "cake_readback_failed"));
                }
                Ok(())
            }
            Mechanism::Rps => {
                fs::write(
                    rps_path(&desired.interface),
                    format!("{:x}", desired.rps_mask),
                )
                .map_err(|error| (errno_of(&error), "rps_write_failed"))?;
                if read_trim(&rps_path(&desired.interface)).and_then(|text| parse_mask_hex(&text))
                    != Some(desired.rps_mask)
                {
                    return Err((EIO, "rps_readback_failed"));
                }
                Ok(())
            }
            Mechanism::Wifi => {
                run_cmd(
                    IW,
                    &args(&["dev", &desired.interface, "set", "power_save", "off"]),
                    None,
                )
                .map_err(|error| (errno_of(&error), "wifi_apply_failed"))?;
                if wifi_power_save(&desired.interface) != Some(false) {
                    return Err((EIO, "wifi_readback_failed"));
                }
                Ok(())
            }
            Mechanism::Ingress => {
                // Ownership is not dropped on partial failure: restore probes
                // object identity, so a foreign IFB is reported degraded
                // instead of being silently forgotten or deleted.
                if run_cmd(IP, &args(&["link", "add", IFB_NAME, "type", "ifb"]), None).is_err() {
                    return Err((EIO, "ifb_create_failed"));
                }
                if let Err(error) = run_cmd(
                    IP,
                    &args(&["link", "set", "dev", IFB_NAME, "alias", IFB_ALIAS]),
                    None,
                ) {
                    let _ = run_cmd(IP, &args(&["link", "del", "dev", IFB_NAME]), None);
                    return Err((errno_of(&error), "ifb_alias_failed"));
                }
                run_cmd(IP, &args(&["link", "set", "dev", IFB_NAME, "up"]), None)
                    .map_err(|error| (errno_of(&error), "ifb_up_failed"))?;
                let mbit = (desired.down_mbps.saturating_mul(90) / 100).max(1);
                run_cmd(
                    TC,
                    &args(&[
                        "qdisc",
                        "replace",
                        "dev",
                        IFB_NAME,
                        "root",
                        "handle",
                        "5a5b:",
                        "cake",
                        "bandwidth",
                        &format!("{mbit}mbit"),
                        "diffserv4",
                        "ingress",
                        "flows",
                        "wash",
                    ]),
                    None,
                )
                .map_err(|error| (errno_of(&error), "ingress_cake_failed"))?;
                run_cmd(
                    TC,
                    &args(&[
                        "qdisc",
                        "add",
                        "dev",
                        &desired.interface,
                        "handle",
                        "ffff:",
                        "ingress",
                    ]),
                    None,
                )
                .map_err(|error| (errno_of(&error), "ingress_add_failed"))?;
                if let Err(error) = run_cmd(
                    TC,
                    &args(&[
                        "filter",
                        "add",
                        "dev",
                        &desired.interface,
                        "parent",
                        "ffff:",
                        "protocol",
                        "all",
                        "pref",
                        INGRESS_FILTER_PREF,
                        "u32",
                        "match",
                        "u32",
                        "0",
                        "0",
                        "action",
                        "mirred",
                        "egress",
                        "redirect",
                        "dev",
                        IFB_NAME,
                    ]),
                    None,
                ) {
                    let _ = run_cmd(
                        TC,
                        &args(&["qdisc", "del", "dev", &desired.interface, "ingress"]),
                        None,
                    );
                    return Err((errno_of(&error), "ingress_redirect_failed"));
                }
                let ifb_cake_ok = match qdisc_probe(IFB_NAME) {
                    ObjectProbe::Present(output) => cake_output_matches(&output, desired, true),
                    _ => false,
                };
                if !matches!(ingress_probe(&desired.interface), ObjectProbe::Present(_))
                    || !matches!(ifb_probe(), ObjectProbe::Present(_))
                    || !ifb_cake_ok
                {
                    return Err((EIO, "ingress_readback_failed"));
                }
                Ok(())
            }
        }
    }

    fn restore_mechanisms(state: &mut AppliedState) -> bool {
        let desired = state.desired.clone();
        let before = state.before.clone();
        // If the interface disappeared or the name was reused by another
        // ifindex, interface-bound objects of the old interface are gone;
        // never mutate the replacement interface. Global nft/IFB objects
        // are still cleaned up after their own identity probes.
        let interface_identity_matches =
            read_trim(&interface_root(&desired.interface).join("ifindex"))
                .and_then(|text| text.parse::<u32>().ok())
                == Some(desired.ifindex);
        let mut overall_degraded = false;
        for mechanism in [
            Mechanism::Ingress,
            Mechanism::Wifi,
            Mechanism::Rps,
            Mechanism::Qdisc,
            Mechanism::Nft,
        ] {
            if !MechanismProgress::owned(mechanism, &desired, &before) {
                continue;
            }
            // A mechanism that was never touched by apply (still pending) has
            // nothing to undo; probing it would misreport a foreign object as a
            // degraded restore of our own change.
            let progress = state
                .progress
                .entries()
                .iter()
                .find_map(|(candidate, progress)| (*candidate == mechanism).then_some(*progress))
                .unwrap_or(MechanismState::Skipped);
            if !progress.touched() {
                continue;
            }
            let mut degraded = false;
            let phase = if overall_degraded {
                "degraded"
            } else {
                "rolling_back"
            };
            if !state.checkpoint(mechanism, MechanismState::RollingBack, phase) {
                // Restoring is the inverse action: keep going even if the
                // journal checkpoint fails, but retain degraded state.
                degraded = true;
            }
            let mechanism_degraded =
                restore_mechanism(mechanism, &desired, &before, interface_identity_matches);
            degraded |= mechanism_degraded;
            let final_state = if mechanism_degraded {
                MechanismState::Degraded
            } else {
                MechanismState::Restored
            };
            let phase = if overall_degraded || degraded {
                "degraded"
            } else {
                "rolling_back"
            };
            if !state.checkpoint(mechanism, final_state, phase) {
                degraded = true;
            }
            overall_degraded |= degraded;
        }
        overall_degraded
    }

    fn restore_mechanism(
        mechanism: Mechanism,
        desired: &NetGuardDesired,
        before: &BeforeState,
        interface_identity_matches: bool,
    ) -> bool {
        match mechanism {
            Mechanism::Ingress => {
                let mut degraded = false;
                match if interface_identity_matches {
                    ingress_probe(&desired.interface)
                } else {
                    ObjectProbe::Absent
                } {
                    ObjectProbe::Present(_) => {
                        let _ = run_cmd(
                            TC,
                            &args(&["qdisc", "del", "dev", &desired.interface, "ingress"]),
                            None,
                        );
                        degraded |=
                            !matches!(ingress_probe(&desired.interface), ObjectProbe::Absent);
                    }
                    ObjectProbe::Absent => {}
                    ObjectProbe::Foreign | ObjectProbe::Unknown => degraded = true,
                }
                match ifb_probe() {
                    ObjectProbe::Present(_) => {
                        let _ = run_cmd(IP, &args(&["link", "del", "dev", IFB_NAME]), None);
                        degraded |= !matches!(ifb_probe(), ObjectProbe::Absent);
                    }
                    ObjectProbe::Absent => {}
                    ObjectProbe::Foreign | ObjectProbe::Unknown => degraded = true,
                }
                degraded
            }
            Mechanism::Wifi => {
                if !interface_identity_matches {
                    false
                } else {
                    match wifi_power_save(&desired.interface) {
                        Some(true) => false,
                        Some(false) => {
                            let _ = run_cmd(
                                IW,
                                &args(&["dev", &desired.interface, "set", "power_save", "on"]),
                                None,
                            );
                            wifi_power_save(&desired.interface) != Some(true)
                        }
                        None => true,
                    }
                }
            }
            Mechanism::Rps => {
                if !interface_identity_matches {
                    false
                } else if let Some(original) = before.rps_before {
                    let current = read_trim(&rps_path(&desired.interface))
                        .and_then(|text| parse_mask_hex(&text));
                    let should_restore = current
                        .is_some_and(|mask| mask != original && mask & !desired.rps_mask == 0);
                    if should_restore {
                        let mut degraded =
                            fs::write(rps_path(&desired.interface), format!("{original:x}"))
                                .is_err();
                        degraded |= read_trim(&rps_path(&desired.interface))
                            .and_then(|text| parse_mask_hex(&text))
                            != Some(original);
                        degraded
                    } else {
                        current != Some(original)
                    }
                } else {
                    true
                }
            }
            Mechanism::Qdisc => {
                if !interface_identity_matches {
                    false
                } else if let Some(snapshot) = &before.qdisc {
                    match qdisc_probe(&desired.interface) {
                        ObjectProbe::Present(output) if root_qdisc_is(&output, "cake", "5a5a:") => {
                            let mut degraded =
                                run_cmd(TC, &snapshot.restore_args(&desired.interface), None)
                                    .is_err();
                            degraded |= !matches!(
                                current_qdisc_snapshot(&desired.interface),
                                Some(Ok(ref current)) if current == snapshot
                            );
                            degraded
                        }
                        ObjectProbe::Present(_)
                            if matches!(
                                current_qdisc_snapshot(&desired.interface),
                                Some(Ok(ref current)) if current == snapshot
                            ) =>
                        {
                            false
                        }
                        _ => true,
                    }
                } else {
                    true
                }
            }
            Mechanism::Nft => match nft_probe() {
                ObjectProbe::Present(_) => {
                    let _ = run_cmd(NFT, &args(&["delete", "table", "inet", "syszen_net"]), None);
                    !matches!(nft_probe(), ObjectProbe::Absent)
                }
                ObjectProbe::Absent => false,
                ObjectProbe::Foreign | ObjectProbe::Unknown => true,
            },
        }
    }

    fn verify_mechanism(mechanism: Mechanism, desired: &NetGuardDesired) -> bool {
        match mechanism {
            Mechanism::Nft => matches!(nft_probe(), ObjectProbe::Present(_)),
            Mechanism::Qdisc => match qdisc_probe(&desired.interface) {
                ObjectProbe::Present(output) => cake_output_matches(&output, desired, false),
                _ => false,
            },
            Mechanism::Rps => {
                read_trim(&rps_path(&desired.interface)).and_then(|text| parse_mask_hex(&text))
                    == Some(desired.rps_mask)
            }
            Mechanism::Wifi => wifi_power_save(&desired.interface) == Some(false),
            Mechanism::Ingress => {
                let ifb_cake_ok = match qdisc_probe(IFB_NAME) {
                    ObjectProbe::Present(output) => cake_output_matches(&output, desired, true),
                    _ => false,
                };
                matches!(ingress_probe(&desired.interface), ObjectProbe::Present(_))
                    && matches!(ifb_probe(), ObjectProbe::Present(_))
                    && ifb_cake_ok
            }
        }
    }

    fn verify_applied(desired: &NetGuardDesired, before: &BeforeState) -> bool {
        [
            Mechanism::Nft,
            Mechanism::Qdisc,
            Mechanism::Rps,
            Mechanism::Wifi,
            Mechanism::Ingress,
        ]
        .iter()
        .all(|mechanism| {
            !MechanismProgress::owned(*mechanism, desired, before)
                || verify_mechanism(*mechanism, desired)
        })
    }

    fn boot_id() -> Option<String> {
        read_trim(Path::new(BOOT_ID_PATH))
    }

    fn encode_journal(state: &AppliedState, phase: &str, boot: &str) -> String {
        let desired = &state.desired;
        let before = &state.before;
        let mut out = String::new();
        let _ = writeln!(out, "syszen-net-state 1");
        let _ = writeln!(out, "boot {boot}");
        let _ = writeln!(out, "owner {}", state.owner);
        let _ = writeln!(out, "phase {phase}");
        let _ = writeln!(out, "interface {}", desired.interface);
        let _ = writeln!(out, "ifindex {}", desired.ifindex);
        let _ = writeln!(out, "priority {}", desired.priority as u8);
        let _ = writeln!(out, "wifi_latency {}", desired.wifi_latency as u8);
        let _ = writeln!(out, "rps_mask {:x}", desired.rps_mask);
        let _ = writeln!(out, "bufferbloat_guard {}", desired.bufferbloat_guard as u8);
        let _ = writeln!(out, "up_mbps {}", desired.up_mbps);
        let _ = writeln!(out, "down_mbps {}", desired.down_mbps);
        let mut scopes = desired.scopes.clone();
        scopes.sort();
        for scope in scopes {
            let _ = writeln!(out, "scope {scope}");
        }
        let _ = writeln!(
            out,
            "before_qdisc {}",
            before.qdisc.as_ref().map_or("none", QdiscSnapshot::kind)
        );
        let _ = writeln!(
            out,
            "before_qdisc_handle {}",
            before.qdisc.as_ref().map_or("none", QdiscSnapshot::handle)
        );
        let _ = writeln!(
            out,
            "before_qdisc_params {}",
            match &before.qdisc {
                Some(QdiscSnapshot::Fq { params, .. }) => params.encode(),
                _ => "none".to_string(),
            }
        );
        let _ = writeln!(out, "nft_owned {}", before.nft_owned as u8);
        match before.rps_before {
            Some(mask) => {
                let _ = writeln!(out, "before_rps {mask:x}");
            }
            None => {
                let _ = writeln!(out, "before_rps none");
            }
        }
        let _ = writeln!(
            out,
            "before_wifi {}",
            match before.wifi_before {
                Some(true) => "on",
                Some(false) => "off",
                None => "none",
            }
        );
        let _ = writeln!(out, "ingress_owned {}", before.ingress_owned as u8);
        let _ = writeln!(out, "progress_nft {}", state.progress.nft.as_str());
        let _ = writeln!(out, "progress_qdisc {}", state.progress.qdisc.as_str());
        let _ = writeln!(out, "progress_rps {}", state.progress.rps.as_str());
        let _ = writeln!(out, "progress_wifi {}", state.progress.wifi.as_str());
        let _ = writeln!(out, "progress_ingress {}", state.progress.ingress.as_str());
        let _ = writeln!(out, "end");
        out
    }

    fn parse_bool01(value: &str) -> Option<bool> {
        match value {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        }
    }

    fn decode_journal(
        text: &str,
    ) -> Option<(
        String,
        u32,
        String,
        NetGuardDesired,
        BeforeState,
        MechanismProgress,
    )> {
        let mut lines = text.lines();
        if lines.next()? != "syszen-net-state 1" {
            return None;
        }
        let mut boot = None;
        let mut owner = None;
        let mut phase = None;
        let mut interface = None;
        let mut ifindex = None;
        let mut priority = None;
        let mut wifi_latency = None;
        let mut rps_mask = None;
        // Legacy journal fields from the removed IRQ-steering mechanism.
        // They are accepted only as zero/none; a journal that actually
        // applied IRQ steering is incompatible and must not be ignored.
        let mut legacy_irq = None;
        let mut legacy_irq_mask = None;
        let mut bufferbloat_guard = None;
        let mut up_mbps = None;
        let mut down_mbps = None;
        let mut scopes = Vec::new();
        let mut before = BeforeState::default();
        let mut progress_nft = None;
        let mut progress_qdisc = None;
        let mut progress_rps = None;
        let mut progress_wifi = None;
        let mut progress_ingress = None;
        let mut journal_qdisc_kind = None;
        let mut journal_qdisc_handle = None;
        let mut journal_qdisc_params = None;
        let mut seen_before_qdisc = false;
        let mut seen_nft_owned = false;
        let mut seen_before_rps = false;
        let mut seen_before_irq = false;
        let mut seen_before_wifi = false;
        let mut seen_ingress_owned = false;
        let mut ended = false;
        for line in lines {
            if ended {
                if !line.is_empty() {
                    return None;
                }
                continue;
            }
            if line == "end" {
                ended = true;
                continue;
            }
            let (key, value) = line.split_once(' ')?;
            if value.is_empty() || value.contains(char::is_whitespace) {
                return None;
            }
            match key {
                "boot" if boot.is_none() && value.len() <= 64 => boot = Some(value.to_string()),
                "owner" if owner.is_none() => owner = Some(value.parse().ok()?),
                "phase"
                    if phase.is_none()
                        && matches!(
                            value,
                            "intent"
                                | "prepared"
                                | "applying"
                                | "applied"
                                | "rolling_back"
                                | "rolled_back"
                                | "degraded"
                                | "recovering"
                        ) =>
                {
                    phase = Some(value.to_string())
                }
                "interface" if interface.is_none() => interface = Some(value.to_string()),
                "ifindex" if ifindex.is_none() => ifindex = Some(value.parse().ok()?),
                "priority" if priority.is_none() => priority = Some(parse_bool01(value)?),
                "wifi_latency" if wifi_latency.is_none() => {
                    wifi_latency = Some(parse_bool01(value)?)
                }
                "rps_mask" if rps_mask.is_none() => rps_mask = Some(parse_mask_hex(value)?),
                "irq" if legacy_irq.is_none() => legacy_irq = Some(value.parse::<u32>().ok()?),
                "irq_mask" if legacy_irq_mask.is_none() => {
                    legacy_irq_mask = Some(parse_mask_hex(value)?)
                }
                "bufferbloat_guard" if bufferbloat_guard.is_none() => {
                    bufferbloat_guard = Some(parse_bool01(value)?)
                }
                "up_mbps" if up_mbps.is_none() => up_mbps = Some(value.parse().ok()?),
                "down_mbps" if down_mbps.is_none() => down_mbps = Some(value.parse().ok()?),
                "scope" => scopes.push(value.to_string()),
                "before_qdisc" if !seen_before_qdisc => {
                    seen_before_qdisc = true;
                    journal_qdisc_kind = Some(if value == "none" {
                        None
                    } else if matches!(value, "fq" | "pfifo_fast" | "noqueue") {
                        Some(value.to_string())
                    } else {
                        return None;
                    });
                }
                "before_qdisc_handle" if journal_qdisc_handle.is_none() => {
                    journal_qdisc_handle = Some(if value == "none" {
                        None
                    } else if valid_qdisc_handle(value) {
                        Some(value.to_string())
                    } else {
                        return None;
                    });
                }
                "before_qdisc_params" if journal_qdisc_params.is_none() => {
                    journal_qdisc_params = Some(if value == "none" {
                        None
                    } else {
                        Some(FqParams::decode(value)?)
                    });
                }
                "nft_owned" if !seen_nft_owned => {
                    seen_nft_owned = true;
                    before.nft_owned = parse_bool01(value)?;
                }
                "before_rps" if !seen_before_rps => {
                    seen_before_rps = true;
                    before.rps_before = if value == "none" {
                        None
                    } else {
                        Some(parse_mask_hex(value)?)
                    };
                }
                "before_irq" if !seen_before_irq => {
                    seen_before_irq = true;
                    if value != "none" {
                        return None;
                    }
                }
                "before_wifi" if !seen_before_wifi => {
                    seen_before_wifi = true;
                    before.wifi_before = match value {
                        "on" => Some(true),
                        "off" => Some(false),
                        "none" => None,
                        _ => return None,
                    };
                }
                "ingress_owned" if !seen_ingress_owned => {
                    seen_ingress_owned = true;
                    before.ingress_owned = parse_bool01(value)?;
                }
                "progress_nft" if progress_nft.is_none() => {
                    progress_nft = Some(MechanismState::parse(value)?)
                }
                "progress_qdisc" if progress_qdisc.is_none() => {
                    progress_qdisc = Some(MechanismState::parse(value)?)
                }
                "progress_rps" if progress_rps.is_none() => {
                    progress_rps = Some(MechanismState::parse(value)?)
                }
                "progress_wifi" if progress_wifi.is_none() => {
                    progress_wifi = Some(MechanismState::parse(value)?)
                }
                "progress_ingress" if progress_ingress.is_none() => {
                    progress_ingress = Some(MechanismState::parse(value)?)
                }
                _ => return None,
            }
        }
        if !ended
            || !seen_before_qdisc
            || !seen_nft_owned
            || !seen_before_rps
            || !seen_before_wifi
            || !seen_ingress_owned
        {
            return None;
        }
        if legacy_irq.unwrap_or(0) != 0 || legacy_irq_mask.unwrap_or(0) != 0 {
            return None;
        }
        before.qdisc = match (
            journal_qdisc_kind,
            journal_qdisc_handle,
            journal_qdisc_params,
        ) {
            (Some(None), None, None)
            | (Some(None), Some(None), None)
            | (Some(None), None, Some(None))
            | (Some(None), Some(None), Some(None)) => None,
            (Some(Some(kind)), Some(Some(handle)), Some(params)) => match (kind.as_str(), params) {
                ("fq", Some(params)) => Some(QdiscSnapshot::Fq {
                    handle,
                    params: Box::new(params),
                }),
                ("pfifo_fast", None) => Some(QdiscSnapshot::PfifoFast { handle }),
                ("noqueue", None) => Some(QdiscSnapshot::Noqueue { handle }),
                _ => return None,
            },
            _ => return None,
        };
        let desired = NetGuardDesired {
            interface: interface?,
            ifindex: ifindex?,
            priority: priority?,
            wifi_latency: wifi_latency?,
            rps_mask: rps_mask?,
            bufferbloat_guard: bufferbloat_guard?,
            up_mbps: up_mbps?,
            down_mbps: down_mbps?,
            scopes,
        };
        if !desired.validate() {
            return None;
        }
        let phase = phase?;
        let progress = match (
            progress_nft,
            progress_qdisc,
            progress_rps,
            progress_wifi,
            progress_ingress,
        ) {
            (Some(nft), Some(qdisc), Some(rps), Some(wifi), Some(ingress)) => MechanismProgress {
                nft,
                qdisc,
                rps,
                wifi,
                ingress,
            },
            (None, None, None, None, None) => {
                MechanismProgress::legacy_for(&desired, &before, &phase)
            }
            _ => return None,
        };
        if !progress.is_consistent_with(&desired, &before, &phase) {
            return None;
        }
        Some((boot?, owner?, phase, desired, before, progress))
    }

    fn write_journal(state: &AppliedState, phase: &str) -> bool {
        let Some(boot) = boot_id() else {
            return false;
        };
        write_journal_to(state, phase, &boot, Path::new(NET_STATE_PATH))
    }

    fn write_journal_to(state: &AppliedState, phase: &str, boot: &str, path: &Path) -> bool {
        let text = encode_journal(state, phase, boot);
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        let write_result = (|| -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)?;
            if let Some(parent) = path.parent() {
                fs::File::open(parent)?.sync_all()?;
            }
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp);
            false
        } else {
            true
        }
    }

    fn delete_journal() -> bool {
        delete_journal_at(Path::new(NET_STATE_PATH))
    }

    fn delete_journal_at(path: &Path) -> bool {
        let mut ok = true;
        for candidate in [
            path.to_path_buf(),
            PathBuf::from(format!("{}.tmp", path.display())),
        ] {
            match fs::remove_file(&candidate) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => ok = false,
            }
        }
        if ok {
            if let Some(parent) = path.parent() {
                ok = fs::File::open(parent)
                    .and_then(|file| file.sync_all())
                    .is_ok();
            }
        }
        ok
    }

    struct NetHelper {
        state: Option<AppliedState>,
        journal_blocked: bool,
        last_apply_change: Option<Instant>,
        last_apply_attempt: Option<Instant>,
        last_restore_attempt: Option<Instant>,
    }

    impl NetHelper {
        fn new() -> Self {
            Self {
                state: None,
                journal_blocked: false,
                last_apply_change: None,
                last_apply_attempt: None,
                last_restore_attempt: None,
            }
        }

        fn applied(&self) -> bool {
            self.state.is_some()
        }

        fn degraded(&self) -> bool {
            self.journal_blocked
                || self
                    .state
                    .as_ref()
                    .is_some_and(|state| state.degraded || state.progress.any_degraded())
        }

        fn held_key_id(&self) -> String {
            self.state
                .as_ref()
                .map(|state| state.desired.key_id())
                .unwrap_or_default()
        }

        fn stamp(&self, mut response: NetGuardResponse) -> NetGuardResponse {
            response.key_id = self.held_key_id();
            response
        }

        fn owner_conflict(&self, uid: u32) -> bool {
            uid != 0 && self.state.as_ref().is_some_and(|state| state.owner != uid)
        }

        /// Authorize the peer strictly from kernel data (SO_PEERCRED + /proc),
        /// never from request fields. The client must be a live process of the
        /// socket peer uid, running inside that user's own session/cgroup, and
        /// be able to see its own runtime directory.
        fn authorize_peer(&self, cred: &UCred) -> Result<(), &'static str> {
            if cred.pid <= 1 {
                return Err("peer_pid_invalid");
            }
            // A dead peer pid means the client exited between connect and
            // accept; a pid whose /proc owner differs from SO_PEERCRED means
            // the pid was reused by another user's process.
            if read_pid_starttime(cred.pid).is_none() {
                return Err("peer_dead");
            }
            if read_pid_uid(cred.pid) != Some(cred.uid) {
                return Err("peer_uid_mismatch");
            }
            if cred.uid == 0 {
                return Ok(());
            }
            // The peer must run inside its own user slice; this rules out
            // processes that merely switched to the uid (e.g. a root service
            // using User=), so a socket-group member cannot borrow rights.
            // /proc/<pid>/cgroup prints an absolute path with a leading
            // slash, and the unified entry may carry no hierarchy prefix.
            let cgroup = fs::read_to_string(format!("/proc/{}/cgroup", cred.pid))
                .map_err(|_| "peer_cgroup_unreadable")?;
            let user_slice = format!("user.slice/user-{}.slice/", cred.uid);
            let peer_path = cgroup
                .lines()
                .find_map(|line| line.strip_prefix("0::"))
                .map(str::trim)
                .map(|path| path.trim_start_matches('/'))
                .ok_or("peer_cgroup_unreadable")?;
            if !peer_path.starts_with(&user_slice) {
                return Err("peer_outside_user_slice");
            }
            // Session identity: the peer must be in a session whose leader
            // owns the same uid and itself lives in that session (guards
            // against a recycled pid belonging to another session).
            let Some(sid) = read_pid_session_id(cred.pid).filter(|sid| *sid > 0) else {
                return Err("peer_no_session");
            };
            if read_pid_uid(sid as i32) != Some(cred.uid) {
                return Err("peer_session_invalid");
            }
            if read_pid_session_id(sid as i32) != Some(sid) {
                return Err("peer_session_invalid");
            }
            Ok(())
        }

        /// Verify every owned mechanism separately and mark only the ones that
        /// actually drifted as degraded, so one broken mechanism neither hides
        /// the others nor keeps the guard degraded after it recovers.
        fn reconcile_live(&mut self) -> bool {
            let Some(state) = self.state.as_mut() else {
                return false;
            };
            let mut healthy = validate_live(&state.desired, state.owner).is_ok();
            for mechanism in [
                Mechanism::Nft,
                Mechanism::Qdisc,
                Mechanism::Rps,
                Mechanism::Wifi,
                Mechanism::Ingress,
            ] {
                if !MechanismProgress::owned(mechanism, &state.desired, &state.before) {
                    continue;
                }
                // Only a mechanism that apply already touched can be degraded,
                // and only such a mechanism is worth re-checking here.
                let touched = state
                    .progress
                    .entries()
                    .iter()
                    .any(|(candidate, progress)| *candidate == mechanism && progress.touched());
                if !touched {
                    continue;
                }
                if verify_mechanism(mechanism, &state.desired) {
                    state.progress.set(mechanism, MechanismState::Applied);
                    continue;
                }
                healthy = false;
                state.progress.set(mechanism, MechanismState::Degraded);
            }
            if !healthy {
                state.degraded = true;
                let snapshot = state.clone();
                let _ = write_journal(&snapshot, "degraded");
                return false;
            }
            // A healthy live state must also repair the journal, otherwise the
            // on-disk phase stays "degraded" forever and a restart believes the
            // guard is broken. The flag is cleared only after the write succeeds.
            let mut journal_ok = true;
            if state.degraded {
                state.degraded = false;
                let snapshot = state.clone();
                if !write_journal(&snapshot, "applied") {
                    state.degraded = true;
                    journal_ok = false;
                }
            }
            journal_ok
        }

        fn begin_apply_attempt(&mut self) -> bool {
            if self
                .last_apply_change
                .is_some_and(|changed| changed.elapsed() < APPLY_COOLDOWN)
                || self
                    .last_apply_attempt
                    .is_some_and(|attempt| attempt.elapsed() < APPLY_COOLDOWN)
            {
                return false;
            }
            self.last_apply_attempt = Some(Instant::now());
            true
        }

        fn block_journal(&mut self, message: &str) {
            self.journal_blocked = true;
            eprintln!("syszen-net-helper: {message}");
        }

        fn recover_journal(&mut self) {
            let path = Path::new(NET_STATE_PATH);
            let metadata = match fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return,
                Err(_) => {
                    self.block_journal("network journal metadata unreadable; active guard blocked");
                    return;
                }
            };
            let Some(boot) = boot_id() else {
                self.block_journal(
                    "boot_id unavailable with network journal present; active guard blocked",
                );
                return;
            };
            if !metadata.is_file()
                || metadata.uid() != current_euid()
                || metadata.mode() & 0o077 != 0
            {
                self.block_journal("unusable network journal retained; active guard blocked");
                return;
            }
            let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(path)
            else {
                self.block_journal("unreadable network journal retained; active guard blocked");
                return;
            };
            let mut bytes = Vec::new();
            if file
                .take((MAX_JOURNAL_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_err()
                || bytes.len() > MAX_JOURNAL_BYTES
            {
                self.block_journal("oversized network journal retained; active guard blocked");
                return;
            }
            let decoded = std::str::from_utf8(&bytes).ok().and_then(decode_journal);
            let Some((journal_boot, owner, phase, desired, before, progress)) = decoded else {
                self.block_journal("invalid network journal retained; active guard blocked");
                return;
            };
            if journal_boot != boot {
                if delete_journal() {
                    eprintln!("syszen-net-helper: discarded stale network journal");
                } else {
                    self.block_journal(
                        "stale network journal could not be deleted; active guard blocked",
                    );
                }
                return;
            }
            if phase == "rolled_back" {
                if delete_journal() {
                    eprintln!("syszen-net-helper: discarded rolled-back network journal");
                } else {
                    self.block_journal(
                        "rolled-back network journal could not be deleted; active guard blocked",
                    );
                }
                return;
            }
            self.state = Some(AppliedState {
                owner,
                desired,
                before,
                progress,
                degraded: true,
                last_seen: Instant::now(),
            });
            if self.restore_state() {
                eprintln!("syszen-net-helper: network recovery incomplete; pending state retained");
            } else {
                eprintln!("syszen-net-helper: recovered network state from journal");
            }
        }

        fn update_bulk_scopes(&mut self, desired: NetGuardDesired) -> Result<bool, i32> {
            let Some(state) = self.state.as_mut() else {
                return Err(EIO);
            };
            if !state
                .progress
                .entries()
                .iter()
                .any(|(mechanism, progress)| *mechanism == Mechanism::Nft && progress.touched())
            {
                // Nothing of ours owns the nft table, so a new scope list would
                // create state that restore could not attribute to us.
                return Err(EIO);
            }
            state.desired = desired.clone();
            state.last_seen = Instant::now();
            if !state.checkpoint(Mechanism::Nft, MechanismState::Applying, "applying") {
                return Err(EIO);
            }
            match apply_mechanism(Mechanism::Nft, &desired) {
                Ok(()) => {
                    // A checkpoint failure must leave an honest degraded record
                    // instead of an "applying" journal that a later restart would
                    // read as an interrupted mutation.
                    if !state.checkpoint(Mechanism::Nft, MechanismState::Applied, "applying") {
                        let _ =
                            state.checkpoint(Mechanism::Nft, MechanismState::Degraded, "degraded");
                        return Err(EIO);
                    }
                    let snapshot = state.clone();
                    Ok(write_journal(&snapshot, "applied"))
                }
                Err((errno, _)) => {
                    let _ = state.checkpoint(Mechanism::Nft, MechanismState::Degraded, "degraded");
                    Err(errno)
                }
            }
        }

        fn restore_state(&mut self) -> bool {
            let Some(snapshot) = self.state.clone() else {
                return false;
            };
            let _ = write_journal(&snapshot, "rolling_back");
            let degraded = restore_mechanisms(self.state.as_mut().unwrap());
            if degraded {
                if let Some(current) = &mut self.state {
                    current.degraded = true;
                    let snapshot = current.clone();
                    let _ = write_journal(&snapshot, "degraded");
                }
                true
            } else {
                let mut rolled_back = self.state.clone().unwrap();
                rolled_back.progress.mark_owned(MechanismState::Restored);
                let _ = write_journal(&rolled_back, "rolled_back");
                if delete_journal() {
                    self.state = None;
                    false
                } else {
                    if let Some(current) = &mut self.state {
                        current.degraded = true;
                    }
                    true
                }
            }
        }

        fn check_heartbeat_timeout(&mut self) {
            let expired = self
                .state
                .as_ref()
                .is_some_and(|state| state.last_seen.elapsed() > HEARTBEAT_TIMEOUT);
            if !expired {
                return;
            }
            if self
                .last_restore_attempt
                .is_some_and(|attempt| attempt.elapsed() < RESTORE_RETRY)
            {
                return;
            }
            self.last_restore_attempt = Some(Instant::now());
            let _ = self.restore_state();
        }

        fn apply(&mut self, desired: NetGuardDesired, uid: u32) -> NetGuardResponse {
            if self.journal_blocked {
                return NetGuardResponse::err(EIO, self.applied(), true, "journal_blocked");
            }
            if uid != 0 && uid < 1000 {
                return NetGuardResponse::err(
                    EPERM,
                    self.applied(),
                    self.degraded(),
                    "uid_not_allowed",
                );
            }
            if self.owner_conflict(uid) {
                return NetGuardResponse::err(EPERM, true, self.degraded(), "owner_conflict");
            }
            if self
                .state
                .as_ref()
                .is_some_and(|state| state.desired.same_except_scopes(&desired))
            {
                // Only the bulk scope list moved. Rewriting the nft table is
                // enough; tearing down CAKE/RPS/Wi-Fi/ingress would interrupt
                // the game for a change that touches no packet path of theirs.
                let outcome = self.update_bulk_scopes(desired);
                return match outcome {
                    Ok(true) => NetGuardResponse::ok(true, false, "scopes_updated"),
                    Ok(false) => NetGuardResponse::err(EIO, true, true, "scope_update_failed"),
                    Err(cause) => NetGuardResponse::err(cause, true, true, "scope_update_failed"),
                };
            }
            if let Some(state) = self.state.clone() {
                if state.desired.canonical_key() == desired.canonical_key() {
                    if !self.reconcile_live() {
                        return NetGuardResponse::err(
                            EIO,
                            true,
                            true,
                            "identity_or_readback_failed",
                        );
                    }
                    if let Some(current) = &mut self.state {
                        current.last_seen = Instant::now();
                        // reconcile_live already repaired the journal when it
                        // recovered a degraded state.
                        return NetGuardResponse::ok(true, current.degraded, "heartbeat");
                    }
                }
            }
            if !self.begin_apply_attempt() {
                return NetGuardResponse::err(
                    EAGAIN,
                    self.applied(),
                    self.degraded(),
                    "rate_limited",
                );
            }
            if self.state.is_some() && self.restore_state() {
                return NetGuardResponse::err(EIO, true, true, "restore_degraded");
            }
            if let Err((errno, message)) = validate_live(&desired, uid) {
                return NetGuardResponse::err(errno, false, false, message);
            }
            let before = match snapshot_before(&desired) {
                Ok(before) => before,
                // A foreign-object refusal (EOPNOTSUPP) never mutated anything,
                // so it must not be reported as degraded state to recover.
                Err((errno, message)) => {
                    return NetGuardResponse::err(errno, false, false, message);
                }
            };
            let progress = MechanismProgress::pending_for(&desired, &before);
            self.state = Some(AppliedState {
                owner: uid,
                desired: desired.clone(),
                before,
                progress,
                degraded: false,
                last_seen: Instant::now(),
            });
            let intent = self.state.clone().unwrap();
            if !write_journal(&intent, "prepared") {
                self.state = None;
                return NetGuardResponse::err(EIO, false, false, "journal_failed");
            }
            if !write_journal(&intent, "applying") {
                // No mechanism has run yet. Remove the prepared intent; if
                // that also fails, retain degraded state for restore/recovery
                // instead of pretending the journal is clean.
                if delete_journal() {
                    self.state = None;
                    return NetGuardResponse::err(EIO, false, false, "journal_failed");
                }
                if let Some(state) = &mut self.state {
                    state.degraded = true;
                }
                return NetGuardResponse::err(EIO, true, true, "journal_failed");
            }
            let apply_result = {
                let state = self.state.as_mut().unwrap();
                apply_mechanisms(state)
            };
            let verified = self.state.as_ref().is_some_and(|state| {
                apply_result.is_ok() && verify_applied(&state.desired, &state.before)
            });
            if !verified {
                let (errno, message) = apply_result.err().unwrap_or((EIO, "readback_failed"));
                let degraded = self.restore_state();
                return NetGuardResponse::err(errno, degraded, degraded, message);
            }
            self.last_apply_change = Some(Instant::now());
            if let Some(state) = &mut self.state {
                state.progress.mark_owned(MechanismState::Applied);
            }
            let snapshot = self.state.clone().unwrap();
            if write_journal(&snapshot, "applied") {
                NetGuardResponse::ok(true, false, "applied")
            } else if let Some(state) = &mut self.state {
                state.degraded = true;
                NetGuardResponse::ok(true, true, "applied_journal_degraded")
            } else {
                NetGuardResponse::err(EIO, false, false, "state_lost")
            }
        }

        fn restore(&mut self, uid: u32) -> NetGuardResponse {
            if self.journal_blocked {
                return NetGuardResponse::err(EIO, self.applied(), true, "journal_blocked");
            }
            if uid != 0 && uid < 1000 {
                return NetGuardResponse::err(
                    EPERM,
                    self.applied(),
                    self.degraded(),
                    "uid_not_allowed",
                );
            }
            if self.owner_conflict(uid) {
                return NetGuardResponse::err(EPERM, true, self.degraded(), "owner_conflict");
            }
            if self.restore_state() {
                NetGuardResponse::err(EIO, true, true, "restore_degraded")
            } else {
                NetGuardResponse::ok(false, false, "restored")
            }
        }

        fn handle(&mut self, command: NetGuardCommand, uid: u32) -> NetGuardResponse {
            match command {
                NetGuardCommand::Ping if self.journal_blocked => {
                    NetGuardResponse::ok(self.applied(), true, "journal_blocked")
                }
                NetGuardCommand::Ping => {
                    NetGuardResponse::ok(self.applied(), self.degraded(), "ping")
                }
                NetGuardCommand::Apply(desired) => self.apply(desired, uid),
                NetGuardCommand::Restore => self.restore(uid),
            }
        }
    }

    fn send_response(client: &OwnedFd, helper: &NetHelper, response: &NetGuardResponse) {
        let payload = encode_net_response(&helper.stamp(response.clone()));
        let _ = seqpacket_send_fd(client.as_raw_fd(), payload.as_bytes(), None);
    }

    fn handle_client(client: OwnedFd, helper: &mut NetHelper) {
        let cred = match peer_cred(client.as_raw_fd()) {
            Ok(cred) => cred,
            Err(error) => {
                send_response(
                    &client,
                    helper,
                    &NetGuardResponse::err(
                        errno_of(&error),
                        helper.applied(),
                        helper.degraded(),
                        "peer_cred_failed",
                    ),
                );
                return;
            }
        };
        // Drain the request packet before authorization and before every
        // early return: closing a seqpacket socket with an unread peer
        // packet raises ECONNRESET on the client and would swallow the
        // authorization reply. The payload is not interpreted here, so an
        // unauthenticated peer still learns nothing beyond this reply.
        let mut buffer = vec![0u8; NET_MAX_REQUEST_BYTES];
        let (received, attached_fd) = match seqpacket_recv_fd(client.as_raw_fd(), &mut buffer) {
            Ok(result) => result,
            Err(_) => {
                send_response(
                    &client,
                    helper,
                    &NetGuardResponse::err(
                        EINVAL,
                        helper.applied(),
                        helper.degraded(),
                        "invalid_packet",
                    ),
                );
                return;
            }
        };
        if let Err(reason) = helper.authorize_peer(&cred) {
            send_response(
                &client,
                helper,
                &NetGuardResponse::err(EPERM, helper.applied(), helper.degraded(), reason),
            );
            return;
        }
        if received == 0 {
            return;
        }
        if attached_fd.is_some() {
            send_response(
                &client,
                helper,
                &NetGuardResponse::err(
                    EINVAL,
                    helper.applied(),
                    helper.degraded(),
                    "fd_not_allowed",
                ),
            );
            return;
        }
        let Some(command) = decode_net_request(&buffer[..received]) else {
            send_response(
                &client,
                helper,
                &NetGuardResponse::err(
                    EINVAL,
                    helper.applied(),
                    helper.degraded(),
                    "invalid_request",
                ),
            );
            return;
        };
        let response =
            with_request_budget(Duration::from_millis(NET_HELPER_REQUEST_BUDGET_MS), || {
                helper.handle(command, cred.uid)
            });
        send_response(&client, helper, &response);
    }

    fn run() -> io::Result<()> {
        let listen_fd = seqpacket_listen(NET_HELPER_SOCKET_PATH, 0o660)?;
        let signal_fd = SignalFd::new(&[SIGTERM, SIGINT])?;
        let epoll = Epoll::new()?;
        epoll.add(listen_fd.as_raw_fd(), EPOLLIN, TOKEN_LISTEN)?;
        epoll.add(signal_fd.as_raw_fd(), EPOLLIN, TOKEN_SIGNAL)?;
        let mut helper = NetHelper::new();
        helper.recover_journal();
        let mut events = [(); 16].map(|_| EpollEvent { events: 0, data: 0 });
        loop {
            let ready = match epoll.wait(&mut events, 5000) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    helper.check_heartbeat_timeout();
                    continue;
                }
                Err(error) => {
                    let _ = helper.restore_state();
                    return Err(error);
                }
            };
            helper.check_heartbeat_timeout();
            for event in events.iter().take(ready) {
                if event.data == TOKEN_SIGNAL {
                    while signal_fd.read_signal().is_some() {}
                    let _ = helper.restore_state();
                    return Ok(());
                }
                if event.data != TOKEN_LISTEN {
                    continue;
                }
                if event.events & EPOLLIN == 0 {
                    if event.events & (EPOLLERR | EPOLLHUP) != 0 {
                        let _ = helper.restore_state();
                        return Err(io::Error::other("listen socket error"));
                    }
                    continue;
                }
                match seqpacket_accept(listen_fd.as_raw_fd(), Duration::from_millis(100)) {
                    Ok(Some(client)) => handle_client(client, &mut helper),
                    Ok(None) => {}
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted
                            || error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => {
                        eprintln!("syszen-net-helper: accept failed: {error}");
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            helper.check_heartbeat_timeout();
        }
    }

    pub(super) fn entry() -> std::process::ExitCode {
        match run() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("syszen-net-helper: {error}");
                std::process::ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample_desired() -> NetGuardDesired {
            NetGuardDesired {
                interface: "enp9s0".to_string(),
                ifindex: 2,
                priority: true,
                wifi_latency: false,
                rps_mask: 0xf0,
                bufferbloat_guard: true,
                up_mbps: 100,
                down_mbps: 200,
                scopes: vec![
                    "user.slice/user-1000.slice/user@1000.service/app.slice/app-steam.scope"
                        .to_string(),
                ],
            }
        }

        fn sample_qdisc_snapshot() -> QdiscSnapshot {
            QdiscSnapshot::Fq {
                handle: "1234:".to_string(),
                params: Box::new(FqParams::kernel_default(1500)),
            }
        }

        fn sample_applied_state() -> AppliedState {
            AppliedState {
                owner: 1000,
                desired: sample_desired(),
                before: BeforeState {
                    qdisc: Some(sample_qdisc_snapshot()),
                    nft_owned: true,
                    rps_before: Some(0),
                    wifi_before: None,
                    ingress_owned: true,
                },
                progress: MechanismProgress {
                    nft: MechanismState::Applied,
                    qdisc: MechanismState::Applied,
                    rps: MechanismState::Applied,
                    wifi: MechanismState::Skipped,
                    ingress: MechanismState::Applied,
                },
                degraded: false,
                last_seen: Instant::now(),
            }
        }

        fn fresh_helper() -> NetHelper {
            NetHelper::new()
        }

        fn blocked_helper() -> NetHelper {
            NetHelper {
                journal_blocked: true,
                ..NetHelper::new()
            }
        }

        fn held_helper() -> NetHelper {
            NetHelper {
                state: Some(sample_applied_state()),
                ..NetHelper::new()
            }
        }

        fn valid_shape_desired() -> NetGuardDesired {
            NetGuardDesired {
                interface: "enp9s0".to_string(),
                ifindex: 2,
                priority: true,
                wifi_latency: false,
                rps_mask: 0,
                bufferbloat_guard: false,
                up_mbps: 0,
                down_mbps: 0,
                scopes: vec![
                    "user.slice/user-1000.slice/user@1000.service/app.slice/app-never-exists-1.scope"
                        .to_string(),
                ],
            }
        }

        #[test]
        fn handle_dispatch_is_fail_closed_and_idempotent() {
            // Ping on a helper that holds nothing: an honest `ok` with
            // applied=false and degraded=false, never a fabricated success state.
            let ping = fresh_helper().handle(NetGuardCommand::Ping, 1000);
            assert!(ping.ok);
            assert_eq!(ping.errno, 0);
            assert!(!ping.applied);
            assert!(!ping.degraded);
            assert_eq!(ping.message, "ping");

            // Restore with no held state is idempotent and must not invent work.
            let restore = fresh_helper().handle(NetGuardCommand::Restore, 1000);
            assert!(restore.ok);
            assert_eq!(restore.message, "restored");
            assert!(!restore.applied);
            assert!(!restore.degraded);

            // A blocked journal refuses both mutations with EIO and keeps the
            // degraded flag visible to the caller. Ping is not a mutation: it
            // still answers `ok` while reporting the blocked state honestly.
            let mut apply_blocked = blocked_helper();
            let blocked_ping = blocked_helper().handle(NetGuardCommand::Ping, 1000);
            assert!(blocked_ping.ok);
            assert_eq!(blocked_ping.errno, 0);
            assert!(blocked_ping.degraded);
            assert_eq!(blocked_ping.message, "journal_blocked");
            for response in [
                blocked_helper().handle(NetGuardCommand::Restore, 1000),
                apply_blocked.handle(NetGuardCommand::Apply(sample_desired()), 1000),
            ] {
                assert!(!response.ok);
                assert_eq!(response.errno, EIO);
                assert!(response.degraded);
                assert_eq!(response.message, "journal_blocked");
            }

            // Sub-1000 non-root uids are rejected before any mutation starts.
            for command in [
                NetGuardCommand::Apply(sample_desired()),
                NetGuardCommand::Restore,
            ] {
                let response = fresh_helper().handle(command, 999);
                assert!(!response.ok);
                assert_eq!(response.errno, EPERM);
                assert_eq!(response.message, "uid_not_allowed");
                assert!(!response.applied);
            }

            // A second uid cannot seize or drop another owner's state.
            let mut foreign = held_helper();
            let conflict = foreign.handle(NetGuardCommand::Apply(sample_desired()), 2000);
            assert!(!conflict.ok);
            assert_eq!(conflict.errno, EPERM);
            assert_eq!(conflict.message, "owner_conflict");
            assert!(conflict.applied);
            let conflict_restore = foreign.handle(NetGuardCommand::Restore, 2000);
            assert_eq!(conflict_restore.message, "owner_conflict");
            // The foreign attempt left the held state untouched.
            assert!(foreign.applied());

            // An apply that only fails structural validation never reaches the
            // network and reports applied=false, degraded=false.
            let mut invalid = fresh_helper();
            let mut desired = valid_shape_desired();
            desired.ifindex = 0;
            let rejected = invalid.handle(NetGuardCommand::Apply(desired), 1000);
            assert!(!rejected.ok);
            assert_eq!(rejected.errno, EINVAL);
            assert_eq!(rejected.message, "invalid_desired");
            assert!(!rejected.applied);
            assert!(!rejected.degraded);
            assert!(!invalid.applied());

            // A scope that does not exist fails closed with EINVAL before the
            // interface is touched, so nothing is left half-applied.
            let mut missing = fresh_helper();
            let rejected = missing.handle(NetGuardCommand::Apply(valid_shape_desired()), 1000);
            assert!(!rejected.ok);
            assert_eq!(rejected.errno, EINVAL);
            assert_eq!(rejected.message, "scope_missing");
            assert!(!rejected.applied);
            assert!(!missing.applied());
        }

        #[test]
        fn handle_reports_degraded_only_for_the_touched_mechanism() {
            let mut helper = held_helper();
            let healthy = helper.handle(NetGuardCommand::Ping, 1000);
            assert!(healthy.ok);
            assert!(healthy.applied);
            assert!(!healthy.degraded);

            if let Some(state) = &mut helper.state {
                state.progress.set(Mechanism::Rps, MechanismState::Degraded);
            }
            let broken = helper.handle(NetGuardCommand::Ping, 1000);
            assert!(broken.ok);
            assert!(broken.applied);
            assert!(broken.degraded, "a degraded mechanism must surface on ping");
        }

        #[test]
        fn mechanism_progress_tracks_touched_and_degraded_independently() {
            let state = sample_applied_state();
            let desired = &state.desired;
            let before = &state.before;

            let mut progress = MechanismProgress::pending_for(desired, before);
            assert_eq!(progress.nft, MechanismState::Pending);
            assert_eq!(progress.wifi, MechanismState::Skipped);
            assert!(!progress.any_degraded());
            assert!(!progress.nft.touched());

            progress.set(Mechanism::Nft, MechanismState::Applied);
            progress.set(Mechanism::Qdisc, MechanismState::Applied);
            progress.set(Mechanism::Ingress, MechanismState::Applied);
            assert!(progress.nft.touched());
            assert!(progress.ingress.touched());

            // One mechanism degrades; the others must stay applied so a healthy
            // heartbeat only clears the ones that are not degraded.
            progress.set(Mechanism::Qdisc, MechanismState::Degraded);
            assert!(progress.any_degraded());
            assert_eq!(progress.nft, MechanismState::Applied);
            assert_eq!(progress.ingress, MechanismState::Applied);

            // Clearing one mechanism back to applied leaves the rest as they
            // were and takes the guard out of the degraded state.
            progress.set(Mechanism::Qdisc, MechanismState::Applied);
            assert!(!progress.any_degraded());
            assert_eq!(progress.nft, MechanismState::Applied);
            assert_eq!(progress.wifi, MechanismState::Skipped);

            // `mark_owned` rewrites every owned mechanism; used only after a
            // verified full restore.
            progress.mark_owned(MechanismState::Restored);
            assert_eq!(progress.qdisc, MechanismState::Restored);
            assert_eq!(progress.wifi, MechanismState::Skipped);
            assert!(!progress.any_degraded());
        }

        #[test]
        fn nft_script_is_idempotent_for_scope_only_updates() {
            // RULE idempotent-nft-replace / audit-2026-12-20 P1-4: the script must
            // be valid the second time, when the table already exists. `create
            // table` failed there and left the DSCP scope list stale. `add table`
            // followed by `flush table` is safe to re-run.
            let mut desired = sample_desired();
            desired.scopes = vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-one.scope".to_string(),
            ];
            let first = nft_script(&desired);
            desired.scopes = vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-two.scope".to_string(),
            ];
            let second = nft_script(&desired);

            for script in [&first, &second] {
                assert!(
                    !script.contains("create table"),
                    "must not create unconditionally"
                );
                assert!(script.starts_with("add table inet syszen_net"));
                assert!(script.contains("flush table inet syszen_net"));
            }
            // Each script carries exactly its own scope set, so the second apply
            // fully replaces the first.
            assert!(first.contains("app-one.scope") && !first.contains("app-two.scope"));
            assert!(second.contains("app-two.scope") && !second.contains("app-one.scope"));
        }

        #[test]
        fn nft_script_marks_only_bulk_scopes() {
            let script = nft_script(&sample_desired());
            assert!(script.contains("table inet syszen_net {"));
            assert!(!script.contains("create table"), "must be idempotent");
            assert!(script.contains("add table inet syszen_net"));
            assert!(script.contains("flush table inet syszen_net"));
            assert!(script.contains("socket cgroupv2 level 5"));
            assert!(script.contains("ip dscp set cs1"));
            assert!(script.contains("ip6 dscp set cs1"));
            assert!(!script.contains("ef"));
        }

        #[test]
        fn cake_args_use_diffserv_and_bounded_shaping() {
            let argv = cake_args(&sample_desired());
            assert!(argv.iter().any(|arg| arg == "diffserv4"));
            assert!(argv.iter().any(|arg| arg == "ack-filter"));
            assert!(argv.iter().any(|arg| arg == "95mbit"));

            let mut unshaped = sample_desired();
            unshaped.bufferbloat_guard = false;
            let argv = cake_args(&unshaped);
            assert!(!argv
                .windows(2)
                .any(|pair| pair[0] == "bandwidth" && pair[1] == "unlimited"));
            assert!(!argv.iter().any(|arg| arg == "95mbit"));
            assert!(!argv.iter().any(|arg| arg == "bandwidth"));
        }

        // Recreating the qdisc for the unshaped case must carry the same
        // diffserv/wash/ack-filter parameters, otherwise the readback rejects
        // the bare `cake` that the kernel would otherwise install.
        #[test]
        fn unshaped_cake_recreate_keeps_full_parameters() {
            let mut unshaped = sample_desired();
            unshaped.bufferbloat_guard = false;
            assert_eq!(
                cake_tail(),
                args(&["diffserv4", "flows", "wash", "ack-filter"])
            );

            // Exactly what the helper would install after `qdisc del`.
            let mut argv = args(&[
                "qdisc", "add", "dev", "enp9s0", "root", "handle", "5a5a:", "cake",
            ]);
            argv.extend(cake_tail());
            assert!(argv.iter().any(|arg| arg == "diffserv4"));
            assert!(argv.iter().any(|arg| arg == "flows"));
            assert!(argv.iter().any(|arg| arg == "wash"));
            assert!(argv.iter().any(|arg| arg == "ack-filter"));
            assert!(!argv.iter().any(|arg| arg == "bandwidth"));

            let readback = "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv4 flows nonat wash ack-filter split-gso rtt 100ms raw overhead 0 \n";
            assert!(cake_output_matches(readback, &unshaped, false));
            // A bare cake (diffserv3, no wash/ack-filter) must not pass.
            let bare = "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv3 flows nonat split-gso rtt 100ms raw overhead 0 \n";
            assert!(!cake_output_matches(bare, &unshaped, false));
        }

        #[test]
        fn exact_qdisc_snapshot_parses_custom_fq_and_rejects_unsupported() {
            let output = r#"[{"kind":"fq","handle":"1234:","root":true,"refcnt":2,"options":{"limit":1234,"flow_limit":42,"buckets":512,"orphan_mask":511,"pacing":false,"bands":3,"priomap ":[0,1,2,0,1,2,0,1,2,0,1,2,0,1,2,0],"weights ":[1000000,500000,250000],"quantum":1514,"initial_quantum":3028,"maxrate":12500001,"low_rate_threshold":68751,"refill_delay":21000,"ce_threshold":4001,"timer_slack":12345,"horizon":5000001,"horizon_cap":null,"offload_horizon":0}}]"#;
            let snapshot = parse_qdisc_snapshot(output).unwrap();
            assert_eq!(snapshot.kind(), "fq");
            assert_eq!(snapshot.handle(), "1234:");
            let argv = snapshot.restore_args("enp9s0");
            assert!(argv
                .windows(2)
                .any(|pair| pair[0] == "handle" && pair[1] == "1234:"));
            assert!(argv
                .windows(2)
                .any(|pair| pair[0] == "maxrate" && pair[1] == "100000008bit"));
            assert!(argv
                .windows(2)
                .any(|pair| pair[0] == "low_rate_threshold" && pair[1] == "550008bit"));
            assert!(argv
                .windows(2)
                .any(|pair| pair[0] == "timer_slack" && pair[1] == "12345ns"));
            assert!(argv.iter().any(|arg| arg == "nopacing"));
            assert!(argv.iter().any(|arg| arg == "horizon_cap"));
            assert_eq!(
                parse_qdisc_snapshot(&output.replace(
                    "\"offload_horizon\":0",
                    "\"offload_horizon\":0,\"future\":1"
                )),
                Err(QdiscSnapshotError::Unsupported)
            );
            assert_eq!(
                parse_qdisc_snapshot(
                    &output.replace("\"offload_horizon\":0", "\"offload_horizon\":123")
                ),
                Err(QdiscSnapshotError::Unsupported)
            );

            let pfifo = r#"[{"kind":"pfifo_fast","handle":"2345:","root":true,"refcnt":2,"options":{"bands":3,"priomap":[1,2,2,2,1,2,0,0,1,1,1,1,1,1,1,1],"multiqueue":false}}]"#;
            assert_eq!(parse_qdisc_snapshot(pfifo).unwrap().kind(), "pfifo_fast");
            assert_eq!(
                parse_qdisc_snapshot(&pfifo.replace("\"priomap\":[1", "\"priomap\":[0")),
                Err(QdiscSnapshotError::Unsupported)
            );

            let default_fq = QdiscSnapshot::Fq {
                handle: "0:".to_string(),
                params: Box::new(FqParams::kernel_default(1500)),
            };
            assert!(default_fq.is_restorable(Some("fq"), Some(1500)));
            assert!(!default_fq.is_restorable(Some("pfifo_fast"), Some(1500)));
            let custom_default_fq = QdiscSnapshot::Fq {
                handle: "0:".to_string(),
                params: Box::new(FqParams {
                    limit: 1234,
                    ..FqParams::kernel_default(1500)
                }),
            };
            assert!(!custom_default_fq.is_restorable(Some("fq"), Some(1500)));
            assert_eq!(
                default_fq.restore_args("enp9s0"),
                args(&["qdisc", "del", "dev", "enp9s0", "root"])
            );
            assert_eq!(
                parse_qdisc_snapshot("not json"),
                Err(QdiscSnapshotError::Parse)
            );
        }

        // Untrusted tc output must not be able to blow the helper stack.
        #[test]
        fn json_parser_bounds_nesting_depth() {
            let deep = format!(
                "{}1{}",
                "[".repeat(JSON_MAX_DEPTH + 8),
                "]".repeat(JSON_MAX_DEPTH + 8)
            );
            assert_eq!(JsonParser::parse(&deep), None);
            let shallow = format!(
                "{}1{}",
                "[".repeat(JSON_MAX_DEPTH - 2),
                "]".repeat(JSON_MAX_DEPTH - 2)
            );
            assert!(JsonParser::parse(&shallow).is_some());
            // A duplicate key is ambiguous and must not silently win.
            assert_eq!(
                JsonParser::parse(r#"{"a":1,"a":2}"#),
                Some(JsonValue::Object(vec![
                    ("a".to_string(), JsonValue::Number(1)),
                    ("a".to_string(), JsonValue::Number(2)),
                ]))
            );
            assert_eq!(
                json_get(
                    &[
                        ("a".to_string(), JsonValue::Number(1)),
                        ("a".to_string(), JsonValue::Number(2))
                    ],
                    "a"
                ),
                None
            );
        }

        #[test]
        fn nft_ownership_survives_exited_scopes_and_rejects_foreign_tables() {
            // The kernel prints an anonymous numeric cgroup id once a scope exits,
            // so ownership cannot be a path match.
            let numeric = concat!(
                "table inet syszen_net {\n",
                "\tchain output {\n",
                "\t\ttype filter hook output priority mangle; policy accept;\n",
                "\t\tsocket cgroupv2 level 5 26941 ip dscp set cs1 comment \"syszen-net-v1\"\n",
                "\t\tsocket cgroupv2 level 5 26941 ip6 dscp set cs1 comment \"syszen-net-v1\"\n",
                "\t}\n",
                "}\n"
            );
            assert!(nft_output_matches(numeric), "numeric id keeps ownership");

            let path_form = numeric.replace(
                "26941",
                "\"user.slice/user-1000.slice/user@1000.service/app.slice/app-a.scope\"",
            );
            assert!(nft_output_matches(&path_form), "path form keeps ownership");

            // Mixed: one rule without our marker must break the whole table.
            assert!(!nft_output_matches(
                &numeric.replace("dscp set cs1", "dscp set ef")
            ));
            // A different hook is not our output chain.
            assert!(!nft_output_matches(
                &numeric.replace("hook output", "hook input")
            ));
            // Someone else's table name.
            assert!(!nft_output_matches(
                &numeric.replace("table inet syszen_net", "table inet other")
            ));
            // Two chains is ambiguous.
            assert!(!nft_output_matches(&numeric.replace(
                "\tchain output {",
                "\tchain output {\n\tchain output {"
            )));
            // Header only, no rules: nothing to own.
            assert!(!nft_output_matches(concat!(
                "table inet syszen_net {\n",
                "\tchain output {\n",
                "\t\ttype filter hook output priority mangle; policy accept;\n",
                "\t}\n",
                "}\n"
            )));
            assert!(!nft_output_matches(""));
        }

        #[test]
        fn root_qdisc_identity_requires_kind_and_handle_together() {
            let cake = concat!(
                "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv4 flows nonat wash ack-filter",
                "\nqdisc ingress ffff: parent ffff:fff1"
            );
            assert!(root_qdisc_is(cake, "cake", "5a5a:"));
            assert!(!root_qdisc_is(cake, "cake", "5a5b:"), "wrong handle");
            assert!(!root_qdisc_is(cake, "fq", "5a5a:"), "wrong kind");
            assert_eq!(
                parse_qdisc_root(cake),
                Some(("cake".to_string(), "5a5a:".to_string()))
            );
            // No root line at all must not be mistaken for the default qdisc.
            assert!(!root_qdisc_is(
                "qdisc ingress ffff: parent ffff:fff1",
                "noqueue",
                "0:"
            ));
            assert_eq!(parse_qdisc_root(""), None);
        }

        #[test]
        fn scope_ownership_accepts_root_and_matching_user_slice_only() {
            let mine = "user.slice/user-1000.slice/user@1000.service/app.slice/app-a.scope";
            assert!(scope_allowed_for_uid(mine, 1000));
            assert!(scope_allowed_for_uid(mine, 0), "root may steer any scope");
            assert!(!scope_allowed_for_uid(mine, 1001), "another user's slice");
            assert!(
                !scope_allowed_for_uid("system.slice/foreign.service", 1000),
                "system scopes are never ours"
            );
            assert!(
                !scope_allowed_for_uid("user.slice/user-1000.slice/../../etc", 1000),
                "traversal is not a scope"
            );
            assert!(!scope_allowed_for_uid("", 1000));
        }

        #[test]
        fn parsers_are_exact() {
            let output = concat!(
                "qdisc fq 0: root refcnt 2 limit 10000p",
                "\n",
                "qdisc ingress ffff: parent ffff:fff1"
            );
            assert_eq!(parse_qdisc_kind(output).as_deref(), Some("fq"));
            assert_eq!(parse_power_save("Power save: on"), Some(true));
            assert_eq!(parse_power_save("Power save: off"), Some(false));
            assert_eq!(parse_cpulist("0-3,8"), Some(0x10f));
            assert_eq!(parse_mask_hex("0000,00f0"), Some(0xf0));
        }

        #[test]
        fn cake_readback_accepts_only_our_shaped_and_unshaped_roots() {
            let mut desired = sample_desired();
            desired.bufferbloat_guard = true;
            desired.up_mbps = 100;
            desired.down_mbps = 200;
            // 95% of 100 Mbit and 90% of 200 Mbit, rounded down, never zero.
            let root_ok = "qdisc cake 5a5a: root refcnt 2 bandwidth 95Mbit diffserv4 flows nonat wash ack-filter split-gso rtt 100ms raw overhead 0";
            assert!(cake_output_matches(root_ok, &desired, false));
            let ifb_ok = "qdisc cake 5a5b: root refcnt 2 bandwidth 180Mbit diffserv4 flows nonat wash ingress no-ack-filter split-gso rtt 100ms raw overhead 0";
            assert!(cake_output_matches(ifb_ok, &desired, true));
            // Same line read as the root device is not ours: the handle differs.
            assert!(!cake_output_matches(ifb_ok, &desired, false));
            assert!(!cake_output_matches(root_ok, &desired, true));
            // Shaping off: the kernel reports unlimited; a concrete shaped rate
            // is NOT accepted because the guard is off and only absent or
            // unlimited bandwidth proves the qdisc is unshaped.
            desired.bufferbloat_guard = false;
            let unshaped = "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv4 flows nonat wash ack-filter split-gso rtt 100ms raw overhead 0";
            assert!(cake_output_matches(unshaped, &desired, false));
            assert!(!cake_output_matches(root_ok, &desired, false));
            assert!(!cake_output_matches(
                "qdisc cake 8001: root refcnt 2 bandwidth unlimited diffserv4 flows nonat wash ack-filter",
                &desired,
                false
            ));
            assert!(!cake_output_matches(
                "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv3 flows nonat wash ack-filter",
                &desired,
                false
            ));
            assert!(!cake_output_matches(
                "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv4 flows nonat ack-filter",
                &desired,
                false
            ));
            assert!(!cake_output_matches(
                "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv4 flows nonat wash",
                &desired,
                false
            ));
            assert!(!cake_output_matches(
                "qdisc fq 0: root refcnt 2",
                &desired,
                false
            ));
            assert!(!cake_output_matches("", &desired, false));
            // Guarded readback rejects an unlimited root: shaping was requested.
            desired.bufferbloat_guard = true;
            assert!(!cake_output_matches(unshaped, &desired, false));
            assert!(!cake_output_matches(
                "qdisc cake 5a5a: root refcnt 2 bandwidth 94Mbit diffserv4 flows nonat wash ack-filter",
                &desired,
                false
            ));
        }

        #[test]
        fn default_route_parser_requires_both_zero_destination_and_mask() {
            let header = "Iface\tDestination\tGateway\t\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
            // A host route (non-zero mask) and a subnet route must lose to the
            // real default route even when their metric is smaller.
            let text = format!(
                "{header}enp9s0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                 enp9s0\t00000000\t00000000\t0001\t0\t0\t600\t00000000\t0\t0\t0\n\
                 wlp8s0\t00000000\t00000000\t0003\t0\t0\t50\t00000000\t0\t0\t0\n\
                 enp9s0\t0000A8C0\t00000000\t0001\t0\t0\t1\t0000FFFF\t0\t0\t0\n"
            );
            assert_eq!(parse_default_route(&text).as_deref(), Some("wlp8s0"));
            // The only route link is down (flag bit 0 clear) or has no mask.
            let down =
                format!("{header}enp9s0\t00000000\t00000000\t0002\t0\t0\t100\t00000000\t0\t0\t0\n");
            assert_eq!(parse_default_route(&down), None);
            let no_mask =
                format!("{header}enp9s0\t00000000\t00000000\t0003\t0\t0\t100\t00FFFFFF\t0\t0\t0\n");
            assert_eq!(parse_default_route(&no_mask), None);
            assert_eq!(parse_default_route(header), None);
            assert_eq!(parse_default_route(""), None);
            // Malformed rows are skipped, not fatal.
            let mixed = format!(
                "{header}garbage\n\
                 enp9s0\t00000000\t00000000\tZZZZ\t0\t0\t10\t00000000\t0\t0\t0\n\
                 enp9s0\t00000000\t00000000\t0003\t0\t0\tnotanumber\t00000000\t0\t0\t0\n\
                 enp9s0\t00000000\t00000000\t0003\t0\t0\t70\t00000000\t0\t0\t0\n"
            );
            assert_eq!(parse_default_route(&mixed).as_deref(), Some("enp9s0"));
        }

        #[test]
        fn cake_args_shape_only_when_the_guard_asks_for_it() {
            let mut desired = sample_desired();
            let shaped = cake_args(&desired);
            assert_eq!(
                &shaped[..8],
                &["qdisc", "replace", "dev", "enp9s0", "root", "handle", "5a5a:", "cake"]
            );
            // 95% of the 100 Mbit upload, never a bare "bandwidth" token.
            assert!(shaped
                .windows(2)
                .any(|pair| pair == ["bandwidth", "95mbit"]));
            assert_eq!(
                &shaped[shaped.len() - 4..],
                &["diffserv4", "flows", "wash", "ack-filter"]
            );
            // A one-megabit floor keeps the shaping argument legal on tiny links.
            desired.up_mbps = 1;
            assert!(cake_args(&desired)
                .windows(2)
                .any(|pair| pair == ["bandwidth", "1mbit"]));
            // Without shaping the bandwidth argument must be absent entirely:
            // the tc CLI rejects "bandwidth unlimited" and `replace` would
            // otherwise inherit the previous rate.
            desired.bufferbloat_guard = false;
            desired.up_mbps = 0;
            desired.down_mbps = 0;
            let unshaped = cake_args(&desired);
            assert!(!unshaped.iter().any(|arg| arg == "bandwidth"));
            assert_eq!(
                &unshaped[unshaped.len() - 4..],
                &["diffserv4", "flows", "wash", "ack-filter"]
            );
        }

        #[test]
        fn nft_script_counts_levels_and_sorts_scopes() {
            let mut desired = sample_desired();
            desired.scopes = vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-b.scope".to_string(),
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-a.scope".to_string(),
            ];
            let script = nft_script(&desired);
            assert!(script.starts_with("add table inet syszen_net"));
            assert!(script.contains("flush table inet syszen_net"));
            assert!(script.trim_end().ends_with('}'));
            assert!(script.contains("type filter hook output priority mangle; policy accept;"));
            // Two scopes, one IPv4 and one IPv6 rule each. The level is the
            // component count of the scope path (five segments here), which is
            // what `socket cgroupv2 level` expects.
            assert_eq!(script.matches("socket cgroupv2 level 5 ").count(), 4);
            assert_eq!(script.matches("ip dscp set cs1").count(), 2);
            assert_eq!(script.matches("ip6 dscp set cs1").count(), 2);
            assert_eq!(script.matches(r#"comment "syszen-net-v1""#).count(), 4);
            // app-a is emitted before app-b and only CS1 is ever used.
            let a = script.find("app-a.scope").expect("app-a present");
            let b = script.find("app-b.scope").expect("app-b present");
            assert!(a < b, "scopes are sorted: {script}");
            assert!(!script.contains("set ef"));
            // No scopes means a valid but empty table.
            desired.scopes.clear();
            let empty = nft_script(&desired);
            assert!(empty.contains("add table inet syszen_net"));
            assert!(!empty.contains("socket cgroupv2"));
        }

        #[test]
        fn validate_live_rejects_bad_desired_before_touching_sysfs() {
            // Structural rejections happen before any filesystem probe, so
            // they are provable on a machine whose NIC we do not own.
            let mut desired = sample_desired();
            desired.ifindex = 0;
            assert_eq!(
                validate_live(&desired, 1000).unwrap_err(),
                (EINVAL, "invalid_desired")
            );

            // Scopes without the priority mechanism are meaningless.
            let mut scopes_only = sample_desired();
            scopes_only.priority = false;
            assert_eq!(
                validate_live(&scopes_only, 1000).unwrap_err(),
                (EINVAL, "invalid_desired")
            );

            // Shaping needs both rates.
            let mut half_shaped = sample_desired();
            half_shaped.down_mbps = 0;
            assert_eq!(
                validate_live(&half_shaped, 1000).unwrap_err(),
                (EINVAL, "invalid_desired")
            );

            // A repeated scope is refused. `NetGuardDesired::validate` already
            // rejects duplicates, so the earlier structural guard fires before
            // the dedicated duplicate check ever runs; the outcome the caller
            // sees is still a refusal, never a silent deduplication.
            let mut duplicated = sample_desired();
            let scope = duplicated.scopes[0].clone();
            duplicated.scopes.push(scope);
            assert_eq!(
                validate_live(&duplicated, 1000).unwrap_err(),
                (EINVAL, "invalid_desired")
            );

            // Another user's scope is never accepted.
            assert_eq!(
                validate_live(&sample_desired(), 1001).unwrap_err(),
                (EPERM, "scope_not_owned")
            );
        }

        #[test]
        fn scope_prefix_is_owner_bound() {
            let scope = "user.slice/user-1000.slice/user@1000.service/app.slice/app.scope";
            assert!(scope_allowed_for_uid(scope, 1000));
            assert!(!scope_allowed_for_uid(scope, 1001));
            assert!(!scope_allowed_for_uid("system.slice/sshd.service", 0));
        }

        #[test]
        fn journal_roundtrip_preserves_desired_and_before() {
            let state = AppliedState {
                owner: 1000,
                desired: sample_desired(),
                before: BeforeState {
                    qdisc: Some(sample_qdisc_snapshot()),
                    nft_owned: true,
                    rps_before: Some(0),
                    wifi_before: None,
                    ingress_owned: true,
                },
                progress: MechanismProgress {
                    nft: MechanismState::Applied,
                    qdisc: MechanismState::Applied,
                    rps: MechanismState::Applied,
                    wifi: MechanismState::Skipped,
                    ingress: MechanismState::Applied,
                },
                degraded: false,
                last_seen: Instant::now(),
            };
            let encoded = encode_journal(&state, "intent", "boot-test");
            let (boot, owner, phase, desired, before, progress) = decode_journal(&encoded).unwrap();
            assert_eq!(boot, "boot-test");
            assert_eq!(owner, 1000);
            assert_eq!(phase, "intent");
            assert_eq!(desired, state.desired);
            assert_eq!(before, state.before);
            assert_eq!(progress, state.progress);
            let legacy_without_exact_qdisc = encoded
                .lines()
                .filter(|line| {
                    !line.starts_with("before_qdisc_handle ")
                        && !line.starts_with("before_qdisc_params ")
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_eq!(decode_journal(&legacy_without_exact_qdisc), None);
            assert_eq!(
                decode_journal(&encoded.replace("limit=10000", "limit=0")),
                None
            );
            assert_eq!(decode_journal("syszen-net-state 1\nend\n"), None);
        }

        #[test]
        fn object_identity_probes_reject_foreign_state() {
            let desired = sample_desired();
            assert!(root_qdisc_is(
                "qdisc cake 5a5a: root refcnt 2",
                "cake",
                "5a5a:"
            ));
            assert!(!root_qdisc_is(
                "qdisc cake 8001: root refcnt 2",
                "cake",
                "5a5a:"
            ));
            let scope = &desired.scopes[0];
            let output = format!(
                "table inet syszen_net {{\n\tchain output {{\n\t\ttype filter hook output priority mangle; policy accept;\n\t\tsocket cgroupv2 level 5 {scope:?} ip dscp set cs1 comment \"syszen-net-v1\"\n\t\tsocket cgroupv2 level 5 {scope:?} ip6 dscp set cs1 comment \"syszen-net-v1\"\n\t}}\n}}"
            );
            assert!(nft_output_matches(&output));
            // A scope that already exited is printed as a numeric cgroup id by
            // the kernel; the table is still ours and must be restorable.
            let numeric = "table inet syszen_net {\n\tchain output {\n\t\ttype filter hook output priority mangle; policy accept;\n\t\tsocket cgroupv2 level 5 24466 ip dscp set cs1 comment \"syszen-net-v1\"\n\t\tsocket cgroupv2 level 5 24466 ip6 dscp set cs1 comment \"syszen-net-v1\"\n\t}\n}";
            assert!(nft_output_matches(numeric));
            // Foreign shapes: our table name with rules we never write.
            assert!(!nft_output_matches(
                "table inet syszen_net {\n\tchain output {\n\t\ttype filter hook output priority mangle; policy accept;\n\t\tip dscp set ef\n\t}\n}"
            ));
            assert!(!nft_output_matches(
                "table inet syszen_net {\n\tchain output {\n\t\ttype filter hook output priority mangle; policy accept;\n\t}\n}"
            ));
            assert!(!nft_output_matches(
                "table inet syszen_net {\n\tchain output {\n\t\ttype filter hook input priority mangle; policy accept;\n\t\tsocket cgroupv2 level 5 24466 ip dscp set cs1 comment \"syszen-net-v1\"\n\t}\n}"
            ));
            assert!(!nft_output_matches(
                "table inet other {\n\tchain output {\n\t\ttype filter hook output priority mangle; policy accept;\n\t\tsocket cgroupv2 level 5 24466 ip dscp set cs1 comment \"syszen-net-v1\"\n\t}\n}"
            ));
            assert_eq!(
                probe_cmd("/bin/true", &[], &[]),
                ObjectProbe::Present(String::new())
            );
            assert_eq!(
                probe_cmd("/bin/false", &[], &["missing-marker"]),
                ObjectProbe::Unknown
            );
            assert_eq!(
                probe_cmd(
                    "/bin/sh",
                    &args(&["-c", "echo missing-marker >&2; exit 1"]),
                    &["missing-marker"]
                ),
                ObjectProbe::Absent
            );
        }

        #[test]
        fn journal_phases_and_legacy_irq_are_strict() {
            let make_state = sample_applied_state;
            for phase in [
                "prepared",
                "applying",
                "applied",
                "rolling_back",
                "rolled_back",
                "degraded",
                "recovering",
            ] {
                let mut state = make_state();
                state.progress = MechanismProgress::for_phase(&state.desired, &state.before, phase);
                let encoded = encode_journal(&state, phase, "boot-test");
                assert_eq!(decode_journal(&encoded).unwrap().2, phase);
            }
            let mut prepared = make_state();
            prepared.progress =
                MechanismProgress::for_phase(&prepared.desired, &prepared.before, "prepared");
            let encoded = encode_journal(&prepared, "prepared", "boot-test");
            assert_eq!(
                decode_journal(&encoded.replace("phase prepared", "phase future_phase")),
                None
            );
            assert!(decode_journal(&encoded.replace("\nend\n", "\nirq 0\nend\n")).is_some());
            assert_eq!(
                decode_journal(&encoded.replace("\nend\n", "\nirq 96\nend\n")),
                None
            );
        }

        #[test]
        fn journal_progress_is_strict_legacy_compatible_and_write_failure_is_reported() {
            let state = sample_applied_state();
            let encoded = encode_journal(&state, "applied", "boot-test");
            assert_eq!(decode_journal(&encoded).unwrap().5, state.progress);
            assert_eq!(
                decode_journal(&encoded.replace("progress_nft applied", "progress_nft pending")),
                None
            );
            assert_eq!(
                decode_journal(&encoded.replace("progress_rps applied\n", "")),
                None
            );
            assert_eq!(
                decode_journal(&encoded.replace("progress_wifi skipped", "progress_wifi future")),
                None
            );
            let legacy = encoded
                .lines()
                .filter(|line| !line.starts_with("progress_"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_eq!(decode_journal(&legacy).unwrap().5, state.progress);

            let mut progress = state.progress;
            progress.set(Mechanism::Nft, MechanismState::Pending);
            assert_eq!(progress.nft, MechanismState::Pending);

            let dir = std::env::temp_dir()
                .join(format!("syszen-net-journal-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("net-state");
            assert!(write_journal_to(&state, "applied", "boot-test", &path));
            assert_eq!(
                decode_journal(&fs::read_to_string(&path).unwrap())
                    .unwrap()
                    .5,
                state.progress
            );
            assert!(delete_journal_at(&path));
            assert!(!path.exists());
            assert!(!write_journal_to(
                &state,
                "applied",
                "boot-test",
                &dir.join("missing/net-state")
            ));
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn authorize_peer_rejects_invalid_identity() {
            let helper = NetHelper::new();
            let uid = current_euid();
            let own = std::process::id() as i32;

            assert_eq!(
                helper.authorize_peer(&UCred {
                    pid: 0,
                    uid,
                    gid: uid
                }),
                Err("peer_pid_invalid")
            );
            assert_eq!(
                helper.authorize_peer(&UCred {
                    pid: 1,
                    uid,
                    gid: uid
                }),
                Err("peer_pid_invalid")
            );
            // A pid that does not exist must be rejected before any /proc read
            // of its cgroup or session can succeed.
            assert_eq!(
                helper.authorize_peer(&UCred {
                    pid: i32::MAX - 1,
                    uid,
                    gid: uid,
                }),
                Err("peer_dead")
            );
            // A forged uid for a live pid must not be authorized: the kernel
            // owner of /proc/<pid> is authoritative.
            assert_eq!(
                helper.authorize_peer(&UCred {
                    pid: own,
                    uid: uid.wrapping_add(1),
                    gid: uid.wrapping_add(1),
                }),
                Err("peer_uid_mismatch")
            );
            // Root bypasses session checks but never the liveness/uid ones.
            assert_eq!(
                helper.authorize_peer(&UCred {
                    pid: own,
                    uid: 0,
                    gid: 0
                }),
                Err("peer_uid_mismatch")
            );
            // The live peer of this very test process must pass every
            // user-slice and session check, and /proc/<pid>/cgroup prints a
            // leading slash that must not fail the prefix match.
            let own_cred = UCred {
                pid: own,
                uid,
                gid: uid,
            };
            if std::fs::read_to_string(format!("/proc/{own}/cgroup"))
                .ok()
                .and_then(|text| {
                    text.lines()
                        .find_map(|line| line.strip_prefix("0::"))
                        .map(str::to_string)
                })
                .is_some_and(|path| path.contains("user.slice"))
            {
                assert_eq!(helper.authorize_peer(&own_cred), Ok(()));
            }
        }

        #[test]
        fn unsuccessful_apply_attempts_are_rate_limited() {
            let mut helper = NetHelper::new();
            assert!(helper.begin_apply_attempt());
            assert!(!helper.begin_apply_attempt());
            helper.last_apply_attempt = None;
            helper.last_apply_change = Some(Instant::now());
            assert!(!helper.begin_apply_attempt());
            helper.last_apply_change = None;
            assert!(helper.begin_apply_attempt());
        }

        #[test]
        fn command_timeout_kills_process_group_and_bounds_output() {
            let started = Instant::now();
            let timeout = run_cmd_output_with_timeout(
                "/bin/sh",
                &args(&["-c", "(sleep 2; echo late) & echo start; wait"]),
                None,
                Duration::from_millis(100),
            );
            assert!(matches!(
                timeout,
                Err(error) if error.kind() == io::ErrorKind::TimedOut
            ));
            assert!(started.elapsed() < Duration::from_secs(1));

            let started = Instant::now();
            let grandchild = run_cmd_output_with_timeout(
                "/bin/sh",
                &args(&["-c", "(sleep 2; echo late) & echo start"]),
                None,
                Duration::from_secs(2),
            )
            .unwrap();
            assert!(grandchild.success);
            assert!(grandchild.stdout.contains("start"));
            assert!(started.elapsed() < Duration::from_secs(1));

            let overflow = run_cmd_output_with_timeout(
                "/bin/sh",
                &args(&["-c", "head -c 300000 /dev/zero"]),
                None,
                Duration::from_secs(2),
            );
            assert!(matches!(
                overflow,
                Err(error) if error.kind() == io::ErrorKind::InvalidData
            ));
        }

        #[test]
        fn request_budget_fails_fast_once_exhausted() {
            // No request scope: every command keeps its own full deadline.
            assert_eq!(request_remaining(), None);

            with_request_budget(Duration::ZERO, || {
                // The budget is already spent, so a real external command must not
                // run at all; it fails immediately instead of overrunning the
                // client deadline that is derived from the same budget.
                let started = Instant::now();
                let result = run_cmd_output("/bin/sh", &args(&["-c", "sleep 5"]), None);
                assert!(
                    matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut),
                    "an exhausted budget must fail with TimedOut"
                );
                assert!(
                    started.elapsed() < Duration::from_secs(1),
                    "the skipped command must not sleep"
                );
            });
            // The scope is cleared on drop, so a later command is unconstrained.
            assert_eq!(request_remaining(), None);
        }

        #[test]
        fn cake_readback_checks_parameters() {
            let desired = sample_desired();
            let root_mbit = (desired.up_mbps.saturating_mul(95) / 100).max(1);
            assert!(cake_output_matches(
                &format!(
                    "qdisc cake 5a5a: root refcnt 2 bandwidth {root_mbit}Mbit diffserv4 flows wash ack-filter"
                ),
                &desired,
                false
            ));
            assert!(!cake_output_matches(
                "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv4 flows wash ack-filter",
                &desired,
                false
            ));
            let mut unshaped = sample_desired();
            unshaped.bufferbloat_guard = false;
            assert!(cake_output_matches(
                "qdisc cake 5a5a: root refcnt 2 bandwidth unlimited diffserv4 flows wash ack-filter",
                &unshaped,
                false
            ));
            assert!(!cake_output_matches(
                &format!(
                    "qdisc cake 5a5a: root refcnt 2 bandwidth {root_mbit}Mbit diffserv4 flows wash ack-filter"
                ),
                &unshaped,
                false
            ));
            assert!(!cake_output_matches(
                &format!(
                    "qdisc cake 5a5a: root refcnt 2 bandwidth {root_mbit}Mbit diffserv3 flows wash no-ack-filter"
                ),
                &desired,
                false
            ));
            let ingress_mbit = (desired.down_mbps.saturating_mul(90) / 100).max(1);
            assert!(cake_output_matches(
                &format!(
                    "qdisc cake 5a5b: root refcnt 2 bandwidth {ingress_mbit}Mbit diffserv4 ingress flows wash"
                ),
                &desired,
                true
            ));
        }

        #[test]
        fn cpulist_and_handle_parsers_reject_hostile_input() {
            assert_eq!(parse_cpulist("0"), Some(0x1));
            assert_eq!(parse_cpulist("0-2,5,7"), Some(0b1010_0111));
            assert_eq!(parse_cpulist(" 3 "), Some(0x8));
            // Empty entries, reversed ranges and CPU ids past the u128 width
            // are rejected instead of silently widening the mask.
            assert_eq!(parse_cpulist(""), None);
            assert_eq!(parse_cpulist("1,,2"), None);
            assert_eq!(parse_cpulist("5-3"), None);
            assert_eq!(parse_cpulist("0,128"), None);
            assert_eq!(parse_cpulist("0-127"), Some(u128::MAX));
            assert_eq!(parse_cpulist("x"), None);
            assert_eq!(parse_cpulist("1-"), None);

            assert!(valid_qdisc_handle("5a5a:"));
            assert!(valid_qdisc_handle("0:"));
            assert!(valid_qdisc_handle("ffff:"));
            // Leading zeros, missing colon, too many digits and stray
            // characters are all rejected so a journal cannot smuggle argv.
            assert!(!valid_qdisc_handle("05a5:"));
            assert!(!valid_qdisc_handle("5a5a"));
            assert!(!valid_qdisc_handle(":"));
            assert!(!valid_qdisc_handle("12345:"));
            assert!(!valid_qdisc_handle("5A5A:"));
            assert!(!valid_qdisc_handle("5a5a:0"));
            assert!(!valid_qdisc_handle("-1:"));
        }

        #[test]
        fn restore_args_reproduce_the_snapshot_exactly() {
            let fq = QdiscSnapshot::Fq {
                handle: "1234:".to_string(),
                params: Box::new(FqParams::kernel_default(1500)),
            };
            assert_eq!(fq.kind(), "fq");
            assert_eq!(fq.handle(), "1234:");
            let argv = fq.restore_args("enp9s0");
            assert_eq!(argv[0], "qdisc");
            assert_eq!(argv[1], "replace");
            assert_eq!(argv[5], "handle");
            assert_eq!(argv[6], "1234:");
            assert!(argv.contains(&"fq".to_string()));
            // Kernel defaults carry bit-valued rates and ns/us units.
            assert!(argv.contains(&"limit".to_string()) && argv.contains(&"10000".to_string()));
            assert!(argv.contains(&"low_rate_threshold".to_string()));
            assert!(argv.contains(&"550000bit".to_string()));
            assert!(argv.contains(&"horizon_drop".to_string()));
            assert!(argv.contains(&"pacing".to_string()));
            assert!(!argv.iter().any(|arg| arg == "maxrate"));
            assert!(!argv.iter().any(|arg| arg == "ce_threshold"));

            // Handle 0: is the kernel default and may only be restored by
            // deleting the root qdisc.
            let noqueue = QdiscSnapshot::Noqueue {
                handle: "0:".to_string(),
            };
            assert_eq!(noqueue.kind(), "noqueue");
            assert_eq!(
                noqueue.restore_args("enp9s0"),
                args(&["qdisc", "del", "dev", "enp9s0", "root"])
            );
            assert!(noqueue.is_restorable(None, None));
            assert_eq!(
                QdiscSnapshot::PfifoFast {
                    handle: "0:".to_string()
                }
                .restore_args("eth0"),
                args(&["qdisc", "del", "dev", "eth0", "root"])
            );

            // A non-default handle is always exactly restorable.
            assert!(fq.is_restorable(None, None));
            // Kernel-default fq is restorable only when the live values and MTU
            // still match; a different default qdisc or MTU is foreign.
            let default_fq = QdiscSnapshot::Fq {
                handle: "0:".to_string(),
                params: Box::new(FqParams::kernel_default(1500)),
            };
            assert!(default_fq.is_restorable(Some("fq"), Some(1500)));
            assert!(!default_fq.is_restorable(Some("fq"), Some(9000)));
            assert!(!default_fq.is_restorable(Some("pfifo_fast"), Some(1500)));
            assert!(!default_fq.is_restorable(None, Some(1500)));
            assert!(!default_fq.is_restorable(Some("fq"), Some(0)));
            assert!(QdiscSnapshot::PfifoFast {
                handle: "0:".to_string()
            }
            .is_restorable(Some("pfifo_fast"), None));
        }

        #[test]
        fn fq_params_roundtrip_and_reject_out_of_range_values() {
            let params = FqParams::kernel_default(1500);
            assert!(params.is_valid());
            assert_eq!(FqParams::decode(&params.encode()).as_ref(), Some(&params));

            // Optional fields survive the roundtrip and print as "none" when
            // absent.
            let mut custom = params.clone();
            custom.maxrate_bytes_per_sec = Some(12_500_001);
            custom.ce_threshold_us = Some(4_001);
            custom.pacing = false;
            custom.horizon_drop = false;
            assert!(custom.is_valid());
            let encoded = custom.encode();
            assert!(encoded.contains("maxrate=12500001"));
            assert!(encoded.contains("horizon_mode=cap"));
            assert_eq!(FqParams::decode(&encoded).as_ref(), Some(&custom));

            // Every bound that matters is enforced on decode, not just on the
            // wire, so a hand-edited journal cannot push wild values to tc.
            assert_eq!(FqParams::decode("limit=0"), None);
            let mut too_many = params.encode();
            too_many = too_many.replacen("buckets=1024", "buckets=1000", 1);
            assert_eq!(FqParams::decode(&too_many), None);
            let bad_mask = params
                .encode()
                .replacen("orphan_mask=1023", "orphan_mask=1024", 1);
            assert_eq!(FqParams::decode(&bad_mask), None);
            let bad_priomap = params.encode().replacen(
                "priomap=1.2.2.2.1.2.0.0.1.1.1.1.1.1.1.1",
                "priomap=3.2.2.2.1.2.0.0.1.1.1.1.1.1.1.1",
                1,
            );
            assert_eq!(FqParams::decode(&bad_priomap), None);
            let short_priomap = params.encode().replacen(
                "priomap=1.2.2.2.1.2.0.0.1.1.1.1.1.1.1.1",
                "priomap=1.2.2",
                1,
            );
            assert_eq!(FqParams::decode(&short_priomap), None);
            let offload = params
                .encode()
                .replacen("offload_horizon=0", "offload_horizon=123", 1);
            assert_eq!(FqParams::decode(&offload), None);
            let bad_mode = params
                .encode()
                .replacen("horizon_mode=drop", "horizon_mode=other", 1);
            assert_eq!(FqParams::decode(&bad_mode), None);
            let bad_pacing = params.encode().replacen("pacing=1", "pacing=2", 1);
            assert_eq!(FqParams::decode(&bad_pacing), None);
        }

        #[test]
        fn progress_consistency_matches_each_journal_phase() {
            let desired = sample_desired();
            let before = sample_applied_state().before;

            let mut prepared = MechanismProgress::pending_for(&desired, &before);
            assert!(prepared.is_consistent_with(&desired, &before, "prepared"));
            assert!(!prepared.is_consistent_with(&desired, &before, "applied"));
            assert!(!prepared.is_consistent_with(&desired, &before, "unknown_phase"));

            prepared.mark_owned(MechanismState::Applied);
            assert!(prepared.is_consistent_with(&desired, &before, "applied"));
            assert!(prepared.is_consistent_with(&desired, &before, "applying"));
            assert!(prepared.is_consistent_with(&desired, &before, "recovering"));
            assert!(!prepared.is_consistent_with(&desired, &before, "rolled_back"));

            // Wi-Fi was not owned here, so it must stay Skipped in every phase
            // and any claim of ownership is rejected.
            assert_eq!(prepared.wifi, MechanismState::Skipped);
            let mut lying = prepared;
            lying.wifi = MechanismState::Applied;
            assert!(!lying.is_consistent_with(&desired, &before, "applied"));
            let mut rps_dropped = prepared;
            rps_dropped.rps = MechanismState::Skipped;
            assert!(!rps_dropped.is_consistent_with(&desired, &before, "applied"));

            let mut rolled_back = prepared;
            rolled_back.mark_owned(MechanismState::Restored);
            assert!(rolled_back.is_consistent_with(&desired, &before, "rolled_back"));
            assert!(!rolled_back.any_degraded());
            rolled_back.qdisc = MechanismState::Degraded;
            assert!(rolled_back.any_degraded());
        }

        #[test]
        fn mechanism_state_labels_roundtrip_and_touched_classes() {
            for state in [
                MechanismState::Pending,
                MechanismState::Applying,
                MechanismState::Applied,
                MechanismState::RollingBack,
                MechanismState::Restored,
                MechanismState::Degraded,
                MechanismState::Skipped,
            ] {
                assert_eq!(MechanismState::parse(state.as_str()), Some(state));
            }
            assert_eq!(MechanismState::parse("unknown"), None);
            assert_eq!(MechanismState::parse(""), None);

            // Touched means "the helper may already have mutated this object", so
            // restore must probe it. Pending, Restored and Skipped must not be.
            for state in [
                MechanismState::Applying,
                MechanismState::Applied,
                MechanismState::RollingBack,
                MechanismState::Degraded,
            ] {
                assert!(state.touched(), "{} must be touched", state.as_str());
            }
            for state in [
                MechanismState::Pending,
                MechanismState::Restored,
                MechanismState::Skipped,
            ] {
                assert!(!state.touched(), "{} must not be touched", state.as_str());
            }
        }

        #[test]
        fn ownership_and_pending_progress_follow_the_actual_mechanisms() {
            let mut desired = sample_desired();
            // sample_desired() steers RPS, so start from a state that owns
            // nothing and turn each mechanism on one at a time.
            desired.rps_mask = 0;
            desired.wifi_latency = false;
            let mut before = BeforeState::default();
            assert!(!MechanismProgress::owned(Mechanism::Nft, &desired, &before));
            assert!(!MechanismProgress::owned(
                Mechanism::Qdisc,
                &desired,
                &before
            ));
            assert!(!MechanismProgress::owned(Mechanism::Rps, &desired, &before));
            assert!(!MechanismProgress::owned(
                Mechanism::Wifi,
                &desired,
                &before
            ));
            assert!(!MechanismProgress::owned(
                Mechanism::Ingress,
                &desired,
                &before
            ));

            // Wi-Fi is only owned when we actually turned power save off; a
            // desired flag alone must never claim we changed the radio.
            desired.wifi_latency = true;
            before.wifi_before = None;
            assert!(!MechanismProgress::owned(
                Mechanism::Wifi,
                &desired,
                &before
            ));
            before.wifi_before = Some(false);
            assert!(!MechanismProgress::owned(
                Mechanism::Wifi,
                &desired,
                &before
            ));
            before.wifi_before = Some(true);
            assert!(MechanismProgress::owned(Mechanism::Wifi, &desired, &before));

            // RPS follows the mask, not a bare steering flag.
            assert!(!MechanismProgress::owned(Mechanism::Rps, &desired, &before));
            desired.rps_mask = 0xf0;
            assert!(MechanismProgress::owned(Mechanism::Rps, &desired, &before));
            desired.rps_mask = 0;

            before.nft_owned = true;
            before.qdisc = Some(sample_qdisc_snapshot());
            before.ingress_owned = true;
            assert!(MechanismProgress::owned(Mechanism::Nft, &desired, &before));
            assert!(MechanismProgress::owned(
                Mechanism::Qdisc,
                &desired,
                &before
            ));
            assert!(MechanismProgress::owned(
                Mechanism::Ingress,
                &desired,
                &before
            ));

            // pending_for mirrors ownership exactly: owned → Pending,
            // unowned → Skipped, so restore never probes an untouched object.
            let progress = MechanismProgress::pending_for(&desired, &before);
            assert_eq!(progress.nft, MechanismState::Pending);
            assert_eq!(progress.qdisc, MechanismState::Pending);
            assert_eq!(progress.rps, MechanismState::Skipped);
            assert_eq!(progress.wifi, MechanismState::Pending);
            assert_eq!(progress.ingress, MechanismState::Pending);

            // for_phase only promotes owned entries and keeps those we never
            // touched at Skipped.
            let applied = MechanismProgress::for_phase(&desired, &before, "applied");
            assert_eq!(applied.rps, MechanismState::Skipped);
            assert_eq!(applied.nft, MechanismState::Applied);
            let restored = MechanismProgress::for_phase(&desired, &before, "rolled_back");
            assert_eq!(restored.nft, MechanismState::Restored);
            assert_eq!(restored.rps, MechanismState::Skipped);
            let prepared = MechanismProgress::for_phase(&desired, &before, "prepared");
            assert_eq!(prepared.nft, MechanismState::Pending);
            // Legacy journals infer the same shape from the phase.
            let legacy = MechanismProgress::legacy_for(&desired, &before, "degraded");
            assert_eq!(legacy.nft, MechanismState::Applied);
            assert_eq!(legacy.rps, MechanismState::Skipped);
        }

        #[test]
        fn entries_expose_every_mechanism_in_a_stable_order() {
            let mut progress =
                MechanismProgress::pending_for(&sample_desired(), &BeforeState::default());
            let order: Vec<Mechanism> = progress.entries().iter().map(|(m, _)| *m).collect();
            assert_eq!(
                order,
                vec![
                    Mechanism::Nft,
                    Mechanism::Qdisc,
                    Mechanism::Rps,
                    Mechanism::Wifi,
                    Mechanism::Ingress,
                ]
            );
            for (mechanism, _) in progress.entries() {
                progress.set(mechanism, MechanismState::Applied);
            }
            assert!(progress
                .entries()
                .iter()
                .all(|(_, state)| *state == MechanismState::Applied));
            assert!(!progress.any_degraded());
            progress.set(Mechanism::Ingress, MechanismState::Degraded);
            assert!(progress.any_degraded());
            // mark_owned leaves Skipped entries alone even when it sweeps the rest.
            let mut unowned = sample_desired();
            unowned.rps_mask = 0;
            let mut with_skips =
                MechanismProgress::for_phase(&unowned, &BeforeState::default(), "prepared");
            with_skips.mark_owned(MechanismState::Restored);
            assert!(with_skips
                .entries()
                .iter()
                .all(|(_, state)| *state == MechanismState::Skipped));
        }

        #[test]
        fn qdisc_snapshot_parser_rejects_every_unrestorable_shape() {
            // pfifo_fast with the multiqueue optimisation is not the shape the
            // kernel default prints, so we refuse to guess how to rebuild it.
            let multiqueue = r#"[{"kind":"pfifo_fast","handle":"2345:","root":true,"refcnt":2,"options":{"bands":3,"priomap":[1,2,2,2,1,2,0,0,1,1,1,1,1,1,1,1],"multiqueue":true}}]"#;
            assert_eq!(
                parse_qdisc_snapshot(multiqueue),
                Err(QdiscSnapshotError::Unsupported)
            );
            // noqueue carries no options at all; anything else is a foreign shape.
            let noqueue =
                r#"[{"kind":"noqueue","handle":"0:","root":true,"refcnt":2,"options":{}}]"#;
            let parsed = parse_qdisc_snapshot(noqueue).unwrap();
            assert_eq!(parsed.kind(), "noqueue");
            assert_eq!(parsed.handle(), "0:");
            assert_eq!(
                parse_qdisc_snapshot(&noqueue.replace("\"options\":{}", "\"options\":{\"x\":1}")),
                Err(QdiscSnapshotError::Unsupported)
            );
            // Unknown kinds, two roots, no root, a non-string kind, a zero
            // refcnt and a non-object options block are all parse failures.
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":"fq_codel","handle":"1:","root":true,"refcnt":2,"options":{}}]"#
                ),
                Err(QdiscSnapshotError::Unsupported)
            );
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":"noqueue","handle":"0:","root":true,"refcnt":2,"options":{}},{"kind":"noqueue","handle":"1:","root":true,"refcnt":2,"options":{}}]"#
                ),
                Err(QdiscSnapshotError::Parse)
            );
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":"noqueue","handle":"0:","root":false,"refcnt":2,"options":{}}]"#
                ),
                Err(QdiscSnapshotError::Parse)
            );
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":7,"handle":"0:","root":true,"refcnt":2,"options":{}}]"#
                ),
                Err(QdiscSnapshotError::Parse)
            );
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":"noqueue","handle":"0:","root":true,"refcnt":0,"options":{}}]"#
                ),
                Err(QdiscSnapshotError::Parse)
            );
            // A missing mandatory key (`refcnt`) is a shape we do not
            // recognise, so it is Unsupported rather than a broken document.
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":"noqueue","handle":"0:","root":true,"options":{}}]"#
                ),
                Err(QdiscSnapshotError::Unsupported)
            );
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":"noqueue","handle":"0:","root":true,"refcnt":2,"options":[]}]"#
                ),
                Err(QdiscSnapshotError::Parse)
            );
            // A shape we can only partly describe must not be silently downgraded.
            assert_eq!(
                parse_qdisc_snapshot(
                    r#"[{"kind":"fq","handle":"1:","root":true,"refcnt":2,"options":{"limit":100}}]"#
                ),
                Err(QdiscSnapshotError::Unsupported)
            );
        }

        #[test]
        fn qdisc_restore_args_rebuild_each_kind_and_omit_unset_options() {
            let noqueue = QdiscSnapshot::Noqueue {
                handle: "8006:".to_string(),
            };
            assert_eq!(noqueue.kind(), "noqueue");
            assert_eq!(noqueue.handle(), "8006:");
            assert_eq!(
                noqueue.restore_args("enp9s0"),
                args(&["qdisc", "replace", "dev", "enp9s0", "root", "handle", "8006:", "noqueue"])
            );
            assert!(noqueue.is_restorable(None, None));

            let pfifo = QdiscSnapshot::PfifoFast {
                handle: "2345:".to_string(),
            };
            assert_eq!(pfifo.kind(), "pfifo_fast");
            // pfifo_fast refuses option parsing on the tc command line, so the
            // restore must not append a priomap it cannot accept.
            assert_eq!(
                pfifo.restore_args("enp9s0"),
                args(&[
                    "qdisc",
                    "replace",
                    "dev",
                    "enp9s0",
                    "root",
                    "handle",
                    "2345:",
                    "pfifo_fast"
                ])
            );

            let bare_fq = QdiscSnapshot::Fq {
                handle: "1234:".to_string(),
                params: Box::new(FqParams::kernel_default(1500)),
            };
            assert_eq!(bare_fq.kind(), "fq");
            let argv = bare_fq.restore_args("enp9s0");
            assert!(!argv.iter().any(|arg| arg == "maxrate"));
            assert!(!argv.iter().any(|arg| arg == "ce_threshold"));
            assert!(argv
                .windows(2)
                .any(|pair| pair[0] == "pacing" || pair[0] == "nopacing"));
            assert!(!argv.iter().any(|arg| arg == "orbhans_mask"));
            assert!(argv
                .windows(2)
                .any(|pair| pair[0] == "orphan_mask" && pair[1] == "1023"));
            // Handle 0: with the wrong default qdisc is not restorable at all.
            let kernel_default_zero = QdiscSnapshot::Fq {
                handle: "0:".to_string(),
                params: Box::new(FqParams::kernel_default(1500)),
            };
            assert!(!kernel_default_zero.is_restorable(None, Some(1500)));
            assert!(!kernel_default_zero.is_restorable(Some("fq"), None));
        }

        #[test]
        fn pipe_state_drains_to_eof_and_flags_overflow() {
            // No descriptor means nothing to do, and it must stay a no-op.
            let mut idle = PipeState::new(None);
            let mut error = None;
            idle.drain(&mut error);
            assert!(error.is_none());
            assert!(idle.data.is_empty());

            let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
            let fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(reader.into_raw_fd()) };
            set_fd_nonblocking(fd.as_raw_fd()).unwrap();
            let mut state = PipeState::new(Some(fd));
            (&writer).write_all(b"hello").unwrap();
            state.drain(&mut error);
            assert_eq!(state.data, b"hello");
            assert!(!state.overflow);
            // Once the peer closes the descriptor is released exactly once.
            // EOF on a Unix socket is an asynchronous kernel transition, so poll
            // for it instead of asserting on a single non-blocking read.
            drop(writer);
            let deadline = Instant::now() + Duration::from_secs(2);
            while state.fd.is_some() && Instant::now() < deadline {
                state.drain(&mut error);
                if state.fd.is_some() {
                    thread::sleep(Duration::from_millis(1));
                }
            }
            assert!(state.fd.is_none(), "peer close must release the descriptor");
            assert!(error.is_none());
            assert_eq!(state.data, b"hello");

            // A buffer already at the cap must report overflow instead of
            // growing without bound.
            let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
            let fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(reader.into_raw_fd()) };
            set_fd_nonblocking(fd.as_raw_fd()).unwrap();
            let mut full = PipeState {
                fd: Some(fd),
                data: vec![b'x'; MAX_COMMAND_OUTPUT_BYTES],
                overflow: false,
            };
            (&writer).write_all(b"more").unwrap();
            full.drain(&mut error);
            assert_eq!(full.data.len(), MAX_COMMAND_OUTPUT_BYTES);
            assert!(full.overflow);
        }

        #[test]
        fn key_id_and_stamp_track_the_state_we_actually_hold() {
            assert_eq!(fresh_helper().held_key_id(), "");
            let held = held_helper();
            let expected = sample_desired().key_id();
            assert_eq!(held.held_key_id(), expected);
            // Whatever the response already said, stamping replaces only the
            // key id so the client learns what we hold, not what it asked for.
            let stamped = held.stamp(NetGuardResponse::err(EIO, true, true, "boom"));
            assert_eq!(stamped.key_id, expected);
            assert_eq!(stamped.errno, EIO);
            assert!(stamped.degraded);
            assert_eq!(stamped.message, "boom");
            assert_eq!(
                fresh_helper()
                    .stamp(NetGuardResponse::ok(true, false, "x"))
                    .key_id,
                ""
            );
        }

        #[test]
        fn heartbeat_timeout_skips_fresh_states_and_recent_retries() {
            // Nothing held: the watchdog must not invent a restore attempt.
            let mut empty = fresh_helper();
            empty.check_heartbeat_timeout();
            assert!(empty.state.is_none());
            assert!(empty.last_restore_attempt.is_none());

            // A freshly heartbeated state is not expired.
            let mut fresh = held_helper();
            fresh.check_heartbeat_timeout();
            assert!(fresh.state.is_some());
            assert!(fresh.last_restore_attempt.is_none());

            // An expired state whose last restore attempt is recent is left
            // alone: restore is rate limited instead of hammering the kernel.
            let mut retried = held_helper();
            if let Some(state) = retried.state.as_mut() {
                state.last_seen = Instant::now() - HEARTBEAT_TIMEOUT - Duration::from_secs(1);
            }
            retried.last_restore_attempt = Some(Instant::now());
            retried.check_heartbeat_timeout();
            assert!(retried.state.is_some());
        }

        #[test]
        fn journal_decoder_rejects_duplicates_whitespace_and_trailing_data() {
            let state = sample_applied_state();
            let good = encode_journal(&state, "applied", "boot-test");
            assert!(decode_journal(&good).is_some());
            // The same key twice is ambiguous, not last-one-wins.
            assert_eq!(
                decode_journal(&good.replace("phase applied", "phase applied\nphase applied")),
                None
            );
            // A value carrying whitespace cannot be represented on one line.
            assert_eq!(
                decode_journal(&good.replace("owner 1000", "owner 10 00")),
                None
            );
            // Anything after `end` must be empty.
            assert_eq!(decode_journal(&(good.clone() + "leftover\n")), None);
            // Without `end` the record is incomplete.
            assert_eq!(decode_journal(&good.replace("\nend\n", "\n")), None);
            // Unknown keys are refused instead of ignored.
            assert_eq!(
                decode_journal(&good.replace("\nend\n", "\nmystery 1\nend\n")),
                None
            );
            assert_eq!(
                decode_journal(
                    &good.replace("interface enp9s0", "interface enp9s0\ninterface wlp8s0")
                ),
                None
            );
            // A partial progress set is neither complete nor legacy.
            assert_eq!(
                decode_journal(&format!(
                    "{}\n",
                    good.lines()
                        .filter(|line| !line.starts_with("progress_qdisc "))
                        .collect::<Vec<_>>()
                        .join("\n")
                )),
                None
            );
            // A journal that claims to have steered IRQ affinity stays
            // incompatible rather than being silently ignored.
            assert_eq!(
                decode_journal(&good.replace("\nend\n", "\nirq_mask ff\nend\n")),
                None
            );
        }

        #[test]
        fn sysfs_probes_stay_honest_about_absent_devices() {
            assert_eq!(parse_power_save("Power save: on"), Some(true));
            assert_eq!(parse_power_save("Power save: off"), Some(false));
            assert_eq!(parse_power_save("Power save: disabled"), None);
            assert_eq!(parse_power_save(""), None);

            // A loopback interface is neither wireless nor physical, it has no
            // link speed and no RPS knob we could attribute to a real NIC.
            assert!(!is_wireless("lo"));
            assert!(!is_physical_interface("lo"));
            assert_eq!(link_speed_mbps("syszen-no-such-if"), None);
            assert_eq!(rx_queue_count("syszen-no-such-if"), 0);
            assert_eq!(
                rps_path("enp9s0"),
                PathBuf::from("/sys/class/net/enp9s0/queues/rx-0/rps_cpus")
            );
            assert_eq!(
                interface_root("enp9s0"),
                PathBuf::from("/sys/class/net/enp9s0")
            );
            // Probing an interface that does not exist can never claim the
            // ingress objects are ours.
            assert_eq!(ingress_probe("syszen-no-such-if"), ObjectProbe::Unknown);
            // Our IFB device is absent on a clean host, so its probe is Absent
            // rather than Foreign (which would block fail-closed) or Unknown.
            assert_eq!(ifb_probe(), ObjectProbe::Absent);
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux_impl::entry()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("syszen-net-helper is only supported on Linux; Network Guard is Linux-only");
    std::process::ExitCode::FAILURE
}
