use crate::sys::{seqpacket_connect, seqpacket_recv_fd, seqpacket_send_fd};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

/// Passive network state collected from `/proc` and `/sys`.
///
/// This structure is deliberately counter-based: rates and deltas are
/// derived by the policy/CLI from two samples, so a single snapshot never
/// invents a rate it did not measure.
#[derive(Debug, Clone, Default)]
pub struct NetInfo {
    pub present: bool,
    pub interface: String,
    pub ifindex: u32,
    pub driver: String,
    pub operstate: String,
    pub carrier: bool,
    pub speed_mbps: u64,
    pub mtu: u64,
    pub duplex: String,
    pub wireless: bool,
    pub gateway: String,
    pub dns_servers: Vec<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub carrier_changes: u64,
    pub rx_queues: u32,
    pub tx_queues: u32,
    pub rps_cpus: String,
    pub xps_cpus: String,
    pub irq: u32,
    pub irq_affinity: String,
    pub softnet_processed: u64,
    pub softnet_dropped: u64,
    pub softnet_time_squeezed: u64,
    pub tcp_out_segs: u64,
    pub tcp_retrans_segs: u64,
    pub tcp_timeouts: u64,
    pub tcp_lost_retransmit: u64,
    pub udp_in_errors: u64,
    pub udp_rcvbuf_errors: u64,
    pub congestion_control: String,
    pub default_qdisc: String,
    pub ecn: Option<i32>,
}

impl NetInfo {
    /// Stable, low-cardinality diagnosis codes for doctor/why/UI.
    pub fn diagnoses(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.present {
            out.push("no_default_interface");
            return out;
        }
        if !self.carrier {
            out.push("link_down");
        }
        if self.rx_errors > 0 || self.tx_errors > 0 {
            out.push("interface_errors");
        }
        if self.rx_dropped > 0 || self.tx_dropped > 0 {
            out.push("interface_drops");
        }
        if self.rx_queues == 1
            && !self.rps_cpus.is_empty()
            && self.rps_cpus.chars().all(|c| c == '0' || c == ',')
        {
            out.push("single_rx_queue_without_rps");
        }
        if self.dns_servers.is_empty() {
            out.push("no_dns_servers");
        }
        if self.ecn == Some(0) {
            out.push("ecn_disabled");
        }
        if !self.default_qdisc.is_empty()
            && !matches!(self.default_qdisc.as_str(), "fq" | "fq_codel" | "cake")
        {
            out.push("default_qdisc_not_aqm");
        }
        if self.udp_in_errors > 0 || self.udp_rcvbuf_errors > 0 {
            out.push("udp_receive_errors");
        }
        out
    }

    pub fn tcp_retrans_ratio(&self) -> f64 {
        if self.tcp_out_segs == 0 {
            0.0
        } else {
            self.tcp_retrans_segs as f64 / self.tcp_out_segs as f64
        }
    }
}

fn read_trim(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_u64(path: impl AsRef<Path>) -> Option<u64> {
    read_trim(path)?.parse().ok()
}

pub fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn parse_hex_ipv4(raw: &str) -> Option<String> {
    let value = u32::from_str_radix(raw, 16).ok()?;
    let b = value.to_be_bytes();
    Some(format!("{}.{}.{}.{}", b[3], b[2], b[1], b[0]))
}

/// Parse `/proc/net/route` and return `(interface, gateway, metric)` for
/// the lowest-metric IPv4 default route.
pub fn parse_default_route(text: &str) -> Option<(String, String, u32)> {
    let mut best: Option<(String, String, u32)> = None;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || !valid_interface_name(fields[0]) {
            continue;
        }
        if fields[1] != "00000000" {
            continue;
        }
        // A host route also has destination 0.0.0.0; only a zero netmask
        // makes it the default route.
        if fields[7] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(fields[3], 16).unwrap_or(0);
        if flags & 0x1 == 0 {
            continue;
        }
        let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
        let gateway = parse_hex_ipv4(fields[2]).unwrap_or_default();
        let candidate = (fields[0].to_string(), gateway, metric);
        if best
            .as_ref()
            .is_none_or(|(_, _, best_metric)| metric < *best_metric)
        {
            best = Some(candidate);
        }
    }
    best
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetDevCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_dropped: u64,
}

pub fn parse_net_dev(text: &str, interface: &str) -> Option<NetDevCounters> {
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != interface {
            continue;
        }
        let values: Vec<u64> = rest
            .split_whitespace()
            .map(|v| v.parse::<u64>().unwrap_or(0))
            .collect();
        if values.len() < 16 {
            return None;
        }
        return Some(NetDevCounters {
            rx_bytes: values[0],
            rx_packets: values[1],
            rx_errors: values[2],
            rx_dropped: values[3],
            tx_bytes: values[8],
            tx_packets: values[9],
            tx_errors: values[10],
            tx_dropped: values[11],
        });
    }
    None
}

/// Merge the counters syszen needs from `/proc/net/snmp` and
/// `/proc/net/netstat`. Unknown sections and malformed rows are ignored.
// Kernel SNMP counters are unsigned 64-bit, but a small number of columns
// (for example MaxConn) are signed and may legitimately be -1. Parse as u64
// first so values above i64::MAX survive, then fall back to a signed parse
// and clamp negatives to zero.
fn parse_snmp_counter(value: &str) -> Option<u64> {
    if let Ok(n) = value.parse::<u64>() {
        return Some(n);
    }
    value
        .parse::<i64>()
        .ok()
        .map(|n| u64::try_from(n).unwrap_or(0))
}

pub fn parse_protocol_counters(text: &str, info: &mut NetInfo) {
    let mut pending: Option<(String, Vec<String>)> = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(raw_section) = parts.next() else {
            continue;
        };
        let Some(section) = raw_section.strip_suffix(':') else {
            continue;
        };
        let values: Vec<&str> = parts.collect();
        if values.is_empty() {
            continue;
        }
        if values.iter().all(|v| parse_snmp_counter(v).is_some()) {
            if let Some((header_section, keys)) = pending.take() {
                if header_section == section {
                    for (key, value) in keys.iter().zip(values.iter()) {
                        let Some(n) = parse_snmp_counter(value) else {
                            continue;
                        };
                        match (section, key.as_str()) {
                            ("Tcp", "OutSegs") => info.tcp_out_segs = n,
                            ("Tcp", "RetransSegs") => info.tcp_retrans_segs = n,
                            ("TcpExt", "TCPTimeouts") => info.tcp_timeouts = n,
                            ("TcpExt", "TCPLostRetransmit") => info.tcp_lost_retransmit = n,
                            ("Udp", "InErrors") => info.udp_in_errors = n,
                            ("Udp", "RcvbufErrors") => info.udp_rcvbuf_errors = n,
                            _ => {}
                        }
                    }
                }
            }
        } else if matches!(section, "Tcp" | "TcpExt" | "Udp") {
            pending = Some((
                section.to_string(),
                values.iter().map(|v| (*v).to_string()).collect(),
            ));
        }
    }
}

/// `/proc/net/softnet_stat` columns are hexadecimal. Returns summed
/// `(processed, dropped, time_squeezed)` across CPUs.
pub fn parse_softnet_stat(text: &str) -> (u64, u64, u64) {
    let mut processed = 0u64;
    let mut dropped = 0u64;
    let mut squeezed = 0u64;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let mut next = || {
            fields
                .next()
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .unwrap_or(0)
        };
        processed = processed.saturating_add(next());
        dropped = dropped.saturating_add(next());
        squeezed = squeezed.saturating_add(next());
    }
    (processed, dropped, squeezed)
}

pub fn parse_resolv_conf(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(server) = parts.next() else {
            continue;
        };
        if server.len() <= 45
            && server
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '%'))
            && !out.iter().any(|existing| existing == server)
        {
            out.push(server.to_string());
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

pub fn percentile_f64(samples: &[f64], percentile: f64) -> Option<f64> {
    let mut values: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite()).collect();
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = percentile.clamp(0.0, 100.0);
    let rank = ((pct / 100.0) * values.len() as f64).ceil() as usize;
    Some(values[rank.saturating_sub(1).min(values.len() - 1)])
}

fn choose_interface(preferred: Option<&str>) -> Option<String> {
    if let Some(name) = preferred {
        if valid_interface_name(name) && Path::new("/sys/class/net").join(name).exists() {
            return Some(name.to_string());
        }
    }
    let mut names = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name != "lo" && valid_interface_name(name) {
                    names.push(name.to_string());
                }
            }
        }
    }
    names.sort();
    let first_up = names
        .iter()
        .find(|name| {
            read_trim(Path::new("/sys/class/net").join(name).join("operstate")).as_deref()
                == Some("up")
        })
        .cloned();
    first_up.or_else(|| names.into_iter().next())
}

fn count_queues(base: &Path, prefix: &str) -> u32 {
    let Ok(entries) = fs::read_dir(base.join("queues")) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(prefix))
        })
        .count()
        .min(u32::MAX as usize) as u32
}

fn find_irq(interface: &str, _driver: &str) -> u32 {
    // Passive diagnostics only: never guess an IRQ from the driver name,
    // because two NICs can share one driver. A single MSI IRQ from this
    // device's own sysfs directory is exact; multiple queues have no
    // single IRQ to report.
    let msi_dir = Path::new("/sys/class/net")
        .join(interface)
        .join("device/msi_irqs");
    if let Ok(entries) = fs::read_dir(&msi_dir) {
        let mut irqs: Vec<u32> = entries
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
            })
            .collect();
        irqs.sort_unstable();
        irqs.dedup();
        if irqs.len() == 1 {
            return irqs[0];
        }
        if !irqs.is_empty() {
            return 0;
        }
    }
    let Ok(text) = fs::read_to_string("/proc/interrupts") else {
        return 0;
    };
    for line in text.lines() {
        let Some((raw_irq, rest)) = line.split_once(':') else {
            continue;
        };
        let Ok(irq) = raw_irq.trim().parse::<u32>() else {
            continue;
        };
        let named_for_interface = rest.split_whitespace().any(|token| {
            token == interface
                || token
                    .strip_prefix(interface)
                    .is_some_and(|suffix| suffix.starts_with('-') || suffix.starts_with(':'))
        });
        if named_for_interface {
            return irq;
        }
    }
    0
}

/// Collect passive network state. Missing files and absent interfaces
/// produce an honest empty/unavailable snapshot, never guessed values.
pub fn collect_net_into(info: &mut NetInfo) {
    *info = NetInfo::default();
    let route = fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|text| parse_default_route(&text));
    let Some(interface) = choose_interface(route.as_ref().map(|r| r.0.as_str())) else {
        return;
    };
    if let Some((route_interface, gateway, _)) = route {
        if route_interface == interface {
            info.gateway = gateway;
        }
    }
    info.present = true;
    info.interface = interface;
    let base = Path::new("/sys/class/net").join(&info.interface);
    info.ifindex = read_u64(base.join("ifindex"))
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    info.operstate = read_trim(base.join("operstate")).unwrap_or_default();
    info.carrier = read_u64(base.join("carrier")).unwrap_or(0) == 1;
    info.speed_mbps = read_u64(base.join("speed")).unwrap_or(0);
    info.mtu = read_u64(base.join("mtu")).unwrap_or(0);
    info.duplex = read_trim(base.join("duplex")).unwrap_or_default();
    info.wireless = base.join("wireless").exists() || base.join("phy80211").exists();
    info.driver = fs::read_link(base.join("device/driver"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    let stat = |name: &str| read_u64(base.join("statistics").join(name)).unwrap_or(0);
    info.rx_bytes = stat("rx_bytes");
    info.tx_bytes = stat("tx_bytes");
    info.rx_packets = stat("rx_packets");
    info.tx_packets = stat("tx_packets");
    info.rx_errors = stat("rx_errors");
    info.tx_errors = stat("tx_errors");
    info.rx_dropped = stat("rx_dropped");
    info.tx_dropped = stat("tx_dropped");
    info.carrier_changes = stat("carrier_changes");
    info.rx_queues = count_queues(&base, "rx-");
    info.tx_queues = count_queues(&base, "tx-");
    info.rps_cpus = read_trim(base.join("queues/rx-0/rps_cpus")).unwrap_or_default();
    info.xps_cpus = read_trim(base.join("queues/tx-0/xps_cpus")).unwrap_or_default();
    info.irq = find_irq(&info.interface, &info.driver);
    if info.irq != 0 {
        info.irq_affinity =
            read_trim(format!("/proc/irq/{}/smp_affinity_list", info.irq)).unwrap_or_default();
    }
    if let Ok(text) = fs::read_to_string("/proc/net/dev") {
        if let Some(counters) = parse_net_dev(&text, &info.interface) {
            info.rx_bytes = counters.rx_bytes;
            info.tx_bytes = counters.tx_bytes;
            info.rx_packets = counters.rx_packets;
            info.tx_packets = counters.tx_packets;
            info.rx_errors = counters.rx_errors;
            info.tx_errors = counters.tx_errors;
            info.rx_dropped = counters.rx_dropped;
            info.tx_dropped = counters.tx_dropped;
        }
    }
    if let Ok(text) = fs::read_to_string("/proc/net/snmp") {
        parse_protocol_counters(&text, info);
    }
    if let Ok(text) = fs::read_to_string("/proc/net/netstat") {
        parse_protocol_counters(&text, info);
    }
    if let Ok(text) = fs::read_to_string("/proc/net/softnet_stat") {
        let (processed, dropped, squeezed) = parse_softnet_stat(&text);
        info.softnet_processed = processed;
        info.softnet_dropped = dropped;
        info.softnet_time_squeezed = squeezed;
    }
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        info.dns_servers = parse_resolv_conf(&text);
    }
    info.congestion_control =
        read_trim("/proc/sys/net/ipv4/tcp_congestion_control").unwrap_or_default();
    info.default_qdisc = read_trim("/proc/sys/net/core/default_qdisc").unwrap_or_default();
    info.ecn = read_trim("/proc/sys/net/ipv4/tcp_ecn").and_then(|value| value.parse::<i32>().ok());
}

pub const NET_HELPER_SOCKET_PATH: &str = "/run/syszen-net-helper.sock";
pub const NET_PROTO_VERSION: u32 = 2;
pub const NET_MAX_REQUEST_BYTES: usize = 8192;
pub const NET_MAX_SCOPES: usize = 32;

/// Wall-clock budget for one apply/restore handled by the net helper.
///
/// A single apply/restore may run a multi-command transaction (snapshot,
/// per-mechanism apply, readback for nft/qdisc/rps/wifi/ingress: up to 21
/// external commands). The helper keeps each command on a short per-command
/// deadline but stops the whole transaction once this overall budget is spent,
/// so a slow device cannot keep the request alive indefinitely.
pub const NET_HELPER_REQUEST_BUDGET_MS: u64 = 20_000;

/// Client-side timeout for a net helper request.
///
/// The daemon runs this call on the tick thread, so the deadline may not grow
/// without bound. It must still exceed the server's worst case, otherwise the
/// client gives up while the helper keeps mutating and the answer is lost after
/// the fact (RULE failure-class-ipc). Derive it from the server budget with a
/// fixed margin for connect, scheduling and reply delivery.
pub const NET_GUARD_CLIENT_TIMEOUT_MS: u64 = NET_HELPER_REQUEST_BUDGET_MS + 4_000;

/// Desired active Network Guard state sent to `syszen-net-helper`.
///
/// The daemon never sends commands, paths or shell fragments. It sends
/// only this bounded, typed state; the helper derives every fixed argv
/// and sysfs write itself and rejects anything outside these limits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetGuardDesired {
    pub interface: String,
    pub ifindex: u32,
    pub priority: bool,
    pub wifi_latency: bool,
    pub rps_mask: u128,
    pub bufferbloat_guard: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub scopes: Vec<String>,
}

pub fn valid_scope_path(scope: &str) -> bool {
    if scope.is_empty() || scope.len() > 512 || scope.starts_with('/') || scope.ends_with('/') {
        return false;
    }
    let mut count = 0usize;
    for component in scope.split('/') {
        count += 1;
        if count > 8
            || component.is_empty()
            || component.len() > 160
            || component == "."
            || component == ".."
            || !component
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
        {
            return false;
        }
        if count == 1 && matches!(component, "system.slice" | "init.scope") {
            return false;
        }
    }
    count >= 1
}

/// Convert a policy cgroup scope to the full cgroup-v2 path nft needs.
///
/// Policy scopes are either already full paths from `/proc/<pid>/cgroup`
/// or the relative `app.slice/...` form used by tests and older callers.
/// Anything outside the caller's own user slice is rejected here and
/// again by the privileged helper against the peer UID.
///
/// The bulk test scope was: user.slice/user-1000.slice/user@1000.service/app.slice/app-steam.scope
pub fn normalize_user_scope(scope: &str, uid: u32) -> Option<String> {
    let rel = scope.trim_start_matches('/');
    if uid == 0 {
        return valid_scope_path(rel).then(|| rel.to_string());
    }
    let prefix = format!("user.slice/user-{uid}.slice/user@{uid}.service/");
    let full = if rel.starts_with(&prefix) {
        rel.to_string()
    } else if rel.starts_with("app.slice/") {
        format!("{prefix}{rel}")
    } else {
        return None;
    };
    valid_scope_path(&full).then_some(full)
}

impl NetGuardDesired {
    pub fn validate(&self) -> bool {
        // There is deliberately no IRQ-steering field: writing
        // smp_affinity_list would require CAP_SYS_ADMIN, which the
        // net-helper must not have. IRQ stays passive diagnostics.
        if !valid_interface_name(&self.interface)
            || self.ifindex == 0
            || self.up_mbps > 100_000
            || self.down_mbps > 100_000
            || self.scopes.len() > NET_MAX_SCOPES
            || (self.bufferbloat_guard && (self.up_mbps == 0 || self.down_mbps == 0))
        {
            return false;
        }
        let mut scopes = self.scopes.clone();
        scopes.sort();
        scopes.dedup();
        scopes.len() == self.scopes.len() && self.scopes.iter().all(|s| valid_scope_path(s))
    }

    pub fn canonical_key(&self) -> String {
        let mut scopes = self.scopes.clone();
        scopes.sort();
        // Unused settings must not churn the applied state: rates only
        // matter when bufferbloat shaping is actually requested.
        let (up_mbps, down_mbps) = if self.bufferbloat_guard {
            (self.up_mbps, self.down_mbps)
        } else {
            (0, 0)
        };
        format!(
            "{}|{}|{}|{}|{:x}|{}|{}|{}|{}",
            self.interface,
            self.ifindex,
            self.priority as u8,
            self.wifi_latency as u8,
            self.rps_mask,
            self.bufferbloat_guard as u8,
            up_mbps,
            down_mbps,
            scopes.join(",")
        )
    }

    /// True when two desired states differ only in the bulk scope list.
    ///
    /// The helper can then rewrite the nft table alone instead of tearing
    /// down and rebuilding CAKE, RPS, Wi-Fi and ingress for a scope change.
    pub fn same_except_scopes(&self, other: &Self) -> bool {
        let mut left = self.scopes.clone();
        left.sort();
        left.dedup();
        let mut right = other.scopes.clone();
        right.sort();
        right.dedup();
        self.interface == other.interface
            && self.ifindex == other.ifindex
            && self.priority == other.priority
            && self.wifi_latency == other.wifi_latency
            && self.rps_mask == other.rps_mask
            && self.bufferbloat_guard == other.bufferbloat_guard
            && self.up_mbps == other.up_mbps
            && self.down_mbps == other.down_mbps
            && left != right
    }

    /// Short stable identifier of the canonical desired state.
    ///
    /// The helper returns this for the state it actually holds, so the
    /// daemon never records a desired state as applied merely because
    /// some other (old, foreign or degraded) state exists.
    pub fn key_id(&self) -> String {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in self.canonical_key().bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetGuardCommand {
    Ping,
    Apply(NetGuardDesired),
    Restore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetGuardResponse {
    pub ok: bool,
    pub errno: i32,
    pub applied: bool,
    pub degraded: bool,
    pub message: String,
    /// `key_id` of the state the helper actually holds, empty if none.
    pub key_id: String,
}

impl NetGuardResponse {
    pub fn ok(applied: bool, degraded: bool, message: &str) -> Self {
        Self {
            ok: true,
            errno: 0,
            applied,
            degraded,
            message: message.to_string(),
            key_id: String::new(),
        }
    }

    pub fn err(errno: i32, applied: bool, degraded: bool, message: &str) -> Self {
        Self {
            ok: false,
            errno: if (1..=4095).contains(&errno) {
                errno
            } else {
                5
            },
            applied,
            degraded,
            message: message.to_string(),
            key_id: String::new(),
        }
    }

    pub fn with_key_id(mut self, key_id: String) -> Self {
        self.key_id = key_id;
        self
    }
}

fn parse_bool01(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

pub fn encode_net_request(command: &NetGuardCommand) -> Option<String> {
    let mut out = format!("syszen-net {NET_PROTO_VERSION}\n");
    match command {
        NetGuardCommand::Ping => out.push_str("cmd ping\n"),
        NetGuardCommand::Restore => out.push_str("cmd restore\n"),
        NetGuardCommand::Apply(desired) => {
            if !desired.validate() {
                return None;
            }
            out.push_str("cmd apply\n");
            out.push_str(&format!("interface {}\n", desired.interface));
            out.push_str(&format!("ifindex {}\n", desired.ifindex));
            out.push_str(&format!("priority {}\n", desired.priority as u8));
            out.push_str(&format!("wifi_latency {}\n", desired.wifi_latency as u8));
            out.push_str(&format!("rps_mask {:x}\n", desired.rps_mask));
            out.push_str(&format!(
                "bufferbloat_guard {}\n",
                desired.bufferbloat_guard as u8
            ));
            out.push_str(&format!("up_mbps {}\n", desired.up_mbps));
            out.push_str(&format!("down_mbps {}\n", desired.down_mbps));
            let mut scopes = desired.scopes.clone();
            scopes.sort();
            for scope in scopes {
                out.push_str(&format!("scope {scope}\n"));
            }
        }
    }
    out.push_str("end\n");
    (out.len() <= NET_MAX_REQUEST_BYTES).then_some(out)
}

pub fn decode_net_request(bytes: &[u8]) -> Option<NetGuardCommand> {
    if bytes.is_empty() || bytes.len() > NET_MAX_REQUEST_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines();
    if lines.next()? != format!("syszen-net {NET_PROTO_VERSION}") {
        return None;
    }
    let cmd = lines.next()?;
    if cmd == "cmd ping" || cmd == "cmd restore" {
        if lines.next()? != "end" || lines.any(|line| !line.is_empty()) {
            return None;
        }
        return Some(if cmd == "cmd ping" {
            NetGuardCommand::Ping
        } else {
            NetGuardCommand::Restore
        });
    }
    if cmd != "cmd apply" {
        return None;
    }
    let mut interface = None;
    let mut ifindex = None;
    let mut priority = None;
    let mut wifi_latency = None;
    let mut rps_mask = None;
    let mut bufferbloat_guard = None;
    let mut up_mbps = None;
    let mut down_mbps = None;
    let mut scopes = Vec::new();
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
            "interface" if interface.is_none() => interface = Some(value.to_string()),
            "ifindex" if ifindex.is_none() => ifindex = Some(value.parse().ok()?),
            "priority" if priority.is_none() => priority = Some(parse_bool01(value)?),
            "wifi_latency" if wifi_latency.is_none() => wifi_latency = Some(parse_bool01(value)?),
            "rps_mask" if rps_mask.is_none() && value.len() <= 32 => {
                rps_mask = Some(u128::from_str_radix(value, 16).ok()?)
            }
            "bufferbloat_guard" if bufferbloat_guard.is_none() => {
                bufferbloat_guard = Some(parse_bool01(value)?)
            }
            "up_mbps" if up_mbps.is_none() => up_mbps = Some(value.parse().ok()?),
            "down_mbps" if down_mbps.is_none() => down_mbps = Some(value.parse().ok()?),
            "scope" => scopes.push(value.to_string()),
            _ => return None,
        }
    }
    if !ended {
        return None;
    }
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
    desired
        .validate()
        .then_some(NetGuardCommand::Apply(desired))
}

fn valid_message_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn valid_key_id(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn encode_net_response(response: &NetGuardResponse) -> String {
    let message = if valid_message_token(&response.message) {
        response.message.as_str()
    } else if response.ok {
        "ok"
    } else {
        "error"
    };
    let key_id = if valid_key_id(&response.key_id) {
        response.key_id.as_str()
    } else {
        "-"
    };
    format!(
        "syszen-net {NET_PROTO_VERSION}\nstatus {}\nerrno {}\napplied {}\ndegraded {}\nmessage {message}\nkey_id {key_id}\nend\n",
        if response.ok { "ok" } else { "error" },
        response.errno,
        response.applied as u8,
        response.degraded as u8,
    )
}

pub fn decode_net_response(bytes: &[u8]) -> Option<NetGuardResponse> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines();
    if lines.next()? != format!("syszen-net {NET_PROTO_VERSION}") {
        return None;
    }
    let mut ok = None;
    let mut errno = None;
    let mut applied = None;
    let mut degraded = None;
    let mut message = None;
    let mut key_id = None;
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
        match key {
            "status" if ok.is_none() => {
                ok = Some(match value {
                    "ok" => true,
                    "error" => false,
                    _ => return None,
                })
            }
            "errno" if errno.is_none() => errno = Some(value.parse().ok()?),
            "applied" if applied.is_none() => applied = Some(parse_bool01(value)?),
            "degraded" if degraded.is_none() => degraded = Some(parse_bool01(value)?),
            "message" if message.is_none() && valid_message_token(value) => {
                message = Some(value.to_string())
            }
            "key_id" if key_id.is_none() => {
                key_id = Some(match value {
                    "-" => String::new(),
                    value if valid_key_id(value) => value.to_string(),
                    _ => return None,
                })
            }
            _ => return None,
        }
    }
    if !ended {
        return None;
    }
    let response = NetGuardResponse {
        ok: ok?,
        errno: errno?,
        applied: applied?,
        degraded: degraded?,
        message: message?,
        key_id: key_id?,
    };
    if (response.ok && response.errno != 0)
        || (!response.ok && !(1..=4095).contains(&response.errno))
        || (response.applied && response.key_id.is_empty())
        || (response.ok && !response.applied && !response.degraded && !response.key_id.is_empty())
    {
        return None;
    }
    Some(response)
}

pub fn send_net_guard(
    command: &NetGuardCommand,
    timeout: Duration,
) -> io::Result<NetGuardResponse> {
    let payload =
        encode_net_request(command).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let fd = seqpacket_connect(NET_HELPER_SOCKET_PATH, timeout)?;
    seqpacket_send_fd(fd.as_raw_fd(), payload.as_bytes(), None)?;
    let mut buffer = [0u8; 1024];
    let (len, attached_fd) = seqpacket_recv_fd(fd.as_raw_fd(), &mut buffer)?;
    if attached_fd.is_some() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    decode_net_response(&buffer[..len]).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

#[cfg(test)]
mod net_proto_tests {
    use super::*;

    fn sample() -> NetGuardDesired {
        NetGuardDesired {
            interface: "enp9s0".to_string(),
            ifindex: 2,
            priority: true,
            wifi_latency: false,
            rps_mask: 0xf0,
            bufferbloat_guard: false,
            up_mbps: 0,
            down_mbps: 0,
            scopes: vec!["app.slice/app-steam.scope".to_string()],
        }
    }

    #[test]
    fn net_guard_protocol_roundtrip_is_strict() {
        let command = NetGuardCommand::Apply(sample());
        let encoded = encode_net_request(&command).unwrap();
        assert_eq!(decode_net_request(encoded.as_bytes()), Some(command));
        assert_eq!(
            decode_net_request(b"syszen-net 2\ncmd ping\nend\n"),
            Some(NetGuardCommand::Ping)
        );
        assert_eq!(
            decode_net_request(b"syszen-net 2\ncmd ping\nend\n\nshell\n"),
            None
        );
        assert_eq!(
            decode_net_request(b"syszen-net 2\ncmd restore\nend\n\nshell\n"),
            None
        );
        let duplicate = encoded.replace("priority 1\n", "priority 1\npriority 0\n");
        assert_eq!(decode_net_request(duplicate.as_bytes()), None);
        let unknown = encoded.replace("end\n", "shell id\nend\n");
        assert_eq!(decode_net_request(unknown.as_bytes()), None);
        assert!(!encoded.contains("irq"));
        let irq_field = encoded.replace("end\n", "irq 96\nend\n");
        assert_eq!(decode_net_request(irq_field.as_bytes()), None);
        let mut unused_rates = sample();
        unused_rates.up_mbps = 1;
        unused_rates.down_mbps = 2;
        assert_eq!(unused_rates.canonical_key(), sample().canonical_key());
        assert_eq!(sample().key_id().len(), 16);
    }

    #[test]
    fn net_guard_scope_validation_rejects_escape_and_system() {
        assert!(valid_scope_path("app.slice/app-steam.scope"));
        assert!(valid_scope_path(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app.scope"
        ));
        assert_eq!(
            normalize_user_scope("app.slice/app-steam.scope", 1000).as_deref(),
            Some("user.slice/user-1000.slice/user@1000.service/app.slice/app-steam.scope")
        );
        assert_eq!(
            normalize_user_scope(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app.scope",
                1000
            )
            .as_deref(),
            Some("user.slice/user-1000.slice/user@1000.service/app.slice/app.scope")
        );
        assert_eq!(
            normalize_user_scope("app.slice/app.scope", 1001).as_deref(),
            Some("user.slice/user-1001.slice/user@1001.service/app.slice/app.scope")
        );
        assert_eq!(
            normalize_user_scope("system.slice/sshd.service", 1000),
            None
        );
        assert!(!valid_scope_path("../app.slice/app.scope"));
        assert!(!valid_scope_path("system.slice/sshd.service"));
        assert!(!valid_scope_path("app.slice/bad\"scope"));
        let mut desired = sample();
        desired.scopes.push(desired.scopes[0].clone());
        assert!(!desired.validate());
    }

    #[test]
    fn scope_only_change_is_detected_without_a_full_reapply() {
        let base = sample();

        // Same everything, reordered and duplicated scope list: this is the
        // one change the helper may apply by rewriting only the nft table.
        let mut reordered = base.clone();
        reordered.scopes = vec![
            "b.slice/b.scope".to_string(),
            "app.slice/app-steam.scope".to_string(),
        ];
        assert!(base.same_except_scopes(&reordered));

        // Identical scope lists are not a scope-only change: nothing to do.
        assert!(!base.same_except_scopes(&base.clone()));

        // Duplicate entries collapse, so they are not a change either.
        let mut duplicated = base.clone();
        duplicated.scopes = vec![
            "app.slice/app-steam.scope".to_string(),
            "app.slice/app-steam.scope".to_string(),
        ];
        assert!(!base.same_except_scopes(&duplicated));

        // Any other field must force the full path (restore + re-apply).
        for mutate in [
            |d: &mut NetGuardDesired| d.interface = "enp10s0".to_string(),
            |d: &mut NetGuardDesired| d.ifindex = 3,
            |d: &mut NetGuardDesired| d.priority = false,
            |d: &mut NetGuardDesired| d.wifi_latency = true,
            |d: &mut NetGuardDesired| d.rps_mask = 0xff,
            |d: &mut NetGuardDesired| d.bufferbloat_guard = true,
            |d: &mut NetGuardDesired| d.up_mbps = 100,
            |d: &mut NetGuardDesired| d.down_mbps = 200,
        ] {
            let mut changed = reordered.clone();
            mutate(&mut changed);
            assert!(!base.same_except_scopes(&changed));
        }

        // canonical_key must change too, otherwise the helper would treat the
        // request as a no-op heartbeat and never update the nft table.
        assert_ne!(base.canonical_key(), reordered.canonical_key());
    }

    #[test]
    fn canonical_key_ignores_rates_when_shaping_is_off() {
        let base = sample();
        let mut rates = base.clone();
        rates.up_mbps = 500;
        rates.down_mbps = 500;
        assert_eq!(base.canonical_key(), rates.canonical_key());

        let mut shaped = base.clone();
        shaped.bufferbloat_guard = true;
        shaped.up_mbps = 500;
        shaped.down_mbps = 500;
        let mut shaped_other = shaped.clone();
        shaped_other.up_mbps = 900;
        assert_ne!(shaped.canonical_key(), shaped_other.canonical_key());
    }

    #[test]
    fn net_guard_response_roundtrip() {
        let response = NetGuardResponse::err(11, true, true, "rate_limited")
            .with_key_id("0123456789abcdef".to_string());
        let encoded = encode_net_response(&response);
        assert_eq!(decode_net_response(encoded.as_bytes()), Some(response));
        assert_eq!(decode_net_response(b"syszen-net 1\nstatus ok\nend\n"), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_parser_picks_lowest_metric() {
        let text = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";
        let text = format!("{text}wlan0 00000000 0100A8C0 0003 0 0 600 00000000 0 0 0\n");
        let text = format!("{text}enp9s0 00000000 0100A8C0 0003 0 0 100 00000000 0 0 0\n");
        assert_eq!(
            parse_default_route(&text),
            Some(("enp9s0".to_string(), "192.168.0.1".to_string(), 100))
        );
        assert_eq!(parse_default_route(""), None);
    }

    #[test]
    fn net_dev_and_protocol_parsers_are_exact() {
        let dev = "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n enp9s0: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n";
        let counters = parse_net_dev(dev, "enp9s0").unwrap();
        assert_eq!(counters.rx_bytes, 1000);
        assert_eq!(counters.tx_dropped, 4);
        assert_eq!(parse_net_dev(dev, "missing"), None);

        let mut info = NetInfo::default();
        parse_protocol_counters(
            "Tcp: MaxConn OutSegs RetransSegs\nTcp: -1 1000 5\nUdp: InErrors RcvbufErrors\nUdp: 2 1\n",
            &mut info,
        );
        parse_protocol_counters(
            "TcpExt: TCPTimeouts TCPLostRetransmit\nTcpExt: 7 3\n",
            &mut info,
        );
        assert_eq!(info.tcp_out_segs, 1000);
        assert_eq!(info.tcp_retrans_segs, 5);
        assert_eq!(info.tcp_timeouts, 7);
        assert_eq!(info.udp_rcvbuf_errors, 1);

        // Counters above i64::MAX must survive, and a signed -1 column
        // (MaxConn) must not reject the whole line.
        parse_protocol_counters(
            "Tcp: MaxConn OutSegs RetransSegs\nTcp: -1 18446744073709551615 2\n",
            &mut info,
        );
        assert_eq!(info.tcp_out_segs, u64::MAX);
        assert_eq!(info.tcp_retrans_segs, 2);
    }

    #[test]
    fn softnet_dns_probe_and_percentile_parsers() {
        assert_eq!(
            parse_softnet_stat("0000000a 00000001 00000002 0\n00000005 0 1 0\n"),
            (15, 1, 3)
        );
        assert_eq!(
            parse_resolv_conf(
                "# comment\nnameserver 192.168.0.1\nnameserver 192.168.0.1\nnameserver bad/value\n"
            ),
            vec!["192.168.0.1".to_string()]
        );
        assert_eq!(percentile_f64(&[1.0, 2.0, 100.0], 50.0), Some(2.0));
        assert_eq!(percentile_f64(&[], 95.0), None);
        assert!(valid_interface_name("enp9s0"));
        assert!(!valid_interface_name("../enp9s0"));
        assert!(!valid_interface_name("bad name"));
    }
}
