use super::{Mode, PolicyEngine, Role};
use crate::metrics::SystemMetrics;
use crate::net::{
    normalize_user_scope, send_net_guard, NetGuardCommand, NetGuardDesired,
    NET_GUARD_CLIENT_TIMEOUT_MS, NET_MAX_SCOPES,
};
use crate::procfs::ProcEntry;
use crate::sys::current_uid;
use crate::topology::{cached_topology, parse_cpulist_mask, pick_bg_cpumask};
use std::io::Write;
use std::time::Duration;

const NET_GUARD_DEBOUNCE_MS: u64 = 2_000;
const NET_GUARD_HEARTBEAT_MS: u64 = 20_000;
const NET_GUARD_RETRY_MS: u64 = 5_000;

// RULE failure-class-ipc: a transport failure that happened before any
// mutation was sent must never be reported as applied or unknown. Only a
// failure after a mutation may leave the guard in a possibly-applied state.
pub(super) fn net_guard_error_never_started(kind: std::io::ErrorKind, needs_restore: bool) -> bool {
    !needs_restore
        && matches!(
            kind,
            std::io::ErrorKind::NotFound
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::ConnectionRefused
        )
}

impl PolicyEngine {
    pub(super) fn net_guard_needs_restore(&self) -> bool {
        self.net_guard_applied || self.net_guard_unknown || !self.net_guard_key.is_empty()
    }

    pub(super) fn net_guard_schedule_retry(&mut self, now_ms: u64) -> u64 {
        let shift = self.net_guard_retry_attempts.min(4);
        let delay = NET_GUARD_RETRY_MS.saturating_mul(1u64 << shift).min(60_000);
        self.net_guard_retry_attempts = self.net_guard_retry_attempts.saturating_add(1);
        self.net_guard_backoff_until_ms = now_ms.saturating_add(delay);
        delay
    }

    pub(super) fn record_net_guard_desired(
        &mut self,
        desired: &NetGuardDesired,
        key: String,
        now_ms: u64,
    ) {
        self.net_guard_key = key;
        self.net_guard_key_id = desired.key_id();
        self.net_guard_pending_key.clear();
        self.net_guard_interface = desired.interface.clone();
        self.net_guard_priority = desired.priority;
        self.net_guard_wifi_latency = desired.wifi_latency;
        self.net_guard_rps_mask = desired.rps_mask;
        self.net_guard_bufferbloat_guard = desired.bufferbloat_guard;
        self.net_guard_scopes = desired.scopes.len();
        self.net_guard_last_heartbeat_ms = now_ms;
    }

    pub(super) fn clear_net_guard_recorded_state(&mut self) {
        self.net_guard_key.clear();
        self.net_guard_key_id.clear();
        self.net_guard_interface.clear();
        self.net_guard_priority = false;
        self.net_guard_wifi_latency = false;
        self.net_guard_rps_mask = 0;
        self.net_guard_bufferbloat_guard = false;
        self.net_guard_scopes = 0;
    }

    pub(super) fn net_guard_desired(
        &mut self,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) -> Result<NetGuardDesired, &'static str> {
        self.net_guard_scopes_skipped = 0;
        if !self.cfg.enable_network_guard {
            return Err("disabled");
        }
        if self.cfg.dry_run {
            return Err("dry_run");
        }
        if self.mode != Mode::Gaming {
            return Err("outside_gaming");
        }
        if !metrics.net.present {
            return Err("no_default_interface");
        }
        if !metrics.net.carrier {
            return Err("link_down");
        }
        let topo = cached_topology();
        let fg_hot = self.read_fg_hot_cpumask(procs, roles);
        let irq_affinity_mask = parse_cpulist_mask(&metrics.net.irq_affinity);
        let irq_hot = if irq_affinity_mask.count_ones() == 1 {
            irq_affinity_mask
        } else {
            0
        };
        let (bg_mask, _) = pick_bg_cpumask(topo, topo.online_mask, fg_hot, irq_hot);
        let same_interface =
            self.net_guard_applied && self.net_guard_interface == metrics.net.interface;
        let rps_mask = if self.cfg.net_rps_steering && metrics.net.rx_queues == 1 {
            if same_interface && self.net_guard_rps_mask != 0 {
                self.net_guard_rps_mask
            } else {
                bg_mask
            }
        } else {
            0
        };
        let uid = current_uid();
        let mut scopes = Vec::new();
        let mut scopes_skipped = 0usize;
        if self.cfg.net_priority {
            for (scope, role) in &self.active_roles {
                if matches!(role, Role::Background | Role::Indexer)
                    && self.deferrable_scopes.contains(scope.as_str())
                {
                    match normalize_user_scope(scope, uid) {
                        Some(full) => scopes.push(full),
                        None => scopes_skipped = scopes_skipped.saturating_add(1),
                    }
                }
            }
            scopes.sort();
            scopes.dedup();
            if scopes.len() > NET_MAX_SCOPES {
                scopes_skipped = scopes_skipped.saturating_add(scopes.len() - NET_MAX_SCOPES);
                scopes.truncate(NET_MAX_SCOPES);
            }
        }
        self.net_guard_scopes_skipped = scopes_skipped;
        let desired = NetGuardDesired {
            interface: metrics.net.interface.clone(),
            ifindex: metrics.net.ifindex,
            // Reported priority stays honest: CAKE runs for either
            // priority or bufferbloat shaping, but the flag mirrors config.
            priority: self.cfg.net_priority,
            wifi_latency: self.cfg.net_wifi_latency && metrics.net.wireless,
            rps_mask,
            bufferbloat_guard: self.cfg.net_bufferbloat_guard,
            up_mbps: self.cfg.net_up_mbps,
            down_mbps: self.cfg.net_down_mbps,
            scopes,
        };
        if !desired.priority
            && !desired.wifi_latency
            && desired.rps_mask == 0
            && !desired.bufferbloat_guard
        {
            return Err("no_mechanism");
        }
        if !desired.validate() {
            return Err("invalid_desired");
        }
        Ok(desired)
    }

    pub(super) fn update_network_guard(
        &mut self,
        now_ms: u64,
        metrics: &SystemMetrics,
        procs: &[ProcEntry],
        roles: &[Role],
    ) {
        let desired = match self.net_guard_desired(metrics, procs, roles) {
            Ok(desired) => {
                self.net_guard_skip_reason = None;
                desired
            }
            Err(reason) => {
                if self.net_guard_skip_reason != Some(reason) {
                    self.net_guard_skip_reason = Some(reason);
                    let _ = writeln!(
                        std::io::stderr(),
                        "syszen network guard: skipped ({reason})"
                    );
                }
                self.net_guard_pending_key.clear();
                if self.net_guard_needs_restore() {
                    self.restore_network_guard(now_ms, false);
                }
                return;
            }
        };
        let key = desired.canonical_key();
        if (self.net_guard_applied || self.net_guard_unknown) && self.net_guard_key == key {
            self.net_guard_pending_key.clear();
            if (self.net_guard_unknown
                || self.net_guard_degraded
                || now_ms.saturating_sub(self.net_guard_last_heartbeat_ms)
                    >= NET_GUARD_HEARTBEAT_MS)
                && now_ms >= self.net_guard_backoff_until_ms
            {
                self.apply_network_guard(now_ms, desired, key);
            }
            return;
        }
        if self.net_guard_pending_key != key {
            self.net_guard_pending_key = key;
            self.net_guard_pending_since_ms = now_ms;
            return;
        }
        if now_ms.saturating_sub(self.net_guard_pending_since_ms) < NET_GUARD_DEBOUNCE_MS
            || now_ms < self.net_guard_backoff_until_ms
        {
            return;
        }
        self.apply_network_guard(now_ms, desired, key);
    }

    fn apply_network_guard(&mut self, now_ms: u64, desired: NetGuardDesired, key: String) {
        // The helper bounds one apply/restore with NET_HELPER_REQUEST_BUDGET_MS
        // across all of its external commands; the client deadline is derived
        // from that same budget plus a margin. A shorter client timeout would
        // give up while the helper is still mutating and drop the reply after
        // the fact (RULE failure-class-ipc).
        let timeout = Duration::from_millis(NET_GUARD_CLIENT_TIMEOUT_MS);
        let desired_key_id = desired.key_id();
        match send_net_guard(&NetGuardCommand::Apply(desired.clone()), timeout) {
            Ok(response) => {
                self.net_guard_connected = true;
                let held_desired = response.key_id == desired_key_id;
                let held_previous =
                    !response.key_id.is_empty() && response.key_id == self.net_guard_key_id;
                if response.ok && response.applied && held_desired {
                    self.net_guard_applied = true;
                    self.net_guard_degraded = response.degraded;
                    self.net_guard_unknown = false;
                    self.net_guard_calls_ok = self.net_guard_calls_ok.saturating_add(1);
                    if response.degraded {
                        self.net_guard_last_error = response.message.clone();
                        let delay = self.net_guard_schedule_retry(now_ms);
                        self.record_net_guard_desired(&desired, key, now_ms);
                        self.net_guard_last_heartbeat_ms =
                            now_ms.saturating_sub(NET_GUARD_HEARTBEAT_MS.saturating_sub(delay));
                    } else {
                        self.net_guard_last_error.clear();
                        self.net_guard_retry_attempts = 0;
                        self.net_guard_backoff_until_ms = 0;
                        self.record_net_guard_desired(&desired, key, now_ms);
                    }
                    return;
                }
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = if response.applied && !held_desired && !held_previous {
                    "owner_conflict".to_string()
                } else if response.ok {
                    "unexpected_response".to_string()
                } else {
                    response.message.clone()
                };
                if held_desired {
                    self.record_net_guard_desired(&desired, key, now_ms);
                    self.net_guard_applied = response.applied;
                    self.net_guard_degraded = true;
                    self.net_guard_unknown = !response.applied;
                } else if held_previous {
                    self.net_guard_applied = response.applied;
                    self.net_guard_degraded = true;
                    self.net_guard_unknown = !response.applied;
                } else {
                    self.net_guard_applied = false;
                    self.net_guard_degraded = response.degraded || response.applied;
                    self.net_guard_unknown = false;
                    self.clear_net_guard_recorded_state();
                }
                let delay = self.net_guard_schedule_retry(now_ms);
                if self.net_guard_applied || self.net_guard_unknown {
                    self.net_guard_last_heartbeat_ms =
                        now_ms.saturating_sub(NET_GUARD_HEARTBEAT_MS.saturating_sub(delay));
                }
            }
            Err(error) => {
                self.net_guard_connected = false;
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = format!("net_helper_{:?}", error.kind()).to_lowercase();
                self.note_net_guard_transport_error(error.kind(), &desired, key, now_ms);
            }
        }
    }

    // A transport failure that arrives before any mutation must not leave an
    // intent behind: recording the desired key first would make
    // `net_guard_needs_restore()` true on its own and trick the guard into a
    // restore of objects it never created. The outstanding-state test therefore
    // runs strictly before `record_net_guard_desired`.
    pub(super) fn note_net_guard_transport_error(
        &mut self,
        kind: std::io::ErrorKind,
        desired: &NetGuardDesired,
        key: String,
        now_ms: u64,
    ) {
        let never_started = net_guard_error_never_started(kind, self.net_guard_needs_restore());
        if never_started {
            self.net_guard_applied = false;
            self.net_guard_unknown = false;
        } else {
            self.record_net_guard_desired(desired, key, now_ms);
            self.net_guard_applied = true;
            self.net_guard_unknown = true;
        }
        self.net_guard_degraded = self.net_guard_needs_restore();
        let delay = self.net_guard_schedule_retry(now_ms);
        self.net_guard_last_heartbeat_ms =
            now_ms.saturating_sub(NET_GUARD_HEARTBEAT_MS.saturating_sub(delay));
    }

    pub(super) fn restore_network_guard(&mut self, now_ms: u64, force: bool) -> bool {
        if !self.net_guard_needs_restore() {
            return true;
        }
        if !force && now_ms < self.net_guard_backoff_until_ms {
            return false;
        }
        // The helper bounds one apply/restore with NET_HELPER_REQUEST_BUDGET_MS
        // across all of its external commands; the client deadline is derived
        // from that same budget plus a margin. A shorter client timeout would
        // give up while the helper is still mutating and drop the reply after
        // the fact (RULE failure-class-ipc).
        let timeout = Duration::from_millis(NET_GUARD_CLIENT_TIMEOUT_MS);
        match send_net_guard(&NetGuardCommand::Restore, timeout) {
            Ok(response)
                if response.ok
                    && !response.applied
                    && !response.degraded
                    && response.key_id.is_empty() =>
            {
                self.net_guard_connected = true;
                self.net_guard_applied = false;
                self.net_guard_degraded = false;
                self.net_guard_unknown = false;
                self.net_guard_scopes_skipped = 0;
                self.clear_net_guard_recorded_state();
                self.net_guard_pending_key.clear();
                self.net_guard_calls_ok = self.net_guard_calls_ok.saturating_add(1);
                self.net_guard_last_error.clear();
                self.net_guard_retry_attempts = 0;
                self.net_guard_backoff_until_ms = 0;
                true
            }
            Ok(response) => {
                self.net_guard_connected = true;
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = response.message.clone();
                let held_ours =
                    !response.key_id.is_empty() && response.key_id == self.net_guard_key_id;
                if held_ours || (response.applied && response.key_id.is_empty()) {
                    self.net_guard_applied = response.applied;
                    self.net_guard_degraded = true;
                    self.net_guard_unknown = !response.applied;
                } else {
                    self.net_guard_applied = false;
                    self.net_guard_degraded = response.degraded || response.applied;
                    self.net_guard_unknown = false;
                    self.clear_net_guard_recorded_state();
                    self.net_guard_pending_key.clear();
                }
                self.net_guard_schedule_retry(now_ms);
                false
            }
            Err(error) => {
                self.net_guard_connected = false;
                self.net_guard_calls_err = self.net_guard_calls_err.saturating_add(1);
                self.net_guard_last_error = format!("net_helper_{:?}", error.kind()).to_lowercase();
                if !self.net_guard_key.is_empty() {
                    self.net_guard_applied = true;
                }
                self.net_guard_degraded = true;
                self.net_guard_unknown = true;
                self.net_guard_schedule_retry(now_ms);
                false
            }
        }
    }
}
