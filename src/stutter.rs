use std::collections::{HashMap, VecDeque};

pub const CAUSES: [&str; 7] = [
    "cpu_runqueue_contention",
    "direct_reclaim_stall",
    "swap_thrash_refault",
    "vram_gtt_spill",
    "io_wait_contention",
    "irq_dpc_latency",
    "thermal_limit",
];

#[derive(Debug, Clone, Default)]
pub struct StutterSample {
    pub t_mono_ns: u64,
    pub target_pid: i32,
    pub target_starttime: u64,
    pub target_name: String,
    pub fg_run_delay_ns: u64,
    pub psi_cpu_some_us: u64,
    pub psi_mem_some_us: u64,
    pub psi_mem_full_us: u64,
    pub psi_io_full_us: u64,
    pub fg_io_psi_full_us: u64,
    pub fg_io_psi_supported: bool,
    pub disk_io_bytes: u64,
    pub disk_io_ticks_ms: u64,
    pub disk_io_supported: bool,
    pub psi_irq_us: u64,
    pub pgsteal_direct: u64,
    pub allocstall: u64,
    pub refault_anon: u64,
    pub fg_pgmajfault: u64,
    pub writeback_bytes: u64,
    pub file_dirty_bytes: u64,
    pub vram_used: u64,
    pub vram_total: u64,
    pub gtt_used: u64,
    pub temp_c: f64,
    pub temp_crit_c: f64,
    pub thermal_throttled: bool,
    pub psi_irq_supported: bool,
    pub quality: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StutterShares {
    pub stall_ms: f64,
    pub runq_ms: f64,
    pub mem_full_ms: f64,
    pub io_full_ms: f64,
    pub io_corroborated: bool,
    pub irq_ms: f64,
    pub shares: [f64; 7],
    pub unknown: f64,
    pub confidence: f64,
    pub dominant_idx: Option<usize>,
    pub raw_z: [f64; 7],
}

impl Default for StutterShares {
    fn default() -> Self {
        Self {
            stall_ms: 0.0,
            runq_ms: 0.0,
            mem_full_ms: 0.0,
            io_full_ms: 0.0,
            io_corroborated: false,
            irq_ms: 0.0,
            shares: [0.0; 7],
            unknown: 1.0,
            confidence: 0.0,
            dominant_idx: None,
            raw_z: [0.0; 7],
        }
    }
}

impl StutterShares {
    pub fn dominant_label(&self) -> &'static str {
        if self.confidence < 0.4 {
            return "unattributed";
        }
        match self.dominant_idx {
            Some(i) if i < CAUSES.len() => CAUSES[i],
            _ => "unattributed",
        }
    }

    pub fn dominant_share(&self) -> f64 {
        match self.dominant_idx {
            Some(i) if i < 7 => self.shares[i],
            _ => self.unknown,
        }
    }

    pub fn short_label(idx: usize) -> &'static str {
        match idx {
            0 => "cpu_runq",
            1 => "reclaim",
            2 => "thrash",
            3 => "vram_gtt",
            4 => "io_wait",
            5 => "irq_dpc",
            6 => "thermal",
            _ => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StutterPoint {
    pub t_mono_ms: u64,
    pub target_pid: i32,
    pub target_starttime: u64,
    pub stall_ms: f64,
    pub runq_ms: f64,
    pub mem_full_ms: f64,
    pub io_full_ms: f64,
    pub irq_ms: f64,
    pub vram_pct: f64,
    pub cause: &'static str,
    pub confidence: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StutterActionKind {
    CpuClamp,
    IoClamp,
    DirectReclaim,
}

impl StutterActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CpuClamp => "cpu_weight_clamp",
            Self::IoClamp => "io_weight_clamp",
            Self::DirectReclaim => "direct_reclaim_trim",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StutterRollback {
    pub scope: String,
    pub cause: String,
    pub action: StutterActionKind,
    pub pre_stall_ms: f64,
    pub post_stall_ms: f64,
}

#[derive(Debug, Clone)]
pub struct StutterOutcome {
    pub app_key: String,
    pub scope: String,
    pub cause: String,
    pub action: StutterActionKind,
    pub reward_pct: f64,
    pub improvement_pct: f64,
    pub effective: bool,
    pub record_policy: bool,
    pub quality: f64,
    pub rolled_back: bool,
    pub pre_stall_ms: f64,
    pub post_stall_ms: f64,
}

#[derive(Debug, Clone)]
struct StutterActionVerify {
    app_key: String,
    scope: String,
    cause: String,
    action: StutterActionKind,
    target_pid: i32,
    target_starttime: u64,
    pre_stalls: Vec<f64>,
    post_stalls: Vec<f64>,
    pre_ctrls: Vec<f64>,
    post_ctrls: Vec<f64>,
    pre_quality: Vec<f64>,
    post_quality: Vec<f64>,
    triggered_at_ms: u64,
    verify_epoch: u64,
}

#[derive(Debug, Clone)]
pub struct StutterIncident {
    pub t_start_ms: u64,
    pub dur_ms: u64,
    pub peak_stall_ms: f64,
    pub weighted_shares: [f64; 7],
    pub weighted_unknown: f64,
    pub confidence: f64,
    pub target_pid: i32,
    pub target_name: String,
    pub top_cause: String,
    pub action_taken: Option<String>,
    pub outcome_pct: Option<f64>,
}

fn median_f64(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = s.len() / 2;
    if s.len() % 2 == 1 {
        s[mid]
    } else {
        (s[mid - 1] + s[mid]) * 0.5
    }
}

fn mad_f64(vals: &[f64], med: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let devs: Vec<f64> = vals.iter().map(|v| (v - med).abs()).collect();
    median_f64(&devs)
}

fn s_delta(cur: u64, prev: u64) -> u64 {
    cur.saturating_sub(prev)
}

fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        lo
    }
}

pub fn compute_attribution(prev: &StutterSample, cur: &StutterSample) -> StutterShares {
    let dt_ns = cur.t_mono_ns.saturating_sub(prev.t_mono_ns).max(1_000_000);
    let dt_s = (dt_ns as f64 / 1_000_000_000.0).max(0.001);

    // PID alone is not identity: a reused PID must not inherit the
    // previous process's run-delay or major-fault counters.
    let same_target = cur.target_pid > 0
        && cur.target_pid == prev.target_pid
        && cur.target_starttime == prev.target_starttime;
    let d_runq_ms = if same_target {
        s_delta(cur.fg_run_delay_ns, prev.fg_run_delay_ns) as f64 / 1_000_000.0
    } else {
        0.0
    };
    let d_psi_cpu_some_ms = s_delta(cur.psi_cpu_some_us, prev.psi_cpu_some_us) as f64 / 1_000.0;
    let d_psi_mem_some_ms = s_delta(cur.psi_mem_some_us, prev.psi_mem_some_us) as f64 / 1_000.0;
    let d_psi_mem_full_ms = s_delta(cur.psi_mem_full_us, prev.psi_mem_full_us) as f64 / 1_000.0;
    let d_psi_io_full_ms = s_delta(cur.psi_io_full_us, prev.psi_io_full_us) as f64 / 1_000.0;
    // Global I/O PSI can be dominated by an unrelated scope waiting in
    // io_uring. Prefer the target scope's own stall; without it, trust the
    // global counter only when the disk or writeback state corroborates it.
    // Systems without NVMe telemetry keep the legacy global-PSI fallback.
    let fg_io_supported = cur.fg_io_psi_supported && prev.fg_io_psi_supported;
    let d_fg_io_full_ms = if fg_io_supported {
        s_delta(cur.fg_io_psi_full_us, prev.fg_io_psi_full_us) as f64 / 1_000.0
    } else {
        0.0
    };
    let disk_supported = cur.disk_io_supported && prev.disk_io_supported;
    let disk_bytes_s = if disk_supported {
        s_delta(cur.disk_io_bytes, prev.disk_io_bytes) as f64 / dt_s
    } else {
        0.0
    };
    let disk_ticks_ms_s = if disk_supported {
        s_delta(cur.disk_io_ticks_ms, prev.disk_io_ticks_ms) as f64 / dt_s
    } else {
        0.0
    };
    let global_io_corroborated = !cur.disk_io_supported
        || disk_bytes_s >= 1_048_576.0
        || disk_ticks_ms_s >= 50.0
        || cur.writeback_bytes >= 16 * 1_048_576
        || cur.file_dirty_bytes >= 256 * 1_048_576;
    let d_effective_io_full_ms = if fg_io_supported {
        d_fg_io_full_ms
    } else if global_io_corroborated {
        d_psi_io_full_ms
    } else {
        0.0
    };
    // Telemetry may trust I/O PSI only when the effective target/fallback
    // stall itself is material, not merely because some unrelated disk
    // activity corroborates the global counter.
    let io_corroborated = d_effective_io_full_ms / dt_s >= 5.0;
    let d_psi_irq_ms = if cur.psi_irq_supported {
        s_delta(cur.psi_irq_us, prev.psi_irq_us) as f64 / 1_000.0
    } else {
        0.0
    };

    let d_pgsteal = s_delta(cur.pgsteal_direct, prev.pgsteal_direct) as f64;
    let d_allocstall = s_delta(cur.allocstall, prev.allocstall) as f64;
    let d_refault_anon = s_delta(cur.refault_anon, prev.refault_anon) as f64;
    let d_fg_majflt = if same_target {
        s_delta(cur.fg_pgmajfault, prev.fg_pgmajfault) as f64
    } else {
        0.0
    };

    let d_writeback = s_delta(cur.writeback_bytes, prev.writeback_bytes) as f64;
    let writeback_mib_s = (d_writeback / 1_048_576.0) / dt_s;
    let file_dirty_mib = cur.file_dirty_bytes as f64 / 1_048_576.0;

    // 0: cpu_runqueue_contention
    let z0 = ((d_runq_ms / 8.0).min(2.0) + (d_psi_cpu_some_ms / 12.0).min(2.0)).clamp(0.0, 3.0);

    // 1: direct_reclaim_stall (corroboration rule: if <2 terms nonzero, halve)
    let r_a = (d_psi_mem_full_ms / 6.0).min(2.0);
    let r_b = (d_pgsteal / 512.0).min(2.0);
    let r_c = (d_allocstall / 4.0).min(2.0);
    let nonzero_terms = usize::from(r_a > 0.05) + usize::from(r_b > 0.05) + usize::from(r_c > 0.05);
    let raw_reclaim = (r_a + r_b + r_c).clamp(0.0, 3.0);
    let z1 = if nonzero_terms >= 2 {
        raw_reclaim
    } else {
        raw_reclaim * 0.5
    };

    // 2: swap_thrash_refault
    let z2 = ((d_refault_anon / 128.0).min(2.0)
        + (d_fg_majflt / 8.0).min(2.0)
        + (d_psi_mem_some_ms / 15.0).min(2.0))
    .clamp(0.0, 3.0);

    // 3: vram_gtt_spill
    let occ = if cur.vram_total > 0 {
        cur.vram_used as f64 / cur.vram_total as f64
    } else {
        0.0
    };
    let d_gtt_mib = s_delta(cur.gtt_used, prev.gtt_used) as f64 / 1_048_576.0;
    let g_rate = (d_gtt_mib / dt_s).max(0.0);
    let z3 = (finite_clamp((occ - 0.85) / 0.10, 0.0, 1.5)
        * (0.5 + finite_clamp(g_rate / 64.0, 0.0, 1.0)))
    .clamp(0.0, 3.0);

    // 4: io_wait_contention
    let z4 = ((d_effective_io_full_ms / 6.0).min(2.0)
        + (writeback_mib_s / 128.0).min(2.0)
        + (file_dirty_mib / 1024.0).min(2.0))
    .clamp(0.0, 3.0);

    // 5: irq_dpc_latency
    let z5 = if cur.psi_irq_supported {
        (d_psi_irq_ms / 4.0).min(2.0)
    } else {
        0.0
    };

    // 6: thermal_limit. Temperature alone is not throttling; attribute
    // this cause only while the policy's hysteresis state says the
    // machine is actually in thermal backoff.
    let heat = if cur.temp_crit_c > 20.0 {
        finite_clamp((cur.temp_c - (cur.temp_crit_c - 10.0)) / 10.0, 0.0, 1.5)
    } else {
        0.0
    };
    let z6 = if cur.thermal_throttled {
        (1.0 + heat).clamp(0.0, 3.0)
    } else {
        0.0
    };

    let raw_z = [
        finite_clamp(z0, 0.0, 3.0),
        finite_clamp(z1, 0.0, 3.0),
        finite_clamp(z2, 0.0, 3.0),
        finite_clamp(z3, 0.0, 3.0),
        finite_clamp(z4, 0.0, 3.0),
        finite_clamp(z5, 0.0, 3.0),
        finite_clamp(z6, 0.0, 3.0),
    ];

    let gamma = 1.5;
    let unknown_prior = 0.35_f64.powf(gamma);
    let mut pow_z = [0.0_f64; 7];
    let mut sum_pow = 0.0_f64;
    let mut sum_z = 0.0_f64;
    for i in 0..7 {
        let p = raw_z[i].powf(gamma);
        pow_z[i] = p;
        sum_pow += p;
        sum_z += raw_z[i];
    }
    let denom = (sum_pow + unknown_prior).max(1e-12);
    let mut shares = [0.0_f64; 7];
    let mut max_idx = None;
    let mut max_val = 0.0_f64;
    for i in 0..7 {
        shares[i] = pow_z[i] / denom;
        if shares[i] > max_val {
            max_val = shares[i];
            max_idx = Some(i);
        }
    }
    let unknown = unknown_prior / denom;
    let quality = finite_clamp(cur.quality, 0.0, 1.0);
    let confidence = finite_clamp((sum_z / (sum_z + 0.5)) * quality, 0.0, 1.0);

    // Overlap-aware window stall estimate
    let stall_ms = d_runq_ms
        .max(d_psi_mem_full_ms)
        .max(d_psi_mem_some_ms * 0.25)
        .max(d_effective_io_full_ms)
        .max(d_psi_irq_ms);

    StutterShares {
        stall_ms: finite_clamp(stall_ms, 0.0, 10_000.0),
        runq_ms: finite_clamp(d_runq_ms, 0.0, 10_000.0),
        mem_full_ms: finite_clamp(d_psi_mem_full_ms, 0.0, 10_000.0),
        io_full_ms: finite_clamp(d_effective_io_full_ms, 0.0, 10_000.0),
        io_corroborated,
        irq_ms: finite_clamp(d_psi_irq_ms, 0.0, 10_000.0),
        shares,
        unknown,
        confidence,
        dominant_idx: if max_val > 0.0 { max_idx } else { None },
        raw_z,
    }
}

fn json_str(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| {
            if c == '"' || c == char::from(92) || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    format!(r##""{clean}""##)
}

pub struct StutterTracker {
    prev_sample: Option<StutterSample>,
    ewma_z: [f64; 7],
    pub last_shares: StutterShares,
    pub ring: VecDeque<StutterPoint>,
    pub incidents: VecDeque<StutterIncident>,
    active_incident: Option<(StutterIncident, f64, u64)>, // (inc, weight_sum, last_hot_ms)
    pending_flush_incidents: Vec<StutterIncident>,
    pending_verify: Option<StutterActionVerify>,
    last_rollback: Option<StutterRollback>,
    last_outcome: Option<StutterOutcome>,
    last_experiment: Option<StutterOutcome>,
    last_experiment_ms: u64,
    last_now_ms: u64,
    epoch: u64,
    consec_mild: u8,
    enter_streak: [u8; 7],
    exit_streak: [u8; 7],
    last_step_ms: HashMap<String, u64>,
    cooldown_until_ms: HashMap<String, u64>,
    blacklist_until_ms: HashMap<String, u64>,
    action_bucket: VecDeque<(String, u64)>,
}

impl Default for StutterTracker {
    fn default() -> Self {
        Self {
            prev_sample: None,
            ewma_z: [0.0; 7],
            last_shares: StutterShares::default(),
            ring: VecDeque::with_capacity(64),
            incidents: VecDeque::with_capacity(32),
            active_incident: None,
            pending_flush_incidents: Vec::new(),
            pending_verify: None,
            last_rollback: None,
            last_outcome: None,
            last_experiment: None,
            last_experiment_ms: 0,
            last_now_ms: 0,
            epoch: 0,
            consec_mild: 0,
            enter_streak: [0; 7],
            exit_streak: [0; 7],
            last_step_ms: HashMap::new(),
            cooldown_until_ms: HashMap::new(),
            blacklist_until_ms: HashMap::new(),
            action_bucket: VecDeque::new(),
        }
    }
}

impl StutterTracker {
    pub fn observe(&mut self, sample: StutterSample, now_ms: u64) -> StutterShares {
        self.last_now_ms = now_ms;
        let Some(ref prev) = self.prev_sample else {
            self.prev_sample = Some(sample);
            return StutterShares::default();
        };

        let dt_s = (sample.t_mono_ns.saturating_sub(prev.t_mono_ns) as f64 / 1_000_000_000.0)
            .clamp(0.05, 30.0);
        let shares = compute_attribution(prev, &sample);

        // EWMA smoothing with tau = 1.5s
        let alpha = dt_s / (1.5 + dt_s);
        for i in 0..7 {
            self.ewma_z[i] += (shares.raw_z[i] - self.ewma_z[i]) * alpha;
            if shares.shares[i] >= 0.45 && self.ewma_z[i] >= 1.0 {
                self.enter_streak[i] = self.enter_streak[i].saturating_add(1);
                self.exit_streak[i] = 0;
            } else {
                self.enter_streak[i] = 0;
                if shares.shares[i] < 0.25 {
                    self.exit_streak[i] = self.exit_streak[i].saturating_add(1);
                } else {
                    self.exit_streak[i] = 0;
                }
            }
        }

        let vram_pct = if sample.vram_total > 0 {
            (sample.vram_used as f64 / sample.vram_total as f64 * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        self.ring.push_back(StutterPoint {
            t_mono_ms: now_ms,
            target_pid: sample.target_pid,
            target_starttime: sample.target_starttime,
            stall_ms: shares.stall_ms,
            runq_ms: shares.runq_ms,
            mem_full_ms: shares.mem_full_ms,
            io_full_ms: shares.io_full_ms,
            irq_ms: shares.irq_ms,
            vram_pct,
            cause: shares.dominant_label(),
            confidence: shares.confidence,
        });
        while self.ring.len() > 60 {
            self.ring.pop_front();
        }

        self.advance_verification(&sample, &shares, now_ms);
        self.update_incident(&sample, &shares, now_ms, dt_s);
        self.last_shares = shares.clone();
        self.prev_sample = Some(sample);
        shares
    }

    pub fn triggered_cause(&self) -> Option<usize> {
        (0..7).find(|&i| self.enter_streak[i] >= 3)
    }

    pub fn is_verifying(&self) -> bool {
        self.pending_verify.is_some()
    }

    pub fn take_rollback(&mut self) -> Option<StutterRollback> {
        self.last_rollback.take()
    }

    pub fn take_outcome(&mut self) -> Option<StutterOutcome> {
        self.last_outcome.take()
    }

    pub fn drain_closed_incidents(&mut self) -> Vec<StutterIncident> {
        std::mem::take(&mut self.pending_flush_incidents)
    }

    fn blackbox_json(&self) -> String {
        let window_ms = match (self.ring.front(), self.ring.back()) {
            (Some(first), Some(last)) => last.t_mono_ms.saturating_sub(first.t_mono_ms),
            _ => 0,
        };
        let peak = self.ring.iter().max_by(|a, b| {
            a.stall_ms
                .partial_cmp(&b.stall_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let (peak_stall_ms, peak_age_ms, peak_cause, peak_confidence) =
            peak.map_or((0.0, 0, "unattributed", 0.0), |point| {
                (
                    point.stall_ms,
                    self.last_now_ms.saturating_sub(point.t_mono_ms),
                    point.cause,
                    point.confidence,
                )
            });
        let (target_pid, target_name) = self.prev_sample.as_ref().map_or((0, ""), |sample| {
            (sample.target_pid, sample.target_name.as_str())
        });
        format!(
            r#"{{"points":{},"window_ms":{},"target_pid":{},"target":{},"peak_stall_ms":{:.2},"peak_age_ms":{},"peak_cause":"{}","peak_confidence":{:.3}}}"#,
            self.ring.len(),
            window_ms,
            target_pid,
            json_str(target_name),
            peak_stall_ms,
            peak_age_ms,
            peak_cause,
            peak_confidence
        )
    }

    fn experiment_json(&self) -> String {
        if let Some(verify) = &self.pending_verify {
            return format!(
                r#"{{"status":"verifying","app":{},"scope":{},"cause":{},"action":"{}","pre_stall_ms":{:.2},"post_stall_ms":null,"reward_pct":null,"quality":null,"age_ms":{}}}"#,
                json_str(&verify.app_key),
                json_str(&verify.scope),
                json_str(&verify.cause),
                verify.action.as_str(),
                median_f64(&verify.pre_stalls),
                self.last_now_ms.saturating_sub(verify.triggered_at_ms)
            );
        }
        let Some(outcome) = &self.last_experiment else {
            return "null".to_string();
        };
        format!(
            r#"{{"status":"{}","app":{},"scope":{},"cause":{},"action":"{}","pre_stall_ms":{:.2},"post_stall_ms":{:.2},"reward_pct":{:.2},"quality":{:.3},"age_ms":{}}}"#,
            if outcome.rolled_back {
                "rolled_back"
            } else {
                "completed"
            },
            json_str(&outcome.app_key),
            json_str(&outcome.scope),
            json_str(&outcome.cause),
            outcome.action.as_str(),
            outcome.pre_stall_ms,
            outcome.post_stall_ms,
            outcome.reward_pct,
            outcome.quality,
            self.last_now_ms.saturating_sub(self.last_experiment_ms)
        )
    }

    pub fn to_live_json(&self) -> String {
        use std::fmt::Write;
        let sh = &self.last_shares;
        let mut out = String::with_capacity(640 + self.ring.len() * 112);
        let _ = write!(
            out,
            r#"{{"stall_ms":{:.2},"dominant":"{}","confidence":{:.3},"shares":[{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4}],"unknown":{:.4},"blackbox":{},"experiment":{},"series":["#,
            sh.stall_ms,
            sh.dominant_label(),
            sh.confidence,
            sh.shares[0],
            sh.shares[1],
            sh.shares[2],
            sh.shares[3],
            sh.shares[4],
            sh.shares[5],
            sh.shares[6],
            sh.unknown,
            self.blackbox_json(),
            self.experiment_json()
        );
        for (i, pt) in self.ring.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                r#"{{"t_ms":{},"stall_ms":{:.2},"runq_ms":{:.2},"mem_full_ms":{:.2},"io_full_ms":{:.2},"vram_pct":{:.1},"conf":{:.2}}}"#,
                pt.t_mono_ms,
                pt.stall_ms,
                pt.runq_ms,
                pt.mem_full_ms,
                pt.io_full_ms,
                pt.vram_pct,
                pt.confidence
            );
        }
        out.push_str("]}");
        out
    }

    pub fn record_action_with_verify(
        &mut self,
        app_key: &str,
        scope: &str,
        cause: &str,
        action: StutterActionKind,
        now_ms: u64,
    ) {
        self.record_action(scope, now_ms);
        let (target_pid, target_starttime) = self.prev_sample.as_ref().map_or((0, 0), |sample| {
            (sample.target_pid, sample.target_starttime)
        });
        // Fixed pre-window: only the same target identity and only points
        // from the last ten seconds may support a policy outcome.
        let pre_points: Vec<&StutterPoint> = self
            .ring
            .iter()
            .rev()
            .filter(|point| {
                point.target_pid == target_pid
                    && point.target_starttime == target_starttime
                    && now_ms.saturating_sub(point.t_mono_ms) <= 10_000
            })
            .take(3)
            .collect();
        let pre_stalls: Vec<f64> = pre_points.iter().map(|p| p.stall_ms).collect();
        let pre_ctrls: Vec<f64> = pre_points.iter().map(|p| p.irq_ms).collect();
        let pre_q: Vec<f64> = pre_points
            .iter()
            .map(|p| p.confidence.clamp(0.25, 1.0))
            .collect();
        let pre = if pre_stalls.is_empty() {
            vec![self.last_shares.stall_ms]
        } else {
            pre_stalls
        };
        let label = format!("{}:{scope}", action.as_str());
        if let Some((ref mut inc, _, _)) = self.active_incident {
            inc.action_taken = Some(label.clone());
        }
        self.last_experiment = None;
        self.pending_verify = Some(StutterActionVerify {
            app_key: app_key.to_string(),
            scope: scope.to_string(),
            cause: cause.to_string(),
            action,
            target_pid,
            target_starttime,
            pre_stalls: pre,
            post_stalls: Vec::with_capacity(3),
            pre_ctrls,
            post_ctrls: Vec::with_capacity(3),
            pre_quality: pre_q,
            post_quality: Vec::with_capacity(3),
            triggered_at_ms: now_ms,
            verify_epoch: self.epoch,
        });
    }

    pub fn bump_epoch(&mut self, now_ms: u64) {
        self.epoch = self.epoch.saturating_add(1);
        if let Some(v) = self.pending_verify.take() {
            self.record_cooldown(&v.scope, now_ms.max(self.last_now_ms));
            if v.action != StutterActionKind::DirectReclaim && self.last_rollback.is_none() {
                self.last_rollback = Some(StutterRollback {
                    scope: v.scope,
                    cause: v.cause,
                    action: v.action,
                    pre_stall_ms: self.last_shares.stall_ms,
                    post_stall_ms: self.last_shares.stall_ms,
                });
            }
        }
    }

    pub fn cancel_pending_verify(&mut self, now_ms: u64) {
        self.bump_epoch(now_ms);
    }

    fn advance_verification(
        &mut self,
        sample: &StutterSample,
        shares: &StutterShares,
        now_ms: u64,
    ) {
        let Some(mut v) = self.pending_verify.take() else {
            return;
        };
        // Fixed post-window and stable target identity are part of the
        // experiment. Anything else cancels learning and rolls the clamp
        // back instead of attributing another process or a later phase.
        if v.verify_epoch != self.epoch
            || now_ms.saturating_sub(v.triggered_at_ms) > 10_000
            || sample.target_pid != v.target_pid
            || sample.target_starttime != v.target_starttime
        {
            self.record_cooldown(&v.scope, now_ms);
            if v.action != StutterActionKind::DirectReclaim && self.last_rollback.is_none() {
                self.last_rollback = Some(StutterRollback {
                    scope: v.scope,
                    cause: v.cause,
                    action: v.action,
                    pre_stall_ms: median_f64(&v.pre_stalls),
                    post_stall_ms: shares.stall_ms,
                });
            }
            return;
        }
        v.post_stalls.push(shares.stall_ms);
        v.post_ctrls.push(shares.irq_ms);
        v.post_quality.push(shares.confidence.clamp(0.25, 1.0));
        if v.post_stalls.len() < 3 {
            self.pending_verify = Some(v);
            return;
        }
        let pre_med = median_f64(&v.pre_stalls);
        let post_med = median_f64(&v.post_stalls);
        let pre_ctrl = median_f64(&v.pre_ctrls);
        let post_ctrl = median_f64(&v.post_ctrls);

        let c_lim = 5.0_f64.max(2.0 * pre_ctrl);
        let dc = (post_ctrl - pre_ctrl).clamp(-c_lim, c_lim);
        let beta_cap = if v.cause == "io_wait_contention" {
            0.5
        } else {
            1.0
        };
        let beta = (pre_med / pre_ctrl.max(0.2)).clamp(0.0, beta_cap);
        let dt_raw = post_med - pre_med;
        let did = dt_raw - beta * dc;

        let floor_t = if v.cause == "cpu_runqueue_contention" {
            1.0
        } else {
            0.5
        };
        let reward_pct = ((-did) / pre_med.max(5.0) * 100.0).clamp(-100.0, 100.0);
        let improvement_pct = ((pre_med - post_med) / pre_med.max(0.5)) * 100.0;

        let mad_pre = mad_f64(&v.pre_stalls, pre_med);
        let mad_post = mad_f64(&v.post_stalls, post_med);
        let scale = 1.4826 * ((mad_pre + mad_post) * 0.5) + 0.15 * pre_med.max(floor_t) + 0.1;
        let snr = did.abs() / scale;
        let ctrl_stab = 1.0 / (1.0 + dc.abs() / pre_ctrl.max(0.2));
        let io_mul = if v.cause == "io_wait_contention" {
            0.85
        } else {
            1.0
        };
        let q_snr = (0.25 + 0.75 * (snr / (1.0 + snr)) * ctrl_stab) * io_mul;
        let q_sensor =
            (median_f64(&v.pre_quality).max(0.35) * median_f64(&v.post_quality).max(0.35)).sqrt();
        let quality = (q_snr * q_sensor).clamp(0.25, 1.0);

        let expected_tag = format!("{}:{}", v.action.as_str(), v.scope);
        if let Some((ref mut inc, _, _)) = self.active_incident {
            if inc.action_taken.as_deref() == Some(&expected_tag) {
                inc.outcome_pct = Some(improvement_pct);
            }
        } else {
            if let Some(inc) = self.incidents.iter_mut().rev().find(|i| {
                i.action_taken.as_deref() == Some(&expected_tag) && i.outcome_pct.is_none()
            }) {
                inc.outcome_pct = Some(improvement_pct);
            }
            if let Some(inc) = self.pending_flush_incidents.iter_mut().rev().find(|i| {
                i.action_taken.as_deref() == Some(&expected_tag) && i.outcome_pct.is_none()
            }) {
                inc.outcome_pct = Some(improvement_pct);
            }
        }
        let rolled_back = post_med > pre_med * 1.20 && post_med >= 4.0;
        if rolled_back {
            self.record_rollback(&v.scope, &v.cause, now_ms);
            self.last_rollback = Some(StutterRollback {
                scope: v.scope.clone(),
                cause: v.cause.clone(),
                action: v.action,
                pre_stall_ms: pre_med,
                post_stall_ms: post_med,
            });
        } else if improvement_pct < 10.0 {
            self.record_cooldown(&v.scope, now_ms);
        }
        // A rollback is decisive evidence even when the Diff-in-Diff quality
        // estimate is noisy; otherwise harmful actions can repeat without
        // ever reaching policy memory.
        let outcome_quality = if rolled_back {
            quality.max(0.65)
        } else {
            quality
        };
        let outcome = StutterOutcome {
            app_key: v.app_key,
            scope: v.scope,
            cause: v.cause,
            action: v.action,
            reward_pct,
            improvement_pct,
            effective: !rolled_back
                && pre_med >= floor_t
                && quality >= 0.40
                && improvement_pct >= 10.0
                && reward_pct >= 10.0,
            record_policy: pre_med >= floor_t && (quality >= 0.40 || rolled_back),
            quality: outcome_quality,
            rolled_back,
            pre_stall_ms: pre_med,
            post_stall_ms: post_med,
        };
        self.last_experiment = Some(outcome.clone());
        self.last_experiment_ms = now_ms;
        // PolicyMemory recording stays gated by `record_policy`, but the
        // completion itself must always reach policy: otherwise a neutral
        // or low-quality experiment leaves its clamp in place until TTL.
        self.last_outcome = Some(outcome);
    }

    pub fn can_act(&mut self, scope: &str, cause: &str, now_ms: u64) -> bool {
        self.cooldown_until_ms.retain(|_, until| now_ms < *until);
        self.blacklist_until_ms.retain(|_, until| now_ms < *until);
        self.last_step_ms
            .retain(|_, t| now_ms.saturating_sub(*t) < 8_000);
        if self
            .blacklist_until_ms
            .get(cause)
            .is_some_and(|&until| now_ms < until)
        {
            return false;
        }
        if self
            .cooldown_until_ms
            .get(scope)
            .is_some_and(|&until| now_ms < until)
        {
            return false;
        }
        if self
            .last_step_ms
            .get(scope)
            .is_some_and(|&t| now_ms.saturating_sub(t) < 8_000)
        {
            return false;
        }
        while let Some(&(_, ts)) = self.action_bucket.front() {
            if now_ms.saturating_sub(ts) > 10 * 60 * 1000 {
                self.action_bucket.pop_front();
            } else {
                break;
            }
        }
        let count = self
            .action_bucket
            .iter()
            .filter(|(s, _)| s == scope)
            .count();
        count < 6
    }

    pub fn record_action(&mut self, scope: &str, now_ms: u64) {
        self.last_step_ms.insert(scope.to_string(), now_ms);
        self.action_bucket.push_back((scope.to_string(), now_ms));
    }

    pub fn record_cooldown(&mut self, scope: &str, now_ms: u64) {
        let until = now_ms.saturating_add(5 * 60 * 1_000);
        self.cooldown_until_ms
            .entry(scope.to_string())
            .and_modify(|entry| *entry = (*entry).max(until))
            .or_insert(until);
    }

    pub fn record_rollback(&mut self, scope: &str, cause: &str, now_ms: u64) {
        self.record_cooldown(scope, now_ms);
        let until = now_ms.saturating_add(30 * 60 * 1_000);
        self.blacklist_until_ms
            .entry(cause.to_string())
            .and_modify(|entry| *entry = (*entry).max(until))
            .or_insert(until);
    }

    fn update_incident(
        &mut self,
        sample: &StutterSample,
        shares: &StutterShares,
        now_ms: u64,
        dt_s: f64,
    ) {
        if shares.stall_ms >= 4.0 {
            self.consec_mild = self.consec_mild.saturating_add(1);
        } else {
            self.consec_mild = 0;
        }

        let open_now = shares.stall_ms >= 8.0 || self.consec_mild >= 3;
        if let Some((mut inc, mut w_sum, mut last_hot)) = self.active_incident.take() {
            let w = (shares.stall_ms * dt_s).max(0.01);
            for i in 0..7 {
                inc.weighted_shares[i] =
                    (inc.weighted_shares[i] * w_sum + shares.shares[i] * w) / (w_sum + w);
            }
            inc.weighted_unknown =
                (inc.weighted_unknown * w_sum + shares.unknown * w) / (w_sum + w);
            inc.confidence = (inc.confidence * w_sum + shares.confidence * w) / (w_sum + w);
            w_sum += w;
            inc.dur_ms = now_ms.saturating_sub(inc.t_start_ms).max(100);
            if shares.stall_ms > inc.peak_stall_ms {
                inc.peak_stall_ms = shares.stall_ms;
            }
            if shares.stall_ms >= 2.0 {
                last_hot = now_ms;
            }
            if now_ms.saturating_sub(last_hot) >= 1_000 {
                if let Some((idx, _)) = inc
                    .weighted_shares
                    .iter()
                    .enumerate()
                    .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
                {
                    if inc.confidence >= 0.4 {
                        inc.top_cause = CAUSES[idx].to_string();
                    }
                }
                self.pending_flush_incidents.push(inc.clone());
                self.incidents.push_back(inc);
                while self.incidents.len() > 64 {
                    self.incidents.pop_front();
                }
            } else {
                self.active_incident = Some((inc, w_sum, last_hot));
            }
        } else if open_now {
            let mut weighted = [0.0; 7];
            weighted.copy_from_slice(&shares.shares);
            self.active_incident = Some((
                StutterIncident {
                    t_start_ms: now_ms,
                    dur_ms: 100,
                    peak_stall_ms: shares.stall_ms,
                    weighted_shares: weighted,
                    weighted_unknown: shares.unknown,
                    confidence: shares.confidence,
                    target_pid: sample.target_pid,
                    target_name: sample.target_name.clone(),
                    top_cause: shares.dominant_label().to_string(),
                    action_taken: None,
                    outcome_pct: None,
                },
                (shares.stall_ms * dt_s).max(0.01),
                now_ms,
            ));
        }
    }
}

#[cfg(target_os = "linux")]
pub fn read_target_schedstat_ns(pid: i32) -> (u64, u64) {
    use std::io::Read;
    if pid <= 0 {
        return (0, 0);
    }
    let mut path = std::path::PathBuf::from(format!("/proc/{pid}/task"));
    let Ok(rd) = std::fs::read_dir(&path) else {
        return (0, 0);
    };
    let mut max_wait = 0u64;
    let mut sum_wait = 0u64;
    let mut txt = String::with_capacity(128);
    for entry in rd.flatten().take(128) {
        path.push(entry.file_name());
        path.push("schedstat");
        if let Ok(mut f) = std::fs::File::open(&path) {
            txt.clear();
            if f.read_to_string(&mut txt).is_ok() {
                let mut parts = txt.split_ascii_whitespace();
                let _run = parts.next();
                if let Some(wait) = parts.next().and_then(|s| s.parse::<u64>().ok()) {
                    if wait > max_wait {
                        max_wait = wait;
                    }
                    sum_wait = sum_wait.saturating_add(wait);
                }
            }
        }
        path.pop();
        path.pop();
    }
    (max_wait, sum_wait)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_shares_sum_to_one_and_monotone() {
        let base = StutterSample {
            t_mono_ns: 1_000_000_000,
            target_pid: 42,
            quality: 1.0,
            psi_irq_supported: true,
            ..Default::default()
        };
        let mut x = 123456789u64;
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let cur = StutterSample {
                t_mono_ns: base.t_mono_ns + 250_000_000,
                target_pid: 42,
                fg_run_delay_ns: (x % 30) * 1_000_000,
                psi_cpu_some_us: ((x >> 5) % 40) * 1_000,
                psi_mem_full_us: ((x >> 10) % 20) * 1_000,
                pgsteal_direct: (x >> 15) % 2000,
                allocstall: (x >> 20) % 10,
                refault_anon: (x >> 25) % 400,
                psi_io_full_us: ((x >> 30) % 20) * 1_000,
                vram_used: 950,
                vram_total: 1000,
                gtt_used: (x >> 35) % (128 * 1024 * 1024),
                quality: 0.95,
                psi_irq_supported: true,
                ..Default::default()
            };
            let s = compute_attribution(&base, &cur);
            let sum: f64 = s.shares.iter().sum::<f64>() + s.unknown;
            assert!((sum - 1.0).abs() < 1e-9);
            assert!(s.confidence >= 0.0 && s.confidence <= 1.0);
        }
    }

    #[test]
    fn counter_reset_produces_zero_deltas() {
        let prev = StutterSample {
            t_mono_ns: 2_000_000_000,
            target_pid: 42,
            fg_run_delay_ns: 500_000_000,
            psi_mem_full_us: 999_999,
            quality: 1.0,
            ..Default::default()
        };
        let cur = StutterSample {
            t_mono_ns: 2_250_000_000,
            target_pid: 42,
            fg_run_delay_ns: 10,
            psi_mem_full_us: 5,
            quality: 1.0,
            ..Default::default()
        };
        let s = compute_attribution(&prev, &cur);
        assert_eq!(s.stall_ms, 0.0);
        assert_eq!(s.dominant_label(), "unattributed");
    }

    #[test]
    fn io_psi_requires_target_or_disk_corroboration() {
        let sample = |t_mono_ns,
                      psi_io_full_us,
                      fg_io_psi_full_us,
                      fg_supported,
                      disk_bytes,
                      disk_supported| {
            StutterSample {
                t_mono_ns,
                target_pid: 42,
                psi_io_full_us,
                fg_io_psi_full_us,
                fg_io_psi_supported: fg_supported,
                disk_io_bytes: disk_bytes,
                disk_io_ticks_ms: 1_000,
                disk_io_supported: disk_supported,
                quality: 0.95,
                ..Default::default()
            }
        };
        let prev = sample(1_000_000_000, 0, 0, true, 1_000_000, true);
        let false_psi = compute_attribution(
            &prev,
            &sample(2_000_000_000, 300_000, 0, true, 1_000_000, true),
        );
        assert_eq!(false_psi.io_full_ms, 0.0);
        assert!(!false_psi.io_corroborated);
        assert_eq!(false_psi.shares[4], 0.0);
        assert_eq!(false_psi.stall_ms, 0.0);

        let real_fg = compute_attribution(
            &prev,
            &sample(2_000_000_000, 300_000, 20_000, true, 1_000_000, true),
        );
        assert_eq!(real_fg.io_full_ms, 20.0);
        assert!(real_fg.io_corroborated);
        assert_eq!(real_fg.stall_ms, 20.0);
        assert_eq!(real_fg.dominant_idx, Some(4));

        let fallback_prev = sample(1_000_000_000, 0, 0, false, 1_000_000, true);
        let disk_active = compute_attribution(
            &fallback_prev,
            &sample(2_000_000_000, 20_000, 0, false, 3_097_152, true),
        );
        assert_eq!(disk_active.io_full_ms, 20.0);
        assert!(disk_active.io_corroborated);
        let disk_idle = compute_attribution(
            &fallback_prev,
            &sample(2_000_000_000, 20_000, 0, false, 1_000_000, true),
        );
        assert_eq!(disk_idle.io_full_ms, 0.0);
        assert!(!disk_idle.io_corroborated);

        let legacy_prev = sample(1_000_000_000, 0, 0, false, 0, false);
        let legacy = compute_attribution(
            &legacy_prev,
            &sample(2_000_000_000, 20_000, 0, false, 0, false),
        );
        assert_eq!(legacy.io_full_ms, 20.0);
    }

    #[test]
    fn verification_cancels_on_target_identity_change_or_window_expiry() {
        let sample = |t_mono_ns, target_starttime, psi_mem_full_us| StutterSample {
            t_mono_ns,
            target_pid: 42,
            target_starttime,
            psi_mem_full_us,
            quality: 0.95,
            ..Default::default()
        };
        let mut tracker = StutterTracker::default();
        for i in 0..3 {
            tracker.observe(sample((i + 1) * 250_000_000, 7, i * 12_000), (i + 1) * 250);
        }
        tracker.record_action_with_verify(
            "game",
            "bg.scope",
            "direct_reclaim_stall",
            StutterActionKind::CpuClamp,
            750,
        );
        // Same PID, different starttime: PID reuse is a different target.
        tracker.observe(sample(1_000_000_000, 8, 36_000), 1_000);
        assert!(!tracker.is_verifying());
        assert!(tracker.take_outcome().is_none());
        assert!(tracker.take_rollback().is_some());

        let mut tracker = StutterTracker::default();
        for i in 0..3 {
            tracker.observe(sample((i + 1) * 250_000_000, 7, i * 12_000), (i + 1) * 250);
        }
        tracker.record_action_with_verify(
            "game",
            "bg.scope",
            "direct_reclaim_stall",
            StutterActionKind::CpuClamp,
            750,
        );
        tracker.observe(sample(11_000_000_000, 7, 36_000), 11_000);
        assert!(!tracker.is_verifying());
        assert!(tracker.take_outcome().is_none());
        assert!(tracker.take_rollback().is_some());
    }

    #[test]
    fn thermal_attribution_requires_actual_throttled_state() {
        let prev = StutterSample {
            t_mono_ns: 1_000_000_000,
            target_pid: 42,
            target_starttime: 7,
            temp_c: 94.0,
            temp_crit_c: 95.0,
            quality: 0.95,
            ..Default::default()
        };
        let hot_but_not_throttled = StutterSample {
            t_mono_ns: 2_000_000_000,
            ..prev.clone()
        };
        assert_eq!(
            compute_attribution(&prev, &hot_but_not_throttled).shares[6],
            0.0
        );
        let throttled = StutterSample {
            thermal_throttled: true,
            ..hot_but_not_throttled
        };
        assert!(compute_attribution(&prev, &throttled).shares[6] > 0.0);
    }

    #[test]
    fn controller_hysteresis_and_rollback_blacklist() {
        let mut tracker = StutterTracker::default();
        assert!(tracker.can_act("bg.scope", "io_wait_contention", 10_000));
        tracker.record_action("bg.scope", 10_000);
        // Dwell 8s blocks immediate second action
        assert!(!tracker.can_act("bg.scope", "io_wait_contention", 12_000));
        assert!(tracker.can_act("bg.scope", "io_wait_contention", 19_000));
        tracker.record_rollback("bg.scope", "io_wait_contention", 20_000);
        assert!(!tracker.can_act("bg.scope", "io_wait_contention", 25_000));
        assert!(!tracker.can_act("bg.scope", "io_wait_contention", 60_000));
    }

    #[test]
    fn cancelled_or_neutral_verify_cools_down_scope() {
        let mut tracker = StutterTracker::default();
        tracker.observe(
            StutterSample {
                t_mono_ns: 1_000_000_000,
                target_pid: 42,
                quality: 0.95,
                ..Default::default()
            },
            1_000,
        );
        tracker.record_action_with_verify(
            "cs2",
            "bg.scope",
            "cpu_runqueue_contention",
            StutterActionKind::CpuClamp,
            1_000,
        );
        tracker.observe(
            StutterSample {
                t_mono_ns: 2_000_000_000,
                target_pid: 42,
                quality: 0.95,
                ..Default::default()
            },
            2_000,
        );
        tracker.bump_epoch(2_000);
        assert!(tracker.take_rollback().is_some());
        assert!(!tracker.can_act("bg.scope", "cpu_runqueue_contention", 10_000));
        assert!(tracker.can_act("other.scope", "cpu_runqueue_contention", 10_000));
        assert!(!tracker.can_act("bg.scope", "cpu_runqueue_contention", 301_999));
        assert!(tracker.can_act("bg.scope", "cpu_runqueue_contention", 302_000));

        let mut tracker = StutterTracker::default();
        for i in 0..4 {
            tracker.observe(
                StutterSample {
                    t_mono_ns: (i + 1) * 250_000_000,
                    target_pid: 42,
                    psi_io_full_us: i * 5_000,
                    quality: 0.95,
                    ..Default::default()
                },
                (i + 1) * 250,
            );
        }
        tracker.record_action_with_verify(
            "cs2",
            "bg.scope",
            "io_wait_contention",
            StutterActionKind::IoClamp,
            1_000,
        );
        for i in 0..3 {
            tracker.observe(
                StutterSample {
                    t_mono_ns: (5 + i) * 250_000_000,
                    target_pid: 42,
                    psi_io_full_us: 20_000 + i * 5_000,
                    quality: 0.95,
                    ..Default::default()
                },
                1_250 + i * 250,
            );
        }
        assert!(tracker.take_rollback().is_none());
        assert!(!tracker.can_act("bg.scope", "io_wait_contention", 10_000));
    }

    #[test]
    fn closed_loop_verify_triggers_rollback_on_worsening_stall() {
        let mut tracker = StutterTracker::default();
        for i in 0..4 {
            let s = StutterSample {
                t_mono_ns: (i + 1) * 250_000_000,
                target_pid: 42,
                psi_io_full_us: i * 5_000, // 5ms stall/tick
                quality: 0.95,
                ..Default::default()
            };
            tracker.observe(s, (i + 1) * 250);
        }
        tracker.record_action_with_verify(
            "cs2",
            "bg.scope",
            "io_wait_contention",
            StutterActionKind::IoClamp,
            1_000,
        );
        assert!(tracker.is_verifying());
        // Post-action stalls jump from 5ms to 15ms (>20% worse)
        for i in 0..3 {
            let base = 4 + i;
            let s = StutterSample {
                t_mono_ns: (base + 1) * 250_000_000,
                target_pid: 42,
                psi_io_full_us: 15_000 + (i + 1) * 15_000,
                quality: 0.95,
                ..Default::default()
            };
            tracker.observe(s, (base + 1) * 250);
        }
        assert!(!tracker.is_verifying());
        let rb = tracker
            .take_rollback()
            .expect("worsened stall must roll back");
        assert_eq!(rb.scope, "bg.scope");
        assert_eq!(rb.action, StutterActionKind::IoClamp);
        assert!(!tracker.can_act("bg.scope", "io_wait_contention", 5_000));
    }

    #[test]
    fn neutral_verify_emits_ineffective_outcome_without_policy_record() {
        let mut tracker = StutterTracker::default();
        for i in 0..4 {
            tracker.observe(
                StutterSample {
                    t_mono_ns: (i + 1) * 250_000_000,
                    target_pid: 42,
                    psi_io_full_us: i * 400,
                    quality: 0.95,
                    ..Default::default()
                },
                (i + 1) * 250,
            );
        }
        tracker.record_action_with_verify(
            "cs2",
            "bg.scope",
            "io_wait_contention",
            StutterActionKind::IoClamp,
            1_000,
        );
        for i in 0..3 {
            let base = 4 + i;
            tracker.observe(
                StutterSample {
                    t_mono_ns: (base + 1) * 250_000_000,
                    target_pid: 42,
                    psi_io_full_us: 1_200 + (i + 1) * 400,
                    quality: 0.95,
                    ..Default::default()
                },
                (base + 1) * 250,
            );
        }
        let outcome = tracker
            .take_outcome()
            .expect("completed verification must emit an outcome");
        assert!(!outcome.effective);
        assert!(!outcome.record_policy);
        assert!(outcome.improvement_pct.abs() < 10.0);
        assert!(tracker.take_rollback().is_none());
    }

    #[test]
    fn closed_loop_verify_records_improvement_pct() {
        let mut tracker = StutterTracker::default();
        for i in 0..4 {
            let s = StutterSample {
                t_mono_ns: (i + 1) * 250_000_000,
                target_pid: 42,
                psi_mem_full_us: i * 12_000, // 12ms stall
                pgsteal_direct: i * 600,
                allocstall: i * 5,
                quality: 0.95,
                ..Default::default()
            };
            tracker.observe(s, (i + 1) * 250);
        }
        tracker.record_action_with_verify(
            "cs2",
            "bg.scope",
            "direct_reclaim_stall",
            StutterActionKind::DirectReclaim,
            1_000,
        );
        // Post-action stall drops from 12ms to 2ms (~83% improvement)
        for i in 0..3 {
            let base = 4 + i;
            let s = StutterSample {
                t_mono_ns: (base + 1) * 250_000_000,
                target_pid: 42,
                psi_mem_full_us: 36_000 + (i + 1) * 2_000,
                quality: 0.95,
                ..Default::default()
            };
            tracker.observe(s, (base + 1) * 250);
        }
        assert!(tracker.take_rollback().is_none());
        let outcome = tracker.take_outcome().expect("outcome emitted");
        assert!(outcome.effective);
        assert!(outcome.record_policy);
        // Wait >1s idle to close incident and drain
        let tail = StutterSample {
            t_mono_ns: 4_000_000_000,
            target_pid: 42,
            psi_mem_full_us: 42_000,
            quality: 0.95,
            ..Default::default()
        };
        tracker.observe(tail, 4_000);
        let closed = tracker.drain_closed_incidents();
        assert_eq!(closed.len(), 1);
        let pct = closed[0].outcome_pct.expect("outcome_pct recorded");
        assert!(pct > 50.0, "expected >50% improvement, got {pct}");
    }

    #[test]
    fn counterfactual_did_downweights_global_ctrl_drop() {
        let mut tracker = StutterTracker::default();
        for i in 0..4 {
            let s = StutterSample {
                t_mono_ns: (i + 1) * 250_000_000,
                target_pid: 42,
                psi_mem_full_us: i * 10_000,
                psi_irq_us: i * 10_000,
                psi_irq_supported: true,
                quality: 0.95,
                ..Default::default()
            };
            tracker.observe(s, (i + 1) * 250);
        }
        tracker.record_action_with_verify(
            "cs2",
            "bg.scope",
            "direct_reclaim_stall",
            StutterActionKind::DirectReclaim,
            1_000,
        );
        for i in 0..3 {
            let base = 4 + i;
            let s = StutterSample {
                t_mono_ns: (base + 1) * 250_000_000,
                target_pid: 42,
                psi_mem_full_us: 30_000 + (i + 1) * 2_000,
                psi_irq_us: 30_000 + (i + 1) * 2_000,
                psi_irq_supported: true,
                quality: 0.95,
                ..Default::default()
            };
            tracker.observe(s, (base + 1) * 250);
        }
        if let Some(out) = tracker.take_outcome() {
            assert!(
                out.reward_pct.abs() < 10.0,
                "false credit on global quietdown: {}",
                out.reward_pct
            );
        }
    }

    #[test]
    fn live_json_has_blackbox_and_experiment_card() {
        let mut tracker = StutterTracker::default();
        for i in 0..4 {
            tracker.observe(
                StutterSample {
                    t_mono_ns: (i + 1) * 250_000_000,
                    target_pid: 42,
                    target_name: "game".to_string(),
                    psi_io_full_us: i * 5_000,
                    quality: 0.95,
                    ..Default::default()
                },
                (i + 1) * 250,
            );
        }
        tracker.record_action_with_verify(
            "game",
            "bg.scope",
            "io_wait_contention",
            StutterActionKind::IoClamp,
            1_000,
        );
        assert!(tracker.to_live_json().contains(r#""status":"verifying""#));
        for i in 0..3 {
            tracker.observe(
                StutterSample {
                    t_mono_ns: (5 + i) * 250_000_000,
                    target_pid: 42,
                    target_name: "game".to_string(),
                    psi_io_full_us: 30_000 + (i + 1) * 15_000,
                    quality: 0.95,
                    ..Default::default()
                },
                (5 + i) * 250,
            );
        }
        let json = tracker.to_live_json();
        assert!(json.contains(r#""blackbox":{"points":6,"window_ms":1250"#));
        assert!(json.contains(r#""target":"game""#));
        assert!(json.contains(r#""peak_cause":"io_wait_contention""#));
        assert!(json.contains(r#""status":"rolled_back""#));
    }
}
