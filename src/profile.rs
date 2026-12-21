use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn os_pid() -> u32 {
    std::process::id()
}

// The publisher moves the prepared file into place. On failure, remove the
// staging name if it still exists.
pub(crate) fn stage_file(
    path: &Path,
    mode: u32,
    prepare: impl FnOnce(&mut File) -> io::Result<()>,
    publish: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;

    let (tmp, mut file) = loop {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(".syszen.tmp.{}.{id}", os_pid()));
        match options.open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let prepared = prepare(&mut file);
    drop(file);
    prepared
        .and_then(|()| publish(&tmp))
        .map_err(|error| remove_failed_stage(&tmp, error))
}

pub(crate) fn remove_failed_stage(path: &Path, cause: io::Error) -> io::Error {
    match fs::remove_file(path) {
        Ok(()) => cause,
        Err(error) if error.kind() == io::ErrorKind::NotFound => cause,
        Err(error) => io::Error::new(
            cause.kind(),
            format!("{cause}; cannot remove {}: {error}", path.display()),
        ),
    }
}

const MAX_PROFILES: usize = 128;
const MAX_POLICY_CELLS_PER_APP: usize = 32;
const HALF_LIFE_DAYS: f64 = 21.0;

fn sanitize_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(48)
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyCell {
    pub cause: String,
    pub action: String,
    pub weight: f64,
    pub mean_reward: f64,
    pub m2: f64,
    pub alpha: f64,
    pub beta: f64,
    pub consecutive_failures: u8,
    pub decisive_failures: u32,
    pub escalation_level: u8,
    pub distinct_sessions: u32,
    pub last_seen_unix: u64,
    pub cooldown_until_unix: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyDecision {
    pub allow: bool,
    pub escalation_level: u8,
    pub state: &'static str,
    pub reason: String,
}

impl PolicyCell {
    pub fn new(cause: &str, action: &str, now_unix: u64) -> Self {
        Self {
            cause: sanitize_token(cause),
            action: sanitize_token(action),
            weight: 0.0,
            mean_reward: 0.0,
            m2: 0.0,
            alpha: 1.0,
            beta: 1.0,
            consecutive_failures: 0,
            decisive_failures: 0,
            escalation_level: 0,
            distinct_sessions: 1,
            last_seen_unix: now_unix,
            cooldown_until_unix: 0,
        }
    }

    pub fn decay_to(&mut self, now_unix: u64) {
        if now_unix <= self.last_seen_unix || self.last_seen_unix == 0 {
            return;
        }
        let dt_days = (now_unix.saturating_sub(self.last_seen_unix) as f64 / 86_400.0).min(365.0);
        let gamma = (-std::f64::consts::LN_2 * dt_days / HALF_LIFE_DAYS).exp();
        self.weight *= gamma;
        self.m2 *= gamma;
        self.alpha = 1.0 + (self.alpha - 1.0) * gamma;
        self.beta = 1.0 + (self.beta - 1.0) * gamma;
    }

    pub fn shrunk_mean(&self) -> f64 {
        const W0: f64 = 2.0;
        self.mean_reward * self.weight / (self.weight + W0)
    }

    pub fn sigma(&self) -> f64 {
        let s = if self.weight > 1.0 && self.m2 > 0.0 {
            (self.m2 / (self.weight - 1.0)).sqrt()
        } else {
            25.0
        };
        s.clamp(5.0, 50.0)
    }

    pub fn posterior_se(&self) -> f64 {
        let tau = 15.0_f64;
        let sig = self.sigma();
        let prec = (1.0 / (tau * tau)) + (self.weight / (sig * sig));
        (1.0 / prec).sqrt()
    }

    pub fn lcb(&self) -> f64 {
        self.shrunk_mean() - 1.28 * self.posterior_se()
    }

    pub fn ucb(&self) -> f64 {
        self.shrunk_mean() + 1.28 * self.posterior_se()
    }

    pub fn p_success(&self) -> f64 {
        let d = self.alpha + self.beta;
        if d > 0.0 {
            self.alpha / d
        } else {
            0.5
        }
    }

    pub fn state_label(&self, now_unix: u64) -> &'static str {
        if now_unix < self.cooldown_until_unix {
            "suppressed"
        } else if self.cooldown_until_unix > 0 {
            "probation"
        } else if self.shrunk_mean() < -5.0 && self.ucb() >= 0.0 {
            "restricted"
        } else if self.weight >= 2.85 && self.lcb() > 8.0 && self.p_success() >= 0.65 {
            "trusted"
        } else {
            "learning"
        }
    }

    pub fn decision(&self, now_unix: u64) -> PolicyDecision {
        if now_unix < self.cooldown_until_unix {
            return PolicyDecision {
                allow: false,
                escalation_level: 0,
                state: "suppressed",
                reason: format!(
                    "suppressed (shrunk={:.1}%, UCB={:.1}%, failures={})",
                    self.shrunk_mean(),
                    self.ucb(),
                    self.decisive_failures
                ),
            };
        }
        if self.cooldown_until_unix > 0 {
            return PolicyDecision {
                allow: true,
                escalation_level: 0,
                state: "probation",
                reason: "post-cooldown single small-dose probation".to_string(),
            };
        }
        if self.shrunk_mean() < -5.0 && self.ucb() >= 0.0 {
            return PolicyDecision {
                allow: true,
                escalation_level: 0,
                state: "restricted",
                reason: "uncertain negative trend; capped at lowest dose".to_string(),
            };
        }
        PolicyDecision {
            allow: true,
            escalation_level: self.escalation_level,
            state: self.state_label(now_unix),
            reason: format!(
                "LCB={:+.1}%, p_ok={:.0}%, W={:.1}",
                self.lcb(),
                self.p_success() * 100.0,
                self.weight
            ),
        }
    }

    pub fn observe_outcome(
        &mut self,
        reward_pct: f64,
        quality: f64,
        now_unix: u64,
        new_session: bool,
    ) {
        self.decay_to(now_unix);
        let q = quality.clamp(0.1, 1.0);
        let reward = reward_pct.clamp(-100.0, 100.0);
        let was_probation = self.cooldown_until_unix > 0 && now_unix >= self.cooldown_until_unix;

        let w_new = self.weight + q;
        let delta = reward - self.mean_reward;
        self.mean_reward += delta * q / w_new;
        self.m2 += q * delta * (reward - self.mean_reward);
        self.weight = w_new;

        if now_unix > self.last_seen_unix {
            if new_session || now_unix.saturating_sub(self.last_seen_unix) >= 4 * 3600 {
                self.distinct_sessions = self.distinct_sessions.saturating_add(1);
            }
            self.last_seen_unix = now_unix;
        }

        if reward >= 5.0 {
            self.alpha += q;
            self.consecutive_failures = 0;
            if was_probation {
                self.cooldown_until_unix = 0;
            }
        } else if reward <= -5.0 {
            self.beta += q;
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.decisive_failures = self.decisive_failures.saturating_add(1);
            self.escalation_level = 0;
            if was_probation {
                self.cooldown_until_unix = now_unix.saturating_add(30 * 86_400);
                return;
            }
        } else {
            self.consecutive_failures = 0;
        }

        if self.weight >= 1.25
            && self.decisive_failures >= 2
            && self.shrunk_mean() < -5.0
            && self.ucb() < 0.0
        {
            self.cooldown_until_unix = now_unix.saturating_add(14 * 86_400);
            self.escalation_level = 0;
            return;
        }

        if self.weight >= 2.85
            && self.lcb() > 8.0
            && self.p_success() >= 0.65
            && self.consecutive_failures == 0
            && self.distinct_sessions >= 3
        {
            self.escalation_level = (self.escalation_level + 1).min(2);
        }
    }

    fn encode(&self) -> String {
        format!(
            "{}:{}:{:.3}:{:.3}:{:.3}:{:.3}:{:.3}:{}:{}:{}:{}:{}",
            self.cause,
            self.action,
            self.weight,
            self.mean_reward,
            self.m2,
            self.alpha,
            self.beta,
            self.consecutive_failures,
            self.decisive_failures,
            self.escalation_level,
            self.distinct_sessions,
            self.last_seen_unix,
        ) + &format!(":{}", self.cooldown_until_unix)
    }

    fn decode(s: &str) -> Option<Self> {
        let p: Vec<&str> = s.split(':').collect();
        if p.len() < 13 {
            return None;
        }
        let cause = sanitize_token(p[0]);
        let action = sanitize_token(p[1]);
        if cause.is_empty() || action.is_empty() {
            return None;
        }
        Some(Self {
            cause,
            action,
            weight: p[2]
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)?,
            mean_reward: p[3].parse::<f64>().ok().filter(|v| v.is_finite())?,
            m2: p[4]
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)?,
            alpha: p[5]
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 1.0)?,
            beta: p[6]
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 1.0)?,
            consecutive_failures: p[7].parse().ok()?,
            decisive_failures: p[8].parse().ok()?,
            escalation_level: p[9].parse::<u8>().ok()?.min(2),
            distinct_sessions: p[10].parse().ok()?,
            last_seen_unix: p[11].parse().ok()?,
            cooldown_until_unix: p[12].parse().ok()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppProfile {
    pub key: String,
    pub ewma_pss_kb: u64,
    pub peak_pss_kb: u64,
    pub samples: u64,
    pub refault_hits: u64,
    pub last_seen_unix: u64,
    pub policies: Vec<PolicyCell>,
    pub extra_cols: Vec<String>,
}

#[derive(Debug, Default)]
pub struct ProfileStore {
    profiles: HashMap<String, AppProfile>,
    dirty: bool,
    policy_version: u64,
}

pub fn profiles_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = crate::config::env_dir("LOCALAPPDATA") {
            return local.join("syszen").join("profiles.tsv");
        }
    }
    if let Some(xdg) = crate::config::env_dir("XDG_STATE_HOME") {
        return xdg.join("syszen/profiles.tsv");
    }
    let home = crate::config::env_dir("HOME").unwrap_or_else(std::env::temp_dir);
    home.join(".local/state/syszen/profiles.tsv")
}

pub fn normalize_app_key(cgroup_or_comm: &str) -> String {
    let tail = cgroup_or_comm
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim();
    if tail.is_empty() {
        return String::new();
    }
    let mut s = tail;
    if let Some(stripped) = s.strip_suffix(".scope") {
        s = stripped;
    } else if let Some(stripped) = s.strip_suffix(".service") {
        s = stripped;
    }
    if let Some(idx) = s.find("steam_app_") {
        let rest = &s[idx..];
        let end = rest[10..]
            .find(|c: char| !c.is_ascii_digit())
            .map_or(rest.len(), |i| 10 + i);
        return rest[..end].to_string();
    }
    if s.contains("org.vinegarhq.Sober") || s.eq_ignore_ascii_case("sober") {
        return "sober".to_string();
    }
    // Strip systemd app launcher prefix + random instance UUID suffix
    for prefix in ["app-cinnamon-", "app-flatpak-", "app-"] {
        if let Some(after) = s.strip_prefix(prefix) {
            if let Some((base, suffix)) = after.rsplit_once('-') {
                if !base.is_empty()
                    && suffix.len() >= 4
                    && suffix.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.')
                {
                    return clean_key(base);
                }
            }
            return clean_key(after);
        }
    }
    clean_key(s)
}

fn clean_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

impl ProfileStore {
    pub fn load_default() -> Self {
        Self::load_from(&profiles_path())
    }

    pub fn load_from(path: &Path) -> Self {
        let mut store = Self::default();
        let Ok(text) = fs::read_to_string(path) else {
            return store;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 6 {
                continue;
            }
            let key = clean_key(parts[0]);
            if key.is_empty() {
                continue;
            }
            let Ok(ewma_pss_kb) = parts[1].parse::<u64>() else {
                continue;
            };
            let Ok(peak_pss_kb) = parts[2].parse::<u64>() else {
                continue;
            };
            let Ok(samples) = parts[3].parse::<u64>() else {
                continue;
            };
            let Ok(refault_hits) = parts[4].parse::<u64>() else {
                continue;
            };
            let Ok(last_seen_unix) = parts[5].parse::<u64>() else {
                continue;
            };
            let mut policies = Vec::new();
            let mut extra_cols = Vec::new();
            for col in &parts[6..] {
                if let Some(body) = col.strip_prefix("pol1=") {
                    for item in body.split(';') {
                        let t = item.trim();
                        if t.is_empty() {
                            continue;
                        }
                        if let Some(cell) = PolicyCell::decode(t) {
                            policies.push(cell);
                        }
                    }
                } else if !col.is_empty() {
                    extra_cols.push((*col).to_string());
                }
            }
            store.profiles.insert(
                key.clone(),
                AppProfile {
                    key,
                    ewma_pss_kb,
                    peak_pss_kb,
                    samples,
                    refault_hits,
                    last_seen_unix,
                    policies,
                    extra_cols,
                },
            );
        }
        store
    }

    pub fn save_atomic(&mut self, path: &Path) -> io::Result<()> {
        self.save_atomic_with_sync(path, File::sync_all)
    }

    fn save_atomic_with_sync(
        &mut self,
        path: &Path,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut rows: Vec<&AppProfile> = self.profiles.values().collect();
        rows.sort_by_key(|a| std::cmp::Reverse(a.last_seen_unix));
        let mut content = String::from(
            "# key\tewma_pss_kb\tpeak_pss_kb\tsamples\trefault_hits\tlast_seen_unix\n",
        );
        for p in rows.into_iter().take(MAX_PROFILES) {
            content.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                p.key, p.ewma_pss_kb, p.peak_pss_kb, p.samples, p.refault_hits, p.last_seen_unix
            ));
            if !p.policies.is_empty() {
                content.push_str("\tpol1=");
                for (i, cell) in p.policies.iter().enumerate() {
                    if i > 0 {
                        content.push(';');
                    }
                    content.push_str(&cell.encode());
                }
            }
            for extra in &p.extra_cols {
                content.push('\t');
                content.push_str(extra);
            }
            content.push('\n');
        }
        stage_file(
            path,
            0o600,
            |file| {
                file.write_all(content.as_bytes())?;
                sync(file)
            },
            |tmp| fs::rename(tmp, path),
        )?;
        self.dirty = false;
        Ok(())
    }

    pub fn observe(&mut self, key: &str, pss_kb: u64, now_unix: u64) {
        if key.is_empty() || pss_kb < 32 * 1024 {
            return;
        }
        let entry = self
            .profiles
            .entry(key.to_string())
            .or_insert_with(|| AppProfile {
                key: key.to_string(),
                ewma_pss_kb: pss_kb,
                peak_pss_kb: pss_kb,
                samples: 0,
                refault_hits: 0,
                last_seen_unix: now_unix,
                policies: Vec::new(),
                extra_cols: Vec::new(),
            });
        if entry.samples == 0 {
            entry.ewma_pss_kb = pss_kb;
        } else {
            // EWMA alpha = 0.2 -> fast tracking without spikes
            entry.ewma_pss_kb = (entry.ewma_pss_kb * 4 + pss_kb) / 5;
        }
        if pss_kb > entry.peak_pss_kb {
            entry.peak_pss_kb = pss_kb;
        }
        entry.samples = entry.samples.saturating_add(1);
        entry.last_seen_unix = now_unix;
        self.dirty = true;
        if self.profiles.len() > MAX_PROFILES + 16 {
            self.prune_oldest();
        }
    }

    pub fn record_policy_outcome(
        &mut self,
        app_key: &str,
        cause: &str,
        action: &str,
        reward_pct: f64,
        quality: f64,
        now_unix: u64,
    ) {
        let key = clean_key(app_key);
        let c = sanitize_token(cause);
        let a = sanitize_token(action);
        if key.is_empty() || c.is_empty() || a.is_empty() {
            return;
        }
        let entry = self
            .profiles
            .entry(key.clone())
            .or_insert_with(|| AppProfile {
                key,
                ewma_pss_kb: 0,
                peak_pss_kb: 0,
                samples: 0,
                refault_hits: 0,
                last_seen_unix: now_unix,
                policies: Vec::new(),
                extra_cols: Vec::new(),
            });
        if let Some(cell) = entry
            .policies
            .iter_mut()
            .find(|p| p.cause == c && p.action == a)
        {
            cell.observe_outcome(reward_pct, quality, now_unix, false);
        } else {
            if entry.policies.len() >= MAX_POLICY_CELLS_PER_APP {
                // Evict lowest weight non-cooldown cell first
                if let Some((drop_idx, _)) =
                    entry.policies.iter().enumerate().min_by(|(_, x), (_, y)| {
                        let x_cool = now_unix < x.cooldown_until_unix;
                        let y_cool = now_unix < y.cooldown_until_unix;
                        x_cool
                            .cmp(&y_cool)
                            .then_with(|| {
                                x.weight
                                    .partial_cmp(&y.weight)
                                    .unwrap_or(std::cmp::Ordering::Equal)
                            })
                            .then_with(|| x.last_seen_unix.cmp(&y.last_seen_unix))
                    })
                {
                    entry.policies.remove(drop_idx);
                }
            }
            let mut cell = PolicyCell::new(&c, &a, now_unix);
            cell.observe_outcome(reward_pct, quality, now_unix, true);
            entry.policies.push(cell);
        }
        entry.last_seen_unix = entry.last_seen_unix.max(now_unix);
        self.bump_policy_version();
        self.dirty = true;
    }

    pub fn policy_decision(
        &self,
        app_key: &str,
        cause: &str,
        action: &str,
        now_unix: u64,
    ) -> PolicyDecision {
        let key = clean_key(app_key);
        let c = sanitize_token(cause);
        let a = sanitize_token(action);
        if let Some(prof) = self.profiles.get(&key) {
            if let Some(cell) = prof.policies.iter().find(|p| p.cause == c && p.action == a) {
                return cell.decision(now_unix);
            }
        }
        PolicyDecision {
            allow: true,
            escalation_level: 0,
            state: "learning",
            reason: "unseen cell (default safe dose)".to_string(),
        }
    }

    pub fn policy_stats(&self, now_unix: u64) -> (usize, usize, usize) {
        let mut cells = 0usize;
        let mut suppressed = 0usize;
        let mut trusted = 0usize;
        for prof in self.profiles.values() {
            for cell in &prof.policies {
                cells += 1;
                match cell.state_label(now_unix) {
                    "suppressed" => suppressed += 1,
                    "trusted" => trusted += 1,
                    _ => {}
                }
            }
        }
        (cells, suppressed, trusted)
    }

    pub fn policy_cells_for(&self, app_key: &str) -> Vec<(String, &PolicyCell)> {
        let key = clean_key(app_key);
        let mut out = Vec::new();
        for prof in self.profiles.values() {
            if !key.is_empty() && !prof.key.contains(&key) {
                continue;
            }
            for cell in &prof.policies {
                out.push((prof.key.clone(), cell));
            }
        }
        out.sort_by(|a, b| {
            b.1.weight
                .partial_cmp(&a.1.weight)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out
    }

    pub fn policy_json(&self, now_unix: u64) -> String {
        use std::fmt::Write;
        let (total, sup, tr) = self.policy_stats(now_unix);
        let mut out = String::with_capacity(64 + total * 160);
        let _ = write!(
            out,
            r#"{{"cells":{total},"suppressed":{sup},"trusted":{tr},"items":["#
        );
        for (i, (app, cell)) in self.policy_cells_for("").into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                r#"{{"app":"{}","cause":"{}","action":"{}","weight":{:.2},"mean":{:.1},"shrunk":{:.1},"lcb":{:.1},"ucb":{:.1},"p_ok":{:.2},"level":{},"state":"{}","failures":{}}}"#,
                app,
                cell.cause,
                cell.action,
                cell.weight,
                cell.mean_reward,
                cell.shrunk_mean(),
                cell.lcb(),
                cell.ucb(),
                cell.p_success(),
                cell.escalation_level,
                cell.state_label(now_unix),
                cell.decisive_failures
            );
        }
        out.push_str("]}");
        out
    }

    pub fn record_refault_hit(&mut self, key: &str) {
        if let Some(p) = self.profiles.get_mut(key) {
            p.refault_hits = p.refault_hits.saturating_add(1);
            self.dirty = true;
        }
    }

    pub fn recommended_game_low_bytes(&self, key: &str, total_ram_bytes: u64) -> Option<u64> {
        let prof = self.profiles.get(key)?;
        if prof.samples < 3 {
            return None;
        }
        // Protect learned working set + 15% headroom, capped at max(total/16, min(0.55*total, total - 3 GiB))
        let max_safe = total_ram_bytes
            .saturating_mul(55)
            .checked_div(100)
            .unwrap_or(total_ram_bytes / 2)
            .min(total_ram_bytes.saturating_sub(3 * 1024 * 1024 * 1024));
        let desired = prof
            .ewma_pss_kb
            .saturating_mul(1024)
            .saturating_mul(115)
            .checked_div(100)
            .unwrap_or(0);
        Some(desired.clamp(128 * 1024 * 1024, max_safe.max(256 * 1024 * 1024)))
    }

    pub fn is_pageout_sensitive(&self, key: &str) -> bool {
        self.profiles.get(key).is_some_and(|p| p.refault_hits >= 3)
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn policy_version(&self) -> u64 {
        self.policy_version
    }

    fn bump_policy_version(&mut self) {
        self.policy_version = self.policy_version.wrapping_add(1);
    }

    pub fn top_profiles(&self, limit: usize) -> Vec<AppProfile> {
        let mut all: Vec<AppProfile> = self.profiles.values().cloned().collect();
        all.sort_by_key(|a| std::cmp::Reverse(a.ewma_pss_kb));
        all.truncate(limit);
        all
    }

    fn prune_oldest(&mut self) {
        let mut pairs: Vec<(String, u64)> = self
            .profiles
            .iter()
            .map(|(k, v)| (k.clone(), v.last_seen_unix))
            .collect();
        pairs.sort_by_key(|(_, ts)| *ts);
        let remove_count = self.profiles.len().saturating_sub(MAX_PROFILES);
        for (key, _) in pairs.into_iter().take(remove_count) {
            self.profiles.remove(&key);
        }
        if remove_count > 0 {
            // Pruned profiles may have carried Policy Memory cells.
            self.bump_policy_version();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_scopes_cleanly() {
        assert_eq!(
            normalize_app_key(
                "user.slice/user-1000.slice/user@1000.service/app.slice/steam_app_730.scope"
            ),
            "steam_app_730"
        );
        assert_eq!(
            normalize_app_key("app-cinnamon-firefox-1a2b3c4d.scope"),
            "firefox"
        );
        assert_eq!(
            normalize_app_key("app-flatpak-org.vinegarhq.Sober-1234.scope"),
            "sober"
        );
    }

    #[test]
    fn ewma_and_persistence_roundtrip() {
        let mut store = ProfileStore::default();
        store.observe("steam_app_100", 2_000_000, 1000);
        store.observe("steam_app_100", 3_000_000, 1005);
        store.observe("steam_app_100", 3_000_000, 1010);
        let low = store
            .recommended_game_low_bytes("steam_app_100", 16 * 1024 * 1024 * 1024)
            .unwrap();
        assert!(low >= 2 * 1024 * 1024 * 1024);
        assert_eq!(store.top_profiles(1)[0].last_seen_unix, 1010);

        let dir = std::env::temp_dir().join(format!("syszen_prof_test_{}", os_pid()));
        let path = dir.join("profiles.tsv");
        store.save_atomic(&path).unwrap();
        let loaded = ProfileStore::load_from(&path);
        assert_eq!(loaded.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_atomic_preserves_previous_file_on_sync_failure_and_retries() {
        let dir = std::env::temp_dir().join(format!("syszen-prof-retry-{}", os_pid()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.tsv");
        let mut store = ProfileStore::default();
        store.observe("game", 64 * 1024, 1);
        store.save_atomic(&path).unwrap();
        let previous = fs::read(&path).unwrap();
        store.observe("game", 96 * 1024, 2);

        let error = store
            .save_atomic_with_sync(&path, |_| Err(io::Error::other("injected sync failure")))
            .unwrap_err();
        assert_eq!(error.to_string(), "injected sync failure");
        assert!(store.is_dirty());
        assert_eq!(fs::read(&path).unwrap(), previous);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        let blocked = dir.join("blocked.tsv");
        fs::create_dir(&blocked).unwrap();
        store.save_atomic(&blocked).unwrap_err();
        assert!(store.is_dirty());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir(blocked).unwrap();

        store.save_atomic(&path).unwrap();
        assert!(!store.is_dirty());
        assert_eq!(ProfileStore::load_from(&path).top_profiles(1)[0].samples, 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn policy_memory_suppression_escalation_and_legacy_roundtrip() {
        let dir = std::env::temp_dir().join(format!("syszen_pol_test_{}", os_pid()));
        let path = dir.join("profiles.tsv");
        fs::create_dir_all(&dir).unwrap();
        // Legacy 6-col TSV + unknown trailing col must load and preserve cleanly
        fs::write(
            &path,
            "steam_app_730\t2048000\t2500000\t10\t0\t1760000000\textra_v99=keepme\n",
        )
        .unwrap();
        let mut store = ProfileStore::load_from(&path);
        assert_eq!(store.len(), 1);
        // Two decisive failures suppress the action for 14 days
        let base_t = 1_760_000_000u64;
        store.record_policy_outcome(
            "steam_app_730",
            "io_wait_contention",
            "io_weight_clamp",
            -30.0,
            1.0,
            base_t,
        );
        store.record_policy_outcome(
            "steam_app_730",
            "io_wait_contention",
            "io_weight_clamp",
            -25.0,
            1.0,
            base_t + 60,
        );
        let dec = store.policy_decision(
            "steam_app_730",
            "io_wait_contention",
            "io_weight_clamp",
            base_t + 120,
        );
        assert!(!dec.allow);
        assert_eq!(dec.state, "suppressed");

        // Consistent strong outcomes across 3 distinct sessions unlock escalation
        store.record_policy_outcome(
            "steam_app_730",
            "direct_reclaim_stall",
            "direct_reclaim_trim",
            42.0,
            1.0,
            base_t,
        );
        store.record_policy_outcome(
            "steam_app_730",
            "direct_reclaim_stall",
            "direct_reclaim_trim",
            38.0,
            1.0,
            base_t + 20_000,
        );
        store.record_policy_outcome(
            "steam_app_730",
            "direct_reclaim_stall",
            "direct_reclaim_trim",
            40.0,
            1.0,
            base_t + 40_000,
        );
        let esc = store.policy_decision(
            "steam_app_730",
            "direct_reclaim_stall",
            "direct_reclaim_trim",
            base_t + 40_010,
        );
        assert!(esc.allow);
        assert!(esc.escalation_level >= 1);
        assert_eq!(esc.state, "trusted");

        store.save_atomic(&path).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("extra_v99=keepme"));
        assert!(raw.contains("pol1="));
        let reloaded = ProfileStore::load_from(&path);
        let dec2 = reloaded.policy_decision(
            "steam_app_730",
            "io_wait_contention",
            "io_weight_clamp",
            base_t + 120,
        );
        assert!(!dec2.allow);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_version_tracks_policy_cells_not_samples() {
        let mut store = ProfileStore::default();
        let initial = store.policy_version();
        store.observe("steam_app_730", 2_000_000, 1_760_000_000);
        store.record_refault_hit("steam_app_730");
        assert_eq!(store.policy_version(), initial);
        store.record_policy_outcome(
            "steam_app_730",
            "io_wait_contention",
            "io_weight_clamp",
            20.0,
            1.0,
            1_760_000_000,
        );
        assert_ne!(store.policy_version(), initial);
    }
}
