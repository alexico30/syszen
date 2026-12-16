#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn os_pid() -> u32 {
    std::process::id()
}

fn os_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const MAX_PROFILES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppProfile {
    pub key: String,
    pub ewma_pss_kb: u64,
    pub peak_pss_kb: u64,
    pub samples: u64,
    pub refault_hits: u64,
    pub last_seen_unix: u64,
}

#[derive(Debug, Default)]
pub struct ProfileStore {
    profiles: HashMap<String, AppProfile>,
    dirty: bool,
}

pub fn profiles_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return PathBuf::from(local).join("syszen").join("profiles.tsv");
            }
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("syszen/profiles.tsv");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".local/state/syszen/profiles.tsv")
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
                if !base.is_empty() && suffix.len() >= 4 && suffix.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.') {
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
            let Ok(ewma_pss_kb) = parts[1].parse::<u64>() else { continue };
            let Ok(peak_pss_kb) = parts[2].parse::<u64>() else { continue };
            let Ok(samples) = parts[3].parse::<u64>() else { continue };
            let Ok(refault_hits) = parts[4].parse::<u64>() else { continue };
            let Ok(last_seen_unix) = parts[5].parse::<u64>() else { continue };
            store.profiles.insert(
                key.clone(),
                AppProfile {
                    key,
                    ewma_pss_kb,
                    peak_pss_kb,
                    samples,
                    refault_hits,
                    last_seen_unix,
                },
            );
        }
        store
    }

    pub fn save_atomic(&mut self, path: &Path) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_file_name(format!("profiles.tsv.tmp.{}", os_pid()));
        let mut rows: Vec<&AppProfile> = self.profiles.values().collect();
        rows.sort_by(|a, b| b.last_seen_unix.cmp(&a.last_seen_unix));
        let mut content = String::from("# key\tewma_pss_kb\tpeak_pss_kb\tsamples\trefault_hits\tlast_seen_unix\n");
        for p in rows.into_iter().take(MAX_PROFILES) {
            content.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                p.key, p.ewma_pss_kb, p.peak_pss_kb, p.samples, p.refault_hits, p.last_seen_unix
            ));
        }
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut f = opts.open(&tmp)?;
            f.write_all(content.as_bytes())?;
        }
        fs::rename(&tmp, path)?;
        self.dirty = false;
        Ok(())
    }

    pub fn observe(&mut self, key: &str, pss_kb: u64, now_unix: u64) {
        if key.is_empty() || pss_kb < 32 * 1024 {
            return;
        }
        let entry = self.profiles.entry(key.to_string()).or_insert_with(|| AppProfile {
            key: key.to_string(),
            ewma_pss_kb: pss_kb,
            peak_pss_kb: pss_kb,
            samples: 0,
            refault_hits: 0,
            last_seen_unix: now_unix,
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
        entry.last_seen_unix = now_unix.max(os_unix_secs());
        self.dirty = true;
        if self.profiles.len() > MAX_PROFILES + 16 {
            self.prune_oldest();
        }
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
        self.profiles
            .get(key)
            .is_some_and(|p| p.refault_hits >= 3)
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn top_profiles(&self, limit: usize) -> Vec<AppProfile> {
        let mut all: Vec<AppProfile> = self.profiles.values().cloned().collect();
        all.sort_by(|a, b| b.ewma_pss_kb.cmp(&a.ewma_pss_kb));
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_scopes_cleanly() {
        assert_eq!(
            normalize_app_key("user.slice/user-1000.slice/user@1000.service/app.slice/steam_app_730.scope"),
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

        let dir = std::env::temp_dir().join(format!("syszen_prof_test_{}", os_pid()));
        let path = dir.join("profiles.tsv");
        store.save_atomic(&path).unwrap();
        let loaded = ProfileStore::load_from(&path);
        assert_eq!(loaded.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
