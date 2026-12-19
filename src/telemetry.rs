use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Default)]
pub struct FrameTimeMetrics {
    pub source: &'static str,
    pub log_file: Option<String>,
    pub median_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub fps_avg: f64,
    pub fps_1pct_low: f64,
    pub samples: usize,
}

#[derive(Debug, Default)]
pub struct MangoHudTailer {
    active_path: Option<PathBuf>,
    offset: u64,
    frametime_col: Option<usize>,
    fps_col: Option<usize>,
    ring_ft_ms: VecDeque<f64>,
    last_scan_ms: u64,
}

fn find_col(cols: &[&str], names: &[&str]) -> Option<usize> {
    for (i, c) in cols.iter().enumerate() {
        let norm = c.trim().to_ascii_lowercase();
        if names.iter().any(|&n| norm == n) {
            return Some(i);
        }
    }
    None
}

fn percentile_f64(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

impl MangoHudTailer {
    pub fn discover_latest_csv(dir: &Path) -> Option<PathBuf> {
        let rd = fs::read_dir(dir).ok()?;
        let now = SystemTime::now();
        let mut best: Option<(SystemTime, PathBuf)> = None;
        for entry in rd.flatten().take(64) {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("csv") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let Ok(mtime) = meta.modified() else { continue };
            if now
                .duration_since(mtime)
                .unwrap_or(Duration::from_secs(999))
                > Duration::from_secs(120)
            {
                continue;
            }
            if best.as_ref().is_none_or(|(bt, _)| mtime > *bt) {
                best = Some((mtime, path));
            }
        }
        best.map(|(_, p)| p)
    }

    fn parse_chunk(&mut self, text: &str) {
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split(',').collect();
            if self.frametime_col.is_none()
                && cols.iter().any(|c| {
                    c.trim().eq_ignore_ascii_case("frametime")
                        || c.trim().eq_ignore_ascii_case("frame_time")
                        || c.trim().eq_ignore_ascii_case("fps")
                })
            {
                self.frametime_col = find_col(&cols, &["frametime", "frame_time"]);
                self.fps_col = find_col(&cols, &["fps"]);
                continue;
            }
            if line.starts_with("os,") {
                continue;
            }
            if let Some(ft_idx) = self.frametime_col {
                if let Some(val_s) = cols.get(ft_idx) {
                    if let Ok(ft) = val_s.trim().parse::<f64>() {
                        if ft.is_finite() && ft > 0.1 && ft < 2_000.0 {
                            self.ring_ft_ms.push_back(ft);
                            while self.ring_ft_ms.len() > 240 {
                                self.ring_ft_ms.pop_front();
                            }
                            continue;
                        }
                    }
                }
            }
            if let Some(fps_idx) = self.fps_col {
                if let Some(val_s) = cols.get(fps_idx) {
                    if let Ok(fps) = val_s.trim().parse::<f64>() {
                        if fps.is_finite() && fps > 0.5 && fps < 2_000.0 {
                            self.ring_ft_ms.push_back(1000.0 / fps);
                            while self.ring_ft_ms.len() > 240 {
                                self.ring_ft_ms.pop_front();
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn poll(&mut self, now_ms: u64, explicit_file: Option<&Path>) -> FrameTimeMetrics {
        if let Some(p) = explicit_file {
            if self.active_path.as_deref() != Some(p) {
                self.active_path = Some(p.to_path_buf());
                self.offset = 0;
                self.frametime_col = None;
                self.fps_col = None;
                self.ring_ft_ms.clear();
            }
        } else if now_ms.saturating_sub(self.last_scan_ms) >= 5_000 {
            self.last_scan_ms = now_ms;
            let cand = std::env::var("MANGOHUD_OUTPUT_FILE")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .or_else(|| {
                    let home = std::env::var("HOME").ok()?;
                    Self::discover_latest_csv(&PathBuf::from(home).join(".local/share/MangoHud"))
                });
            if cand != self.active_path {
                self.active_path = cand;
                self.offset = 0;
                self.frametime_col = None;
                self.fps_col = None;
                self.ring_ft_ms.clear();
            }
        }

        if let Some(ref path) = self.active_path.clone() {
            if let Ok(mut f) = File::open(path) {
                if let Ok(meta) = f.metadata() {
                    let len = meta.len();
                    if len < self.offset {
                        self.offset = 0;
                        self.frametime_col = None;
                        self.fps_col = None;
                        self.ring_ft_ms.clear();
                    }
                    // If existing file is already huge on first attach, read header + tail 32 KiB
                    if self.offset == 0 && len > 64 * 1024 {
                        let mut head = vec![0u8; 4096];
                        if let Ok(n) = f.read(&mut head) {
                            let hdr = String::from_utf8_lossy(&head[..n]);
                            if let Some(first_line) = hdr.lines().next() {
                                self.parse_chunk(first_line);
                            }
                        }
                        self.offset = len.saturating_sub(32 * 1024);
                    }
                    if len > self.offset && f.seek(SeekFrom::Start(self.offset)).is_ok() {
                        let mut buf = Vec::new();
                        let mut limited = f.take(64 * 1024);
                        if limited.read_to_end(&mut buf).is_ok() {
                            self.offset = self.offset.saturating_add(buf.len() as u64);
                            let text = String::from_utf8_lossy(&buf);
                            self.parse_chunk(&text);
                        }
                    }
                }
            }
        }

        if self.ring_ft_ms.is_empty() {
            return FrameTimeMetrics {
                source: "unavailable",
                log_file: None,
                ..Default::default()
            };
        }
        let mut sorted: Vec<f64> = self.ring_ft_ms.iter().copied().collect();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let med = percentile_f64(&sorted, 50.0);
        let p95 = percentile_f64(&sorted, 95.0);
        let p99 = percentile_f64(&sorted, 99.0);
        let mean = sorted.iter().sum::<f64>() / sorted.len() as f64;
        FrameTimeMetrics {
            source: "mangohud",
            log_file: self.active_path.as_ref().map(|p| p.display().to_string()),
            median_ms: med,
            p95_ms: p95,
            p99_ms: p99,
            fps_avg: if mean > 0.01 { 1000.0 / mean } else { 0.0 },
            fps_1pct_low: if p99 > 0.01 { 1000.0 / p99 } else { 0.0 },
            samples: sorted.len(),
        }
    }
}

#[cfg(target_os = "linux")]
pub fn read_drm_fdinfo_engine_ns(pid: i32) -> Option<(u64, u64)> {
    if pid <= 0 {
        return None;
    }
    let mut fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
    let rd = fs::read_dir(&fd_dir).ok()?;
    let mut fdinfo_path = PathBuf::from(format!("/proc/{pid}/fdinfo"));
    let mut info = String::with_capacity(512);
    let mut total_ns = 0u64;
    let mut engines = 0u64;
    let mut saw_drm = false;
    for entry in rd.flatten().take(48) {
        let fname = entry.file_name();
        fd_dir.push(&fname);
        let Ok(link) = fs::read_link(&fd_dir) else {
            fd_dir.pop();
            continue;
        };
        fd_dir.pop();
        let lstr = link.to_string_lossy();
        if !lstr.contains("/dev/dri/renderD") && !lstr.contains("/dev/dri/card") {
            continue;
        }
        fdinfo_path.push(&fname);
        info.clear();
        let ok = File::open(&fdinfo_path)
            .and_then(|mut f| f.read_to_string(&mut info))
            .is_ok();
        fdinfo_path.pop();
        if !ok {
            continue;
        }
        saw_drm = true;
        for line in info.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim();
                if kl.starts_with("drm-engine-") && !kl.starts_with("drm-engine-capacity-") {
                    if let Some(ns) = v
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        total_ns = total_ns.saturating_add(ns);
                        engines = engines.saturating_add(1);
                    }
                }
            }
        }
        if saw_drm {
            break;
        }
    }
    if saw_drm {
        Some((total_ns, engines.max(1)))
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
pub struct ResponsivenessInput {
    pub cpu_wait_ratio: f64,
    pub mem_psi_some10: f64,
    pub cpu_psi_some10: f64,
    pub io_psi_some10: f64,
    pub io_psi_corroborated: bool,
    pub majflt_per_sec: f64,
    pub gpu_busy_ratio: f64,
    pub canary_p95_ms: f64,
}

#[derive(Debug, Clone)]
pub struct ResponsivenessScore {
    pub risk_0_100: u8,
    pub dominant_signal: &'static str,
}

pub fn compute_responsiveness_risk(inp: &ResponsivenessInput) -> ResponsivenessScore {
    let clean = |value: f64| {
        if value.is_finite() {
            value.max(0.0)
        } else {
            0.0
        }
    };
    let comps: [(&'static str, f64, f64); 7] = [
        (
            "scheduler_wait",
            (clean(inp.cpu_wait_ratio) / 0.15).clamp(0.0, 3.0),
            0.30,
        ),
        (
            "memory_psi",
            (clean(inp.mem_psi_some10) / 4.0).clamp(0.0, 3.0),
            0.20,
        ),
        (
            "cpu_psi",
            (clean(inp.cpu_psi_some10) / 8.0).clamp(0.0, 3.0),
            0.15,
        ),
        (
            "major_faults",
            (clean(inp.majflt_per_sec) / 12.0).clamp(0.0, 3.0),
            0.15,
        ),
        (
            "io_psi",
            if inp.io_psi_corroborated {
                (clean(inp.io_psi_some10) / 8.0).clamp(0.0, 3.0)
            } else {
                0.0
            },
            0.10,
        ),
        (
            "gpu_saturation",
            ((clean(inp.gpu_busy_ratio) - 0.85) / 0.15).clamp(0.0, 2.0),
            0.05,
        ),
        (
            "canary_jitter",
            (clean(inp.canary_p95_ms) / 1.5).clamp(0.0, 3.0),
            0.05,
        ),
    ];
    let mut sum = 0.0f64;
    let mut dom = "clean";
    let mut dom_w = 0.05f64;
    for &(name, z, w) in &comps {
        let contrib = z * w;
        sum += contrib;
        if contrib > dom_w {
            dom_w = contrib;
            dom = name;
        }
    }
    // Logistic curve centered at sum=0.90 (heavy stress >=75/100)
    let logit = (sum - 0.90) * 3.2;
    let risk = (100.0 / (1.0 + (-logit).exp())).clamp(0.0, 100.0);
    let risk_u8 = if sum < 0.05 { 0 } else { risk.round() as u8 };
    ResponsivenessScore {
        risk_0_100: risk_u8,
        dominant_signal: if risk_u8 < 10 { "clean" } else { dom },
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Phase2Telemetry<'a> {
    pub phase: &'a str,
    pub pred_psi: f64,
    pub refault_halt: bool,
    pub thermal_tier: u8,
    pub bg_cpuset: &'a str,
}

impl Default for Phase2Telemetry<'_> {
    fn default() -> Self {
        Self {
            phase: "desktop",
            pred_psi: 0.0,
            refault_halt: false,
            thermal_tier: 0,
            bg_cpuset: "auto",
        }
    }
}

pub fn telemetry_live_json(
    score: &ResponsivenessScore,
    ft: &FrameTimeMetrics,
    drm_busy_pct: Option<f64>,
    thermal_ttl_s: Option<u32>,
    canary_jitter_ms: f64,
    p2: &Phase2Telemetry<'_>,
) -> String {
    // Frame-time inputs come from an external CSV: a `nan`/`inf` sample would
    // serialize as a bare `NaN`/`inf` token and make the whole document
    // invalid JSON, so non-finite values are clamped to a finite zero.
    let finite = |v: f64| if v.is_finite() { v } else { 0.0 };
    let ft_median = finite(ft.median_ms);
    let ft_p95 = finite(ft.p95_ms);
    let ft_p99 = finite(ft.p99_ms);
    let ft_fps_avg = finite(ft.fps_avg);
    let ft_fps_low = finite(ft.fps_1pct_low);
    let canary = finite(canary_jitter_ms);
    let pred_psi = finite(p2.pred_psi);
    let drm_s = drm_busy_pct
        .map(|v| {
            if v.is_finite() {
                format!("{v:.1}")
            } else {
                "null".to_string()
            }
        })
        .unwrap_or_else(|| "null".to_string());
    let ttl_s = thermal_ttl_s.map_or_else(|| "null".to_string(), |v| v.to_string());
    format!(
        r#"{{"risk":{},"dominant":"{}","frame_source":"{}","ft_median_ms":{:.2},"ft_p95_ms":{:.2},"ft_p99_ms":{:.2},"fps_avg":{:.1},"fps_1pct_low":{:.1},"ft_samples":{},"drm_busy_pct":{},"thermal_ttl_s":{},"canary_jitter_ms":{:.2},"phase":"{}","pred_psi":{:.2},"refault_halt":{},"thermal_tier":{},"bg_cpuset":"{}"}}"#,
        score.risk_0_100,
        score.dominant_signal,
        ft.source,
        ft_median,
        ft_p95,
        ft_p99,
        ft_fps_avg,
        ft_fps_low,
        ft.samples,
        drm_s,
        ttl_s,
        canary,
        p2.phase,
        pred_psi,
        p2.refault_halt,
        p2.thermal_tier,
        p2.bg_cpuset
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mangohud_dynamic_header_and_tail_read() {
        let dir = std::env::temp_dir().join(format!("syszen_mh_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("game_test.csv");
        fs::write(
            &csv,
            "os,cpu,fps,frametime\nlinux,50,120.0,8.3\nlinux,52,100.0,10.0\nlinux,60,50.0,20.0\n",
        )
        .unwrap();
        let mut tailer = MangoHudTailer::default();
        let m1 = tailer.poll(1000, Some(&csv));
        assert_eq!(m1.source, "mangohud");
        assert_eq!(m1.samples, 3);
        assert!((m1.median_ms - 10.0).abs() < 0.1);
        assert!(m1.fps_1pct_low < m1.fps_avg);

        // Append additional line incrementally
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&csv).unwrap();
        writeln!(f, "linux,55,200.0,5.0").unwrap();
        let m2 = tailer.poll(2000, Some(&csv));
        assert_eq!(m2.samples, 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_mangohud_returns_honest_unavailable() {
        let mut tailer = MangoHudTailer::default();
        let nonexistent = PathBuf::from("/tmp/definitely_missing_syszen_mh_file.csv");
        let m = tailer.poll(1000, Some(&nonexistent));
        assert_eq!(m.source, "unavailable");
        assert_eq!(m.samples, 0);
    }

    #[test]
    fn responsiveness_risk_monotone_with_wait_and_psi() {
        let calm = compute_responsiveness_risk(&ResponsivenessInput::default());
        assert_eq!(calm.risk_0_100, 0);
        assert_eq!(calm.dominant_signal, "clean");

        let hot = compute_responsiveness_risk(&ResponsivenessInput {
            cpu_wait_ratio: 0.35,
            mem_psi_some10: 6.0,
            cpu_psi_some10: 10.0,
            io_psi_some10: 2.0,
            io_psi_corroborated: true,
            majflt_per_sec: 15.0,
            gpu_busy_ratio: 0.90,
            canary_p95_ms: 1.8,
        });
        assert!(hot.risk_0_100 >= 70);
        assert_eq!(hot.dominant_signal, "scheduler_wait");
    }

    #[test]
    fn mangohud_parser_bounds_samples_and_falls_back_to_fps() {
        let mut tailer = MangoHudTailer::default();
        // Header in a different case/spelling still gets recognised.
        tailer.parse_chunk("OS,CPU,Frame_Time\n");
        assert_eq!(tailer.frametime_col, Some(2));
        // Comments, blank lines and the os, metadata row are skipped.
        tailer.parse_chunk("# comment\n\nos,linux\n");
        assert!(tailer.ring_ft_ms.is_empty());
        // Out-of-range frametimes are rejected: too small, too large, garbage.
        tailer.parse_chunk("linux,50,0.05\nlinux,50,5000\nlinux,50,nan\nlinux,50,abc\n");
        assert!(
            tailer.ring_ft_ms.is_empty(),
            "no bogus sample may enter the ring"
        );
        // A valid frametime is kept.
        tailer.parse_chunk("linux,50,8.0\n");
        assert_eq!(tailer.ring_ft_ms.len(), 1);
        // The ring never grows past its 240-sample budget.
        for i in 0..300 {
            tailer.parse_chunk(&format!("linux,50,{}.0\n", 5 + i % 40));
        }
        assert_eq!(
            tailer.ring_ft_ms.len(),
            240,
            "ring keeps only the newest samples"
        );

        // A CSV that only exposes fps is converted through 1000/fps.
        let mut fps_only = MangoHudTailer::default();
        fps_only.parse_chunk("os,cpu,fps\n");
        assert_eq!(fps_only.fps_col, Some(2));
        assert_eq!(fps_only.frametime_col, None);
        fps_only.parse_chunk("linux,50,100.0\n");
        assert_eq!(fps_only.ring_ft_ms.len(), 1);
        assert!((fps_only.ring_ft_ms[0] - 10.0).abs() < 0.001);
        // A non-positive fps would divide by zero, so it is dropped.
        fps_only.parse_chunk("linux,50,0.0\n");
        assert_eq!(fps_only.ring_ft_ms.len(), 1);
    }

    // The reader itself is Linux-only, so the test must be too; otherwise the
    // Windows test build fails to resolve the symbol.
    #[cfg(target_os = "linux")]
    #[test]
    fn drm_engine_reader_rejects_invalid_pids_and_absent_devices() {
        assert_eq!(read_drm_fdinfo_engine_ns(0), None);
        assert_eq!(read_drm_fdinfo_engine_ns(-5), None);
        assert_eq!(read_drm_fdinfo_engine_ns(i32::MAX - 1), None);
        // A live process without DRM fds must report absence, not a fake zero.
        if std::path::Path::new("/dev/dri/renderD128").exists() {
            // We cannot assert None here: the process may legitimately hold a DRM fd.
            let _ = read_drm_fdinfo_engine_ns(std::process::id() as i32);
        } else {
            assert_eq!(read_drm_fdinfo_engine_ns(std::process::id() as i32), None);
        }
    }

    #[test]
    fn responsiveness_dominant_signal_tracks_the_heaviest_component() {
        // Scheduler wait alone, far above its 0.15 saturation point.
        let cpu = compute_responsiveness_risk(&ResponsivenessInput {
            cpu_wait_ratio: 0.5,
            ..Default::default()
        });
        assert_eq!(cpu.dominant_signal, "scheduler_wait");
        assert!(cpu.risk_0_100 > 0);

        // Memory PSI with no scheduler wait wins over cpu_psi and major faults.
        let mem = compute_responsiveness_risk(&ResponsivenessInput {
            mem_psi_some10: 10.0,
            io_psi_some10: 1.0,
            io_psi_corroborated: false,
            ..Default::default()
        });
        assert_eq!(mem.dominant_signal, "memory_psi");

        // Corroborated IO pressure only counts when the caller corroborates it.
        // A dominant signal below the 10-point risk floor is reported as
        // "clean"; push the pressure high enough to clear it.
        let uncorroborated = compute_responsiveness_risk(&ResponsivenessInput {
            io_psi_some10: 24.0,
            io_psi_corroborated: false,
            ..Default::default()
        });
        let corroborated = compute_responsiveness_risk(&ResponsivenessInput {
            io_psi_some10: 24.0,
            io_psi_corroborated: true,
            ..Default::default()
        });
        assert!(uncorroborated.risk_0_100 < corroborated.risk_0_100);
        assert_eq!(corroborated.dominant_signal, "io_psi");
    }

    #[test]
    fn live_json_keeps_the_finite_phase2_and_null_optional_fields() {
        let score = ResponsivenessScore {
            risk_0_100: 42,
            dominant_signal: "memory_psi",
        };
        let ft = FrameTimeMetrics {
            source: "mangohud",
            log_file: Some("/tmp/x.csv".to_string()),
            median_ms: 8.0,
            p95_ms: 12.5,
            p99_ms: 20.0,
            fps_avg: 120.0,
            fps_1pct_low: 50.0,
            samples: 240,
        };
        let p2 = Phase2Telemetry {
            phase: "gameplay",
            pred_psi: 3.5,
            refault_halt: true,
            thermal_tier: 2,
            bg_cpuset: "0-7",
        };
        let json = telemetry_live_json(&score, &ft, None, None, 0.75, &p2);
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains(r#""risk":42"#));
        assert!(json.contains(r#""dominant":"memory_psi""#));
        assert!(json.contains(r#""frame_source":"mangohud""#));
        assert!(json.contains(r#""ft_samples":240"#));
        assert!(json.contains(r#""drm_busy_pct":null"#));
        assert!(json.contains(r#""thermal_ttl_s":null"#));
        assert!(json.contains(r#""phase":"gameplay""#));
        assert!(json.contains(r#""refault_halt":true"#));
        assert!(json.contains(r#""thermal_tier":2"#));
        assert!(json.contains(r#""bg_cpuset":"0-7""#));
        assert!(!json.contains("NaN") && !json.contains("inf"));

        // A present but non-finite DRM value must still serialize as null.
        let with_nan = telemetry_live_json(&score, &ft, Some(f64::NAN), Some(7), 0.0, &p2);
        assert!(with_nan.contains(r#""drm_busy_pct":null"#));
        assert!(with_nan.contains(r#""thermal_ttl_s":7"#));

        // The default Phase2 mirrors a quiet desktop.
        let d = Phase2Telemetry::default();
        assert_eq!(d.phase, "desktop");
        assert_eq!(d.bg_cpuset, "auto");
        assert!(!d.refault_halt);
    }

    #[test]
    fn percentile_and_column_helpers_are_bounded() {
        assert_eq!(percentile_f64(&[], 95.0), 0.0);
        assert_eq!(percentile_f64(&[1.0], 99.0), 1.0);
        let sorted = [1.0, 2.0, 3.0, 4.0];
        assert_eq!(percentile_f64(&sorted, 0.0), 1.0);
        assert_eq!(percentile_f64(&sorted, 50.0), 2.0);
        assert_eq!(percentile_f64(&sorted, 100.0), 4.0);
        // A percentile above 100 must not index out of bounds.
        assert_eq!(percentile_f64(&sorted, 250.0), 4.0);

        let cols = ["os", " CPU ", "FPS", "frametime"];
        assert_eq!(find_col(&cols, &["fps"]), Some(2));
        assert_eq!(find_col(&cols, &["cpu"]), Some(1));
        assert_eq!(find_col(&cols, &["missing"]), None);
        assert_eq!(find_col(&[], &["fps"]), None);
    }

    #[test]
    fn risk_is_zero_below_the_noise_floor_and_capped() {
        let negligible = compute_responsiveness_risk(&ResponsivenessInput {
            cpu_wait_ratio: 0.001,
            ..Default::default()
        });
        assert_eq!(negligible.risk_0_100, 0);
        assert_eq!(negligible.dominant_signal, "clean");

        // Every signal pinned to a non-finite value must not panic or produce
        // a risk above 100.
        let pathological = compute_responsiveness_risk(&ResponsivenessInput {
            cpu_wait_ratio: f64::NAN,
            mem_psi_some10: f64::INFINITY,
            cpu_psi_some10: f64::NEG_INFINITY,
            io_psi_some10: f64::NAN,
            io_psi_corroborated: true,
            majflt_per_sec: f64::INFINITY,
            gpu_busy_ratio: f64::NAN,
            canary_p95_ms: f64::INFINITY,
        });
        assert!(pathological.risk_0_100 <= 100);
    }

    #[test]
    fn live_json_stays_valid_with_non_finite_samples() {
        let score = ResponsivenessScore {
            risk_0_100: 42,
            dominant_signal: "cpu_psi",
        };
        let ft = FrameTimeMetrics {
            source: "mangohud",
            log_file: None,
            median_ms: f64::NAN,
            p95_ms: f64::INFINITY,
            p99_ms: f64::NEG_INFINITY,
            fps_avg: f64::NAN,
            fps_1pct_low: f64::INFINITY,
            samples: 3,
        };
        let json = telemetry_live_json(
            &score,
            &ft,
            Some(f64::NAN),
            None,
            f64::NAN,
            &Phase2Telemetry {
                phase: "gaming",
                pred_psi: f64::NAN,
                refault_halt: false,
                thermal_tier: 1,
                bg_cpuset: "0-3",
            },
        );
        // The three literals Rust prints for non-finite floats are the only
        // tokens that would break a JSON consumer.
        assert!(!json.contains("NaN"), "NaN leaked into {json}");
        assert!(!json.contains("inf"), "inf leaked into {json}");
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"drm_busy_pct\":null"));
        assert!(json.contains("\"thermal_ttl_s\":null"));
        assert!(json.contains("\"ft_median_ms\":0.00"));
        assert!(json.contains("\"pred_psi\":0.00"));
        assert!(json.contains("\"risk\":42"));
    }

    #[test]
    fn uncorroborated_io_psi_does_not_dominate_risk() {
        let uncorroborated = compute_responsiveness_risk(&ResponsivenessInput {
            io_psi_some10: 80.0,
            ..Default::default()
        });
        assert!(uncorroborated.risk_0_100 < 10);
        assert_eq!(uncorroborated.dominant_signal, "clean");

        let corroborated = compute_responsiveness_risk(&ResponsivenessInput {
            io_psi_some10: 80.0,
            io_psi_corroborated: true,
            ..Default::default()
        });
        assert!(corroborated.risk_0_100 >= 10);
        assert_eq!(corroborated.dominant_signal, "io_psi");
    }
}
