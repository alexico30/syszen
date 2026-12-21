use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let path = std::env::temp_dir().join(format!(
            "syszen-incident-cli-{}-{}-{id}",
            std::process::id(),
            now.as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let dir = Self(path);
        fs::create_dir(dir.0.join("syszen")).unwrap();
        dir
    }

    fn log(&self) -> PathBuf {
        self.0.join("syszen").join("incidents.jsonl")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_syszen"))
            .args(args)
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", &self.0)
            .env("XDG_RUNTIME_DIR", &self.0)
            .env("XDG_STATE_HOME", &self.0)
            .env("APPDATA", &self.0)
            .env("LOCALAPPDATA", &self.0)
            .output()
            .expect("run syszen")
    }

    fn check_json(&self, args: &[&str], expected: &str) {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(
            std::str::from_utf8(&output.stdout)
                .unwrap()
                .trim_end_matches(['\r', '\n']),
            expected,
            "{args:?}"
        );
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn incident_cli_missing_log() {
    let dir = TestDir::new();
    dir.check_json(&["history", "--json"], r#"{"incidents":[]}"#);
    dir.check_json(&["explain", "--json"], "null");
}

#[test]
fn incident_cli_empty_log() {
    let dir = TestDir::new();
    for content in ["", " \n\t\r\n"] {
        fs::write(dir.log(), content).unwrap();
        dir.check_json(&["explain", "last", "--json"], "null");
    }
}

#[test]
fn incident_cli_prefers_latest_exact_timestamp() {
    let dir = TestDir::new();
    let older = r#"{"ts":123,"reason":"old"}"#;
    let exact = r#"{"ts" : 123, "reason":"exact"}"#;
    let recent = r#"{"ts":456,"reason":"sample 123, code 789"}"#;
    fs::write(dir.log(), format!("{older}\n{exact}\n{recent}\n")).unwrap();
    dir.check_json(&["explain", "123", "--json"], exact);
}

#[test]
fn incident_cli_keeps_substring_fallback() {
    let dir = TestDir::new();
    let older = r#"{"ts":10,"reason":"sample 789"}"#;
    let recent = r#"{"ts":20,"reason":"sample 789"}"#;
    fs::write(dir.log(), format!("{older}\n{recent}\n")).unwrap();
    for query in ["789", "sample"] {
        dir.check_json(&["explain", query, "--json"], recent);
    }
}

#[test]
fn incident_cli_reports_read_errors() {
    let dir = TestDir::new();
    fs::write(dir.log(), [0xff]).unwrap();
    for command in ["history", "explain"] {
        let output = dir.run(&[command, "--json"]);
        assert_eq!(output.status.code(), Some(1), "{command}: {output:?}");
        assert!(output.stdout.is_empty(), "{command}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("incidents.jsonl"), "{command}: {stderr}");
    }
}

#[test]
fn incident_cli_history_skips_truncated_record() {
    let dir = TestDir::new();
    let record = r#"{"ts":123,"reason":"complete"}"#;
    fs::write(dir.log(), format!("  {record} \r\n{{\"ts\":")).unwrap();
    dir.check_json(
        &["history", "--json"],
        &format!(r#"{{"total":1,"incidents":[{record}]}}"#),
    );
}

#[test]
fn incident_cli_explain_skips_truncated_record() {
    let dir = TestDir::new();
    let record = r#"{"ts":123,"reason":"complete"}"#;
    fs::write(dir.log(), format!("  {record} \r\n{{\"ts\":")).unwrap();
    dir.check_json(&["explain", "last", "--json"], record);
    fs::write(dir.log(), r#"{"ts":"#).unwrap();
    dir.check_json(&["explain", "last", "--json"], "null");
}

#[test]
fn config_cli_doctor_and_check_reject_parse_errors() {
    let dir = TestDir::new();
    fs::write(dir.0.join("syszen").join("config"), "dry_run = tru\n").unwrap();

    let check = dir.run(&["config", "check"]);
    assert_eq!(check.status.code(), Some(1), "{check:?}");
    let stderr = String::from_utf8_lossy(&check.stderr);
    assert!(
        stderr.contains("syszen config error:") && stderr.contains("dry_run"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("dry_run").count(), 1, "{stderr}");

    let doctor = dir.run(&["doctor", "--json"]);
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    let check_prefix = r#""name":"config_valid","status":"fail","ok":false,"detail":""#;
    let (_, detail) = stdout
        .split_once(check_prefix)
        .unwrap_or_else(|| panic!("config_valid must fail: {stdout}"));
    assert!(
        detail.split("\"}").next().unwrap().contains("dry_run"),
        "{detail}"
    );
    let stderr = String::from_utf8_lossy(&doctor.stderr);
    assert!(!stderr.contains("dry_run"), "{stderr}");
    assert_eq!(doctor.status.code(), Some(1), "{doctor:?}");
}

#[test]
fn config_cli_report_marks_parse_errors_invalid() {
    let dir = TestDir::new();
    fs::write(dir.0.join("syszen").join("config"), "dry_run = tru\n").unwrap();

    let report = dir.run(&["report"]);
    assert!(report.status.success(), "{report:?}");
    let stderr = String::from_utf8_lossy(&report.stderr);
    assert_eq!(stderr.matches("dry_run").count(), 1, "{stderr}");
    let stdout = String::from_utf8_lossy(&report.stdout);
    assert!(
        stdout.contains("- **Config invariants:** `INVALID`"),
        "{stdout}"
    );
}

#[test]
fn incident_cli_skips_broken_objects_even_with_closing_braces() {
    let dir = TestDir::new();
    let record = r#"{"ts":123,"reason":"complete"}"#;
    fs::write(
        dir.log(),
        format!("{record}\n{{\"ts\":124,\"x\":}}\n{{oops}}"),
    )
    .unwrap();
    dir.check_json(
        &["history", "--json"],
        &format!(r#"{{"total":1,"incidents":[{record}]}}"#),
    );
    dir.check_json(&["explain", "last", "--json"], record);
}

#[test]
fn check_requires_a_live_daemon_with_a_fresh_snapshot() {
    let dir = TestDir::new();
    let result = dir.run(&["check", "--json"]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        stdout.contains(r#""ok":false"#) && stdout.contains(r#""name":"daemon""#),
        "{stdout}"
    );
    let result = dir.run(&["check"]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("FAIL"),
        "{result:?}"
    );
}
