use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct TempConfig(PathBuf);

impl TempConfig {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("syszen-cli-flags-{}-{id}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create temporary config directory: {err}"),
            }
        }
    }

    fn write_config(&self, body: &str) {
        fs::create_dir_all(self.0.join("syszen")).unwrap();
        fs::write(self.0.join("syszen/config"), body).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        // Block Linux daemon startup at the lock even if CLI validation regresses.
        if args.first() == Some(&"daemon") {
            fs::create_dir_all(self.0.join("syszen.lock")).unwrap();
        }
        let mut child = Command::new(env!("CARGO_BIN_EXE_syszen"))
            .args(args)
            .env("XDG_CONFIG_HOME", &self.0)
            .env("XDG_RUNTIME_DIR", &self.0)
            .env("XDG_STATE_HOME", &self.0)
            .env("HOME", &self.0)
            .env("APPDATA", &self.0)
            .env("LOCALAPPDATA", &self.0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start syszen CLI");
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().expect("poll syszen CLI").is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let output = child.wait_with_output().expect("reap timed-out syszen CLI");
                panic!(
                    "syszen {args:?} timed out: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.wait_with_output().expect("collect syszen CLI output")
    }
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_rejected(output: Output, diagnostic: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains(diagnostic), "{stderr}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

#[test]
fn config_init_dry_run_does_not_write() {
    let config = TempConfig::new();
    let output = config.run(&["config", "init", "--dry-run"]);
    assert!(
        !config.0.join("syszen").exists(),
        "config init wrote to disk"
    );
    assert_rejected(output, "--dry-run");
}

#[test]
fn help_command_rejects_dry_run() {
    assert_rejected(TempConfig::new().run(&["--dry-run", "help"]), "--dry-run");
}

#[test]
fn daemon_dry_run_flag_points_to_config() {
    let config = TempConfig::new();
    config.write_config("dry_run = true\n");
    assert_rejected(
        config.run(&["daemon", "--foreground", "--dry-run"]),
        "dry_run = true",
    );
}

#[test]
fn daemon_start_rejects_config_parse_errors() {
    let config = TempConfig::new();
    config.write_config("dry_run = true\ninvalid line\n");
    assert_rejected(
        config.run(&["daemon", "--foreground"]),
        "expected key = value",
    );
}

#[test]
fn daemon_start_rejects_config_validation_errors() {
    let config = TempConfig::new();
    config.write_config("dry_run = true\nactive_poll_ms = 2000\nidle_poll_ms = 1000\n");
    assert_rejected(
        config.run(&["daemon", "--foreground"]),
        "must be >= active_poll_ms",
    );
}

#[test]
fn clean_apply_rejects_config_errors() {
    let config = TempConfig::new();
    for (body, diagnostic) in [
        ("dry_run = true\ninvalid line\n", "expected key = value"),
        (
            "dry_run = true\nactive_poll_ms = 2000\nidle_poll_ms = 1000\n",
            "must be >= active_poll_ms",
        ),
    ] {
        config.write_config(body);
        assert_rejected(config.run(&["clean", "--apply"]), diagnostic);
    }
}

#[test]
fn clean_apply_with_dry_run_is_allowed() {
    let config = TempConfig::new();
    config.write_config("dry_run = true\n");
    let output = config.run(&["clean", "--apply", "--dry-run"]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("nothing deleted"),
        "{output:?}"
    );
}
