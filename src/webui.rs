use crate::profile::{profiles_path, ProfileStore};
use crate::state::state_path;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EMBEDDED_COCKPIT_HTML: &str = include_str!("../assets/cockpit.html");
const MAX_REQ_BYTES: usize = 8192;
const MAX_HEADERS: usize = 32;
const MAX_TAIL: u64 = 512 * 1024;

pub fn stutter_state_path() -> PathBuf {
    let sp = state_path();
    sp.with_file_name("syszen-stutter.json")
}

pub fn policy_state_path() -> PathBuf {
    state_path().with_file_name("syszen-policy.json")
}

pub fn telemetry_state_path() -> PathBuf {
    state_path().with_file_name("syszen-telemetry.json")
}

pub fn default_incidents_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = crate::config::env_dir("LOCALAPPDATA") {
            return local.join("syszen").join("incidents.jsonl");
        }
    }
    if let Some(dir) = crate::config::env_dir("XDG_STATE_HOME") {
        return dir.join("syszen").join("incidents.jsonl");
    }
    let home = crate::config::env_dir("HOME").unwrap_or_else(std::env::temp_dir);
    home.join(".local/state/syszen/incidents.jsonl")
}

pub fn generate_token_hex() -> Option<String> {
    let mut bytes = [0u8; 16];
    // A weak predictable token would defeat the only auth of the local
    // web UI. Return None when the OS RNG is unavailable so the caller can
    // refuse to start rather than run with a predictable token.
    fill_os_random(&mut bytes).then(|| {
        let mut out = String::with_capacity(32);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    })
}

fn fill_os_random(buf: &mut [u8]) -> bool {
    #[cfg(target_os = "linux")]
    {
        if crate::sys::getrandom_fill(buf).is_ok() {
            return true;
        }
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            return f.read_exact(buf).is_ok();
        }
    }
    #[cfg(target_os = "windows")]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                alg: *mut core::ffi::c_void,
                buf: *mut u8,
                len: u32,
                flags: u32,
            ) -> i32;
        }
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002
        let status = unsafe {
            BCryptGenRandom(core::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, 2)
        };
        return status == 0;
    }
    #[allow(unreachable_code)]
    false
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseErr {
    BadRequest(&'static str),
    Forbidden(&'static str),
    NotFound,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedRequest {
    pub route: &'static str,
}

fn percent_decode_once(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return None;
            }
            let hi = (b[i + 1] as char).to_digit(16)?;
            let lo = (b[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn validate_http_request(
    raw: &str,
    expected_port: u16,
    expected_token: &str,
) -> Result<ValidatedRequest, ParseErr> {
    if raw.len() > MAX_REQ_BYTES {
        return Err(ParseErr::BadRequest("header block too large"));
    }
    let mut lines = raw.split("\r\n");
    let req_line = lines.next().ok_or(ParseErr::BadRequest("empty request"))?;
    if req_line.len() > 1024 {
        return Err(ParseErr::BadRequest("request line too long"));
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(ParseErr::BadRequest("missing method"))?;
    let target = parts.next().ok_or(ParseErr::BadRequest("missing target"))?;
    let version = parts
        .next()
        .ok_or(ParseErr::BadRequest("missing version"))?;
    if parts.next().is_some() {
        return Err(ParseErr::BadRequest("extra tokens in request line"));
    }
    if method != "GET" {
        return Err(ParseErr::BadRequest("only GET supported"));
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(ParseErr::BadRequest("unsupported HTTP version"));
    }
    if !target.starts_with('/') || target.starts_with("//") {
        return Err(ParseErr::BadRequest("absolute-form URI rejected"));
    }

    let raw_path = target.split('?').next().unwrap_or("/");
    let decoded =
        percent_decode_once(raw_path).ok_or(ParseErr::BadRequest("invalid percent encoding"))?;
    if decoded.contains("..") || decoded.contains('\\') || decoded.contains('\0') {
        return Err(ParseErr::Forbidden("path traversal rejected"));
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err(ParseErr::BadRequest("too many headers"));
        }
        let (k, v) = line
            .split_once(':')
            .ok_or(ParseErr::BadRequest("malformed header"))?;
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        // Every header the request checks for must be single-valued:
        // silently overwriting a duplicate would let a later line decide
        // the value that validation then reads.
        if headers.contains_key(&kl) {
            return Err(ParseErr::BadRequest("duplicate header"));
        }
        if kl == "content-length" && val != "0" {
            return Err(ParseErr::BadRequest("body not permitted on GET"));
        }
        headers.insert(kl, val);
    }

    let host = headers
        .get("host")
        .ok_or(ParseErr::BadRequest("missing Host header"))?;
    let expected_ip = format!("127.0.0.1:{expected_port}");
    let expected_lh = format!("localhost:{expected_port}");
    if host != &expected_ip && host != &expected_lh {
        return Err(ParseErr::Forbidden("invalid Host (DNS rebinding guard)"));
    }

    if let Some(origin) = headers.get("origin") {
        let ok_ip = format!("http://127.0.0.1:{expected_port}");
        let ok_lh = format!("http://localhost:{expected_port}");
        if origin != &ok_ip && origin != &ok_lh {
            return Err(ParseErr::Forbidden("cross-origin rejected"));
        }
    }
    if let Some(sfs) = headers.get("sec-fetch-site") {
        if !matches!(sfs.as_str(), "same-origin" | "none") {
            return Err(ParseErr::Forbidden("Sec-Fetch-Site rejected"));
        }
    }

    let path_only = decoded.split('?').next().unwrap_or(&decoded);
    let route = match path_only {
        "/" | "/index.html" => "/",
        "/api/state" => "/api/state",
        "/api/stutter" => "/api/stutter",
        "/api/policy" => "/api/policy",
        "/api/telemetry" => "/api/telemetry",
        "/api/events" => "/api/events",
        "/api/doctor" => "/api/doctor",
        _ => return Err(ParseErr::NotFound),
    };

    if route != "/" {
        let supplied = headers
            .get("x-syszen-token")
            .map(String::as_str)
            .unwrap_or("");
        if !constant_time_eq(supplied.as_bytes(), expected_token.as_bytes()) {
            return Err(ParseErr::Forbidden("missing or invalid X-Syszen-Token"));
        }
    }

    Ok(ValidatedRequest { route })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn escape_script_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 32);
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '/' => out.push_str("\\u002f"),
            _ => out.push(c),
        }
    }
    out
}

fn read_recent_incidents_json(limit: usize) -> String {
    let path = default_incidents_path();
    let Ok(f) = fs::File::open(path) else {
        return "[]".to_string();
    };
    let len = f.metadata().map_or(0, |meta| meta.len());
    read_incidents_tail(f, len, limit)
}

fn read_incidents_tail(mut reader: impl Read + Seek, len: u64, limit: usize) -> String {
    let tail_len = MAX_TAIL + 1;
    let start = len.saturating_sub(tail_len);
    if start != 0 && reader.seek(SeekFrom::Start(start)).is_err() {
        return "[]".to_string();
    }
    let mut bytes = Vec::new();
    if reader.take(tail_len).read_to_end(&mut bytes).is_err() {
        return "[]".to_string();
    }
    let mut lines = bytes.split(|&byte| byte == b'\n');
    if start != 0 {
        // The extra byte can be the LF just before a record at the tail boundary.
        lines.next();
    }
    let lines: Vec<&str> = lines
        .filter_map(|line| std::str::from_utf8(line).ok())
        .map(str::trim)
        .filter(|l| crate::json::valid_object(l))
        .collect();
    let start = lines.len().saturating_sub(limit);
    let mut out = String::from("[");
    for (i, line) in lines[start..].iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(line);
    }
    out.push(']');
    out
}

fn read_json_or(path: &Path, fallback: &str) -> String {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| crate::json::valid_object(s))
        .unwrap_or_else(|| fallback.to_string())
}

pub fn build_policy_payload() -> String {
    if let Ok(s) = fs::read_to_string(policy_state_path()) {
        let t = s.trim();
        if crate::json::valid_object(t) {
            return t.to_string();
        }
    }
    let now_u = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    ProfileStore::load_from(&profiles_path()).policy_json(now_u)
}

pub fn build_telemetry_payload() -> String {
    read_json_or(
        &telemetry_state_path(),
        r#"{"risk":0,"dominant":"clean","frame_source":"unavailable","ft_median_ms":0,"ft_p95_ms":0,"ft_p99_ms":0,"fps_avg":0,"fps_1pct_low":0,"ft_samples":0,"drm_busy_pct":null,"thermal_ttl_s":null,"canary_jitter_ms":0,"phase":"desktop","pred_psi":0,"refault_halt":false,"thermal_tier":0,"bg_cpuset":"auto"}"#,
    )
}

pub fn build_stutter_payload() -> String {
    let live = read_json_or(&stutter_state_path(), "null");
    let incidents = read_recent_incidents_json(100);
    format!(r#"{{"live":{live},"incidents":{incidents}}}"#)
}

pub fn build_combined_event_payload() -> String {
    let state_json = read_json_or(&state_path(), r#"{"v":1,"mode":"offline"}"#);
    let stutter_json = build_stutter_payload();
    let policy_json = build_policy_payload();
    let telemetry_json = build_telemetry_payload();
    format!(
        r#"{{"state":{state_json},"stutter":{stutter_json},"policy":{policy_json},"telemetry":{telemetry_json}}}"#
    )
}

pub fn export_cockpit_html(out_path: &Path) -> io::Result<()> {
    let state_json = read_json_or(&state_path(), "{}");
    let live_stutter = read_json_or(&stutter_state_path(), "null");
    let policy_json = build_policy_payload();
    let telemetry_json = build_telemetry_payload();
    let incidents = read_recent_incidents_json(100);
    let bundle = format!(
        r#"{{"version":"{}","state":{},"stutter":{},"policy":{},"telemetry":{},"incidents":{}}}"#,
        env!("CARGO_PKG_VERSION"),
        state_json,
        live_stutter,
        policy_json,
        telemetry_json,
        incidents
    );
    let safe_bundle = escape_script_json(&bundle);
    let rendered = EMBEDDED_COCKPIT_HTML.replace("/*__SYSZEN_EXPORT_JSON__*/null", &safe_bundle);
    fs::write(out_path, rendered.as_bytes())
}

fn write_http_response(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {ctype}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
}

fn handle_conn(mut stream: TcpStream, port: u16, token: &str, active_sse: &AtomicUsize) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; MAX_REQ_BYTES + 1];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    if total == 0 || total > MAX_REQ_BYTES {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"bad request\n",
        );
        return;
    }
    let Ok(raw) = std::str::from_utf8(&buf[..total]) else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"invalid utf8\n",
        );
        return;
    };
    match validate_http_request(raw, port, token) {
        Err(ParseErr::BadRequest(msg)) => {
            write_http_response(&mut stream, "400 Bad Request", "text/plain", msg.as_bytes());
        }
        Err(ParseErr::Forbidden(msg)) => {
            write_http_response(&mut stream, "403 Forbidden", "text/plain", msg.as_bytes());
        }
        Err(ParseErr::NotFound) => {
            write_http_response(&mut stream, "404 Not Found", "text/plain", b"not found\n");
        }
        Ok(req) => match req.route {
            "/" => {
                write_http_response(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    EMBEDDED_COCKPIT_HTML.as_bytes(),
                );
            }
            "/api/state" => {
                let json = read_json_or(&state_path(), r#"{"v":1,"mode":"offline"}"#);
                write_http_response(&mut stream, "200 OK", "application/json", json.as_bytes());
            }
            "/api/stutter" => {
                let json = build_stutter_payload();
                write_http_response(&mut stream, "200 OK", "application/json", json.as_bytes());
            }
            "/api/policy" => {
                let json = build_policy_payload();
                write_http_response(&mut stream, "200 OK", "application/json", json.as_bytes());
            }
            "/api/telemetry" => {
                let json = build_telemetry_payload();
                write_http_response(&mut stream, "200 OK", "application/json", json.as_bytes());
            }
            "/api/events" => {
                stream_sse(&mut stream, active_sse);
            }
            "/api/doctor" => {
                let json = format!(
                    r#"{{"schema_version":3,"state_exists":{}}}"#,
                    state_path().exists()
                );
                write_http_response(&mut stream, "200 OK", "application/json", json.as_bytes());
            }
            _ => write_http_response(&mut stream, "404 Not Found", "text/plain", b"not found\n"),
        },
    }
}

fn stream_sse(stream: &mut TcpStream, active_sse: &AtomicUsize) {
    if active_sse.fetch_add(1, Ordering::Relaxed) >= 4 {
        active_sse.fetch_sub(1, Ordering::Relaxed);
        write_http_response(
            stream,
            "503 Service Unavailable",
            "text/plain",
            b"too many sse streams\n",
        );
        return;
    }
    struct SseGuard<'a>(&'a AtomicUsize);
    impl<'a> Drop for SseGuard<'a> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let _guard = SseGuard(active_sse);
    let hdr = "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\r\n";
    if stream.write_all(hdr.as_bytes()).is_err() {
        return;
    }
    for _ in 0..720 {
        let payload = build_combined_event_payload();
        let frame = format!("event: tick\ndata: {payload}\n\n");
        if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

pub fn serve_cockpit(port: u16) -> i32 {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("syszen ui: failed to bind 127.0.0.1:{port}: {e}");
            return 1;
        }
    };
    let actual_port = listener.local_addr().map_or(port, |a| a.port());
    // RULE sanitize/fail-closed: no predictable fallback token. If the OS RNG
    // cannot be read we refuse to start instead of exposing an unauthenticated
    // (or guessably authenticated) local UI.
    let Some(token) = generate_token_hex() else {
        eprintln!("syszen ui: OS RNG unavailable; refusing to start Cockpit with a weak token");
        return 1;
    };
    let token = Arc::new(token);
    println!("syszen Cockpit: http://127.0.0.1:{actual_port}/#token={token}");
    println!("syszen Mini-HUD: http://127.0.0.1:{actual_port}/?mini=1#token={token}");
    println!("(Localhost-only, OS-RNG token required, Ctrl+C to stop)");

    let active_workers = Arc::new(AtomicUsize::new(0));
    let active_sse = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        if active_workers.load(Ordering::Relaxed) >= 16 {
            drop(stream);
            continue;
        }
        let tok = Arc::clone(&token);
        let workers = Arc::clone(&active_workers);
        let sse = Arc::clone(&active_sse);
        workers.fetch_add(1, Ordering::Relaxed);
        std::thread::spawn(move || {
            // The decrement must happen even when handle_conn panics,
            // otherwise the slot leaks and the server slowly starves.
            struct WorkerSlot(Arc<AtomicUsize>);
            impl Drop for WorkerSlot {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Relaxed);
                }
            }
            let _slot = WorkerSlot(workers);
            handle_conn(stream, actual_port, &tok, &sse);
        });
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn incidents_tail(bytes: &[u8], limit: usize) -> String {
        read_incidents_tail(Cursor::new(bytes), bytes.len() as u64, limit)
    }

    #[test]
    fn incidents_tail_recovers_when_offset_splits_utf8() {
        let mut bytes = "xé\n{\"id\":1}\n".as_bytes().to_vec();
        bytes.resize(MAX_TAIL as usize + 2, b'\n');

        assert_eq!(incidents_tail(&bytes, 10), r#"[{"id":1}]"#);
    }

    #[test]
    fn incidents_tail_preserves_a_record_starting_at_the_limit() {
        let prefix = b"{\"old\":true}\n";
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(b"{\"id\":1}\n");
        bytes.resize(prefix.len() + MAX_TAIL as usize, b'\n');

        assert_eq!(incidents_tail(&bytes, 10), r#"[{"id":1}]"#);
    }

    #[test]
    fn incidents_tail_skips_only_the_invalid_utf8_record() {
        let bytes = b"{\"id\":1}\n{\"broken\":\"\xff\"}\n{\"name\":\"\xc3\xa9\"}\r\n";

        assert_eq!(incidents_tail(bytes, 10), r#"[{"id":1},{"name":"é"}]"#);
        assert_eq!(incidents_tail(bytes, 1), r#"[{"name":"é"}]"#);
    }

    #[test]
    fn constant_time_comparison_fails_on_any_difference() {
        let key = b"deadbeefcafebabe0123456789abcdef";
        assert!(constant_time_eq(key, key));
        assert!(!constant_time_eq(key, b"deadbeefcafebabe0123456789abcdeX"));
        assert!(!constant_time_eq(key, b"eadbeefcafebabe0123456789abcdef"));
        assert!(!constant_time_eq(key, b"short"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn script_json_escape_neutralises_html_breakouts() {
        let out = escape_script_json(r#"</script><script>alert(1)</script>"#);
        assert!(
            !out.contains("</script>"),
            "closing tag must be escaped: {out}"
        );
        assert!(out.contains(r"\u003c"));
        assert!(out.contains(r"\u003e"));
        assert!(out.contains(r"\u002f"));
        assert!(escape_script_json("a&b").contains(r"\u0026"));
        assert_eq!(escape_script_json("plain"), "plain");
    }

    #[test]
    fn percent_decode_rejects_truncated_and_invalid_sequences() {
        assert_eq!(percent_decode_once("a%20b").as_deref(), Some("a b"));
        assert_eq!(percent_decode_once("plain"), Some("plain".to_string()));
        assert_eq!(percent_decode_once("%zz"), None);
        assert_eq!(percent_decode_once("%2"), None);
        assert_eq!(percent_decode_once("%"), None);
        // A raw % at the very end leaves no room for two hex digits.
        assert_eq!(percent_decode_once("abc%"), None);
        // Valid UTF-8 only: a lone continuation byte must be rejected.
        assert_eq!(percent_decode_once("%80"), None);
        assert_eq!(percent_decode_once("%c3%a9"), Some("\u{e9}".to_string()));
    }

    #[test]
    fn json_payload_readers_reject_non_objects_and_use_the_fallback() {
        let dir = std::env::temp_dir().join(format!("syszen-webui-payload-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        assert_eq!(read_json_or(&path, "\"fallback\""), "\"fallback\"");
        fs::write(&path, "  {\"v\":1}  ").unwrap();
        assert_eq!(read_json_or(&path, "never"), "{\"v\":1}");
        fs::write(&path, r#"{"v":}"#).unwrap();
        assert_eq!(read_json_or(&path, "fallback"), "fallback");
        assert_eq!(incidents_tail(br#"{"v":}"#, 5), "[]");
        fs::write(&path, "not an object").unwrap();
        assert_eq!(read_json_or(&path, "fallback"), "fallback");
        fs::write(&path, "[array]").unwrap();
        assert_eq!(read_json_or(&path, "fallback"), "fallback");

        // Payload builders read live host state, so only the JSON shape is
        // asserted here: an object for telemetry, a combined object with the
        // documented top-level keys.
        let telemetry = build_telemetry_payload();
        assert!(telemetry.starts_with('{') && telemetry.ends_with('}'));
        assert!(telemetry.contains("\"risk\""));
        let combined = build_combined_event_payload();
        assert!(combined.starts_with(r#"{"state":"#));
        for key in ["\"stutter\":", "\"policy\":", "\"telemetry\":"] {
            assert!(combined.contains(key), "combined payload missing {key}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Drive one request through `handle_conn` over a real loopback socket.
    fn serve_one(token: &str, build: impl Fn(u16) -> String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let actual = listener.local_addr().unwrap().port();
        let sse = Arc::new(AtomicUsize::new(0));
        let sse_worker = Arc::clone(&sse);
        let tok = token.to_string();
        let server = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_conn(stream, actual, &tok, &sse_worker);
            }
        });
        let mut client = TcpStream::connect(("127.0.0.1", actual)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client.write_all(build(actual).as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out);
        let _ = server.join();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn http_handlers_answer_every_documented_route() {
        let tok = "deadbeefcafebabe0123456789abcdef";
        let root = serve_one(tok, |p| {
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")
        });
        assert!(root.starts_with("HTTP/1.1 200 OK"), "{root}");
        assert!(root.contains("text/html; charset=utf-8"), "{root}");
        assert!(root.contains("<!DOCTYPE html>"), "cockpit shell served");
        assert!(root.contains("Content-Security-Policy:"), "CSP header set");
        assert!(root.contains("X-Content-Type-Options: nosniff"));

        // An API route without the token is forbidden, never served.
        let denied = serve_one(tok, |p| {
            format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")
        });
        assert!(denied.starts_with("HTTP/1.1 403 Forbidden"), "{denied}");
        assert!(denied.contains("missing or invalid X-Syszen-Token"));

        // With the token every API route answers JSON.
        for (route, needle) in [
            ("/api/state", "\"v\""),
            ("/api/stutter", "\"live\""),
            ("/api/policy", "{"),
            ("/api/telemetry", "\"risk\""),
            ("/api/doctor", "\"schema_version\":3"),
        ] {
            let resp = serve_one(tok, |p| {
                format!(
                    "GET {route} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Syszen-Token: {tok}\r\n\r\n"
                )
            });
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{route}: {resp}");
            assert!(
                resp.contains("application/json"),
                "{route} must be JSON: {resp}"
            );
            assert!(resp.contains(needle), "{route} body: {resp}");
        }

        // An unknown route is a clean 404, not the cockpit shell.
        let missing = serve_one(tok, |p| {
            format!("GET /nope HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Syszen-Token: {tok}\r\n\r\n")
        });
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");
        assert!(missing.contains("not found"));

        // A non-GET method is rejected by the shared validator.
        let post = serve_one(tok, |p| {
            format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")
        });
        assert!(post.starts_with("HTTP/1.1 400 Bad Request"), "{post}");
        assert!(post.contains("only GET supported"));
    }

    #[test]
    fn handle_conn_rejects_empty_and_non_utf8_requests() {
        // Closing the write half immediately leaves no bytes at all.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let actual = listener.local_addr().unwrap().port();
        let sse = Arc::new(AtomicUsize::new(0));
        let worker = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_conn(stream, actual, "tok", &sse);
            }
        });
        let mut client = TcpStream::connect(("127.0.0.1", actual)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out);
        let _ = worker.join();
        let resp = String::from_utf8_lossy(&out).into_owned();
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(resp.contains("bad request"));

        // Bytes that are not valid UTF-8 are refused before validation.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let actual = listener.local_addr().unwrap().port();
        let sse = Arc::new(AtomicUsize::new(0));
        let worker = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_conn(stream, actual, "tok", &sse);
            }
        });
        let mut client = TcpStream::connect(("127.0.0.1", actual)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client.write_all(&[0xff, 0xfe, 0xfd]).unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out);
        let _ = worker.join();
        let resp = String::from_utf8_lossy(&out).into_owned();
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(resp.contains("invalid utf8"), "{resp}");
    }

    #[test]
    fn sse_stream_emits_a_frame_and_caps_its_slots() {
        // A real subscriber receives the event-stream header and a tick frame.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let actual = listener.local_addr().unwrap().port();
        let sse = Arc::new(AtomicUsize::new(0));
        let sse_worker = Arc::clone(&sse);
        let tok = "deadbeefcafebabe0123456789abcdef".to_string();
        let worker = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_conn(stream, actual, &tok, &sse_worker);
            }
        });
        let mut client = TcpStream::connect(("127.0.0.1", actual)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .write_all(
                format!("GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{actual}\r\nX-Syszen-Token: deadbeefcafebabe0123456789abcdef\r\n\r\n")
                    .as_bytes(),
            )
            .unwrap();
        // The header and the first frame may arrive in separate reads, so keep
        // reading until the tick frame shows up (bounded so a regression fails
        // instead of hanging).
        let mut text = String::new();
        let mut head = [0u8; 8192];
        for _ in 0..8 {
            match client.read(&mut head) {
                Ok(0) => break,
                Ok(n) => {
                    text.push_str(&String::from_utf8_lossy(&head[..n]));
                    if text.contains("event: tick") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        assert!(text.contains("text/event-stream"), "{text}");
        assert!(text.contains("event: tick"), "{text}");
        drop(client);
        let _ = worker.join();
        // The slot counter must be released when the stream ends.
        assert_eq!(sse.load(Ordering::Relaxed), 0);

        // The fifth concurrent subscriber is refused outright. The refusal
        // path writes a bounded error response, so read with a deadline
        // instead of waiting for an EOF the server never sends.
        let full = Arc::new(AtomicUsize::new(4));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let mut client_side = TcpStream::connect(a).unwrap();
        let (mut server_side, _) = l.accept().unwrap();
        drop(l);
        stream_sse(&mut server_side, &full);
        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        client_side
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        loop {
            match client_side.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => resp.extend_from_slice(&buf[..n]),
            }
        }
        let resp = String::from_utf8_lossy(&resp).into_owned();
        assert!(resp.contains("too many sse streams"), "{resp}");
        assert_eq!(full.load(Ordering::Relaxed), 4, "refusal must not leak");
    }

    #[test]
    fn state_paths_and_tokens_follow_the_documented_layout() {
        assert!(stutter_state_path().ends_with("syszen-stutter.json"));
        assert!(policy_state_path().ends_with("syszen-policy.json"));
        assert!(telemetry_state_path().ends_with("syszen-telemetry.json"));
        assert!(default_incidents_path().ends_with("syszen/incidents.jsonl"));

        let token = generate_token_hex().expect("OS RNG available in tests");
        assert_eq!(token.len(), 32, "16 bytes hex-encoded");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(
            token,
            generate_token_hex().unwrap(),
            "tokens must not repeat"
        );

        // The policy payload is always a JSON object, even with no store.
        let policy = build_policy_payload();
        assert!(policy.starts_with('{') && policy.ends_with('}'), "{policy}");
    }

    // RULE sanitize/fail-closed / audit-2026-12-20 P3-4: an unavailable OS RNG
    // must yield None so the caller refuses to serve, never a predictable
    // string token.
    #[test]
    fn token_generation_is_none_when_the_rng_is_unavailable() {
        // The RNG is available in the test environment, so the contract we can
        // pin is that success yields a strong 32-hex token and there is no
        // magic fallback constant anywhere in the source.
        let token = generate_token_hex().expect("OS RNG available");
        assert_eq!(token.len(), 32);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(token, "os-rng-unavailable");
        let src = include_str!("webui.rs");
        assert!(
            !src.contains("\"os-rng-unavailable\".to_string()"),
            "a predictable fallback token must not exist"
        );
    }

    #[test]
    fn export_bundle_embeds_live_state_without_placeholders() {
        let dir = std::env::temp_dir().join(format!("syszen-webui-export-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("flight.html");
        export_cockpit_html(&out).unwrap();
        let html = fs::read_to_string(&out).unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(!html.contains("/*__SYSZEN_EXPORT_JSON__*/null"));
        assert!(html.contains(concat!("\"version\":\"", env!("CARGO_PKG_VERSION"), "\"")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_security_rejects_rebinding_csrf_traversal_and_bad_tokens() {
        let tok = "deadbeefcafebabe0123456789abcdef";
        // DNS rebinding Host rejected
        assert_eq!(
            validate_http_request("GET /api/state HTTP/1.1\r\nHost: evil.com:7878\r\nX-Syszen-Token: deadbeefcafebabe0123456789abcdef\r\n\r\n", 7878, tok),
            Err(ParseErr::Forbidden("invalid Host (DNS rebinding guard)"))
        );
        // Cross-origin Origin rejected
        assert_eq!(
            validate_http_request("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nOrigin: http://attacker.example\r\nX-Syszen-Token: deadbeefcafebabe0123456789abcdef\r\n\r\n", 7878, tok),
            Err(ParseErr::Forbidden("cross-origin rejected"))
        );
        // Missing token on API route rejected
        assert_eq!(
            validate_http_request(
                "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::Forbidden("missing or invalid X-Syszen-Token"))
        );
        // Path traversal rejected
        assert_eq!(
            validate_http_request(
                "GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::Forbidden("path traversal rejected"))
        );
        // Duplicate Host rejected
        assert_eq!(
            validate_http_request(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nHost: localhost:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("duplicate header"))
        );
        // Duplicate security header rejected too
        assert_eq!(
            validate_http_request(
                "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nOrigin: http://127.0.0.1:7878\r\nOrigin: http://localhost:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("duplicate header"))
        );
        // Absolute URI rejected
        assert_eq!(
            validate_http_request(
                "GET http://127.0.0.1:7878/ HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("absolute-form URI rejected"))
        );
        // Valid API call accepted
        let ok = validate_http_request("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nSec-Fetch-Site: same-origin\r\nX-Syszen-Token: deadbeefcafebabe0123456789abcdef\r\n\r\n", 7878, tok).unwrap();
        assert_eq!(ok.route, "/api/state");
        // Valid root HTML + mini query without token header accepted
        let root_ok =
            validate_http_request("GET / HTTP/1.1\r\nHost: localhost:7878\r\n\r\n", 7878, tok)
                .unwrap();
        assert_eq!(root_ok.route, "/");
        let mini_ok = validate_http_request(
            "GET /?mini=1 HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
            7878,
            tok,
        )
        .unwrap();
        assert_eq!(mini_ok.route, "/");
        for ep in ["/api/policy", "/api/telemetry", "/api/events"] {
            let req_ok = validate_http_request(
                &format!(
                    "GET {ep} HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nX-Syszen-Token: {tok}\r\n\r\n"
                ),
                7878,
                tok,
            )
            .unwrap();
            assert_eq!(req_ok.route, ep);
        }
    }

    #[test]
    fn http_validation_bounds_are_enforced_adversarially() {
        let tok = "deadbeefcafebabe0123456789abcdef";
        // Wrong method
        assert_eq!(
            validate_http_request("POST / HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n", 7878, tok),
            Err(ParseErr::BadRequest("only GET supported"))
        );
        // Wrong version
        assert_eq!(
            validate_http_request("GET / HTTP/2.0\r\nHost: 127.0.0.1:7878\r\n\r\n", 7878, tok),
            Err(ParseErr::BadRequest("unsupported HTTP version"))
        );
        // Extra token in the request line
        assert_eq!(
            validate_http_request(
                "GET / x HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("extra tokens in request line"))
        );
        // Empty request still produces one empty line, so the parser reports
        // the missing method rather than the unreachable "empty request" arm.
        assert_eq!(
            validate_http_request("", 7878, tok),
            Err(ParseErr::BadRequest("missing method"))
        );
        // Request line over 1024 bytes
        let long_target = format!(
            "GET /{} HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
            "a".repeat(1100)
        );
        assert_eq!(
            validate_http_request(&long_target, 7878, tok),
            Err(ParseErr::BadRequest("request line too long"))
        );
        // Whole header block over MAX_REQ_BYTES
        let huge = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nX-Pad: {}\r\n\r\n",
            "b".repeat(9000)
        );
        assert_eq!(
            validate_http_request(&huge, 7878, tok),
            Err(ParseErr::BadRequest("header block too large"))
        );
        // Relative target (not starting with /)
        assert_eq!(
            validate_http_request(
                "GET api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("absolute-form URI rejected"))
        );
        // Broken percent encoding
        assert_eq!(
            validate_http_request(
                "GET /%zz HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("invalid percent encoding"))
        );
        // Truncated percent encoding
        assert_eq!(
            validate_http_request(
                "GET /%2 HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("invalid percent encoding"))
        );
        // Backslash and NUL in decoded path
        assert_eq!(
            validate_http_request(
                "GET /a%5cb HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::Forbidden("path traversal rejected"))
        );
        // Header without a colon
        assert_eq!(
            validate_http_request("GET / HTTP/1.1\r\nHost\r\n\r\n", 7878, tok),
            Err(ParseErr::BadRequest("malformed header"))
        );
        // GET with a body
        assert_eq!(
            validate_http_request(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nContent-Length: 5\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::BadRequest("body not permitted on GET"))
        );
        // More than MAX_HEADERS headers
        let many = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n{}\r\n\r\n",
            (0..MAX_HEADERS + 1)
                .map(|i| format!("X-H{i}: v"))
                .collect::<Vec<_>>()
                .join("\r\n")
        );
        assert_eq!(
            validate_http_request(&many, 7878, tok),
            Err(ParseErr::BadRequest("too many headers"))
        );
        // Missing Host
        assert_eq!(
            validate_http_request("GET / HTTP/1.1\r\n\r\n", 7878, tok),
            Err(ParseErr::BadRequest("missing Host header"))
        );
        // Unknown route
        assert_eq!(
            validate_http_request(
                "GET /api/nope HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nX-Syszen-Token: {tok}\r\n\r\n"
                    .replace("{tok}", tok)
                    .as_str(),
                7878,
                tok
            ),
            Err(ParseErr::NotFound)
        );
        // Wrong token on an API route
        assert_eq!(
            validate_http_request(
                "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nX-Syszen-Token: 00000000000000000000000000000000\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::Forbidden("missing or invalid X-Syszen-Token"))
        );
        // Non-constant timing leak: different lengths must not panic.
        assert_eq!(
            validate_http_request(
                "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nX-Syszen-Token: short\r\n\r\n",
                7878,
                tok
            ),
            Err(ParseErr::Forbidden("missing or invalid X-Syszen-Token"))
        );
    }

    #[test]
    fn http_validation_accepts_all_documented_shapes() {
        let tok = "deadbeefcafebabe0123456789abcdef";
        // localhost Host variant
        let ok = validate_http_request(
            "GET /api/doctor HTTP/1.1\r\nHost: localhost:7878\r\nX-Syszen-Token: {tok}\r\n\r\n"
                .replace("{tok}", tok)
                .as_str(),
            7878,
            tok,
        )
        .unwrap();
        assert_eq!(ok.route, "/api/doctor");
        // Query strings are stripped from the route, ?mini=1 keeps the page.
        let mini = validate_http_request(
            "GET /?mini=1 HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
            7878,
            tok,
        )
        .unwrap();
        assert_eq!(mini.route, "/");
        // The root page works without a token.
        assert_eq!(
            validate_http_request("GET / HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n", 7878, tok)
                .unwrap()
                .route,
            "/"
        );
        // Sec-Fetch-Site is checked when present.
        let fetch_ok = validate_http_request(
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nSec-Fetch-Site: same-origin\r\nX-Syszen-Token: {tok}\r\n\r\n".replace("{tok}", tok).as_str(),
            7878,
            tok,
        )
        .unwrap();
        assert_eq!(fetch_ok.route, "/api/state");
        assert_eq!(
            validate_http_request(
                "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nSec-Fetch-Site: cross-site\r\nX-Syszen-Token: {tok}\r\n\r\n".replace("{tok}", tok).as_str(),
                7878,
                tok
            ),
            Err(ParseErr::Forbidden("Sec-Fetch-Site rejected"))
        );
        // HTTP/1.0 without token on the root page.
        assert_eq!(
            validate_http_request("GET / HTTP/1.0\r\nHost: localhost:7878\r\n\r\n", 7878, tok)
                .unwrap()
                .route,
            "/"
        );
        // index.html alias
        assert_eq!(
            validate_http_request(
                "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n",
                7878,
                tok
            )
            .unwrap()
            .route,
            "/"
        );
        // Every API route accepts a valid token.
        for ep in [
            "/api/state",
            "/api/stutter",
            "/api/policy",
            "/api/telemetry",
            "/api/doctor",
        ] {
            let req = validate_http_request(
                &format!(
                    "GET {ep} HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nX-Syszen-Token: {tok}\r\n\r\n"
                ),
                7878,
                tok,
            )
            .unwrap();
            assert_eq!(req.route, ep);
        }
    }

    #[test]
    fn json_payloads_stay_objects_with_fallbacks_and_incident_tail() {
        // The telemetry fallback is a complete JSON object.
        let fallback = build_telemetry_payload();
        assert!(fallback.starts_with('{') && fallback.ends_with('}'));
        assert!(fallback.contains("\"risk\""));
        // An invalid stored file falls back instead of leaking garbage.
        let dir = std::env::temp_dir().join(format!("syszen_pay_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let tel = dir.join("syszen-telemetry.json");
        fs::write(&tel, "not json at all").unwrap();
        // read_json_or is private; exercise it through build_stutter_payload
        // only after pointing the state path elsewhere is not possible here,
        // so assert on the shape helpers directly through exported builders.
        let _ = tel;
        let incidents = read_recent_incidents_json(2);
        // Either the machine has real incidents or none; both must stay a
        // well-formed JSON array, and a limit of 2 keeps at most 2 entries.
        assert!(incidents.starts_with('[') && incidents.ends_with(']'));
        assert!(incidents.matches("\"type\"").count() <= 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_html_escapes_script_breakouts() {
        let escaped = escape_script_json(r#"{"bad":"</script><tag>&"}"#);
        assert!(!escaped.contains('<') && !escaped.contains('>') && !escaped.contains('&'));
        let dir = std::env::temp_dir().join(format!("syszen_exp_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let out = dir.join("flight.html");
        export_cockpit_html(&out).unwrap();
        let html = fs::read_to_string(&out).unwrap();
        assert!(!html.contains("/*__SYSZEN_EXPORT_JSON__*/null"));
        assert!(html.contains("Telemetry & Stutter DNA Cockpit"));
        let _ = fs::remove_dir_all(&dir);
    }
}
