use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub model_path: PathBuf,
    pub mmproj_path: String,
    pub threads: usize,
    pub ctx_size: u64,
    pub kv_cache_type: String,
    pub flash_attn: bool,
    pub n_gpu_layers: u64,
    pub port: u16,
    pub idle_timeout_secs: u64,
}

impl EngineConfig {
    pub fn from_toml_file(path: &Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(Self::from_map(&gguf_inspect::parse_config_toml(&text)))
    }
    pub fn from_map(m: &BTreeMap<String, String>) -> Self {
        let get = |k: &str, d: &str| m.get(k).cloned().unwrap_or_else(|| d.to_string());
        EngineConfig {
            model_path: PathBuf::from(get("model_path", "")),
            mmproj_path: get("mmproj_path", ""),
            threads: get("threads", "4").parse().unwrap_or(4),
            ctx_size: get("ctx_size", "8192").parse().unwrap_or(8192),
            kv_cache_type: get("kv_cache_type", "q4_0"),
            flash_attn: get("flash_attn", "true") == "true",
            n_gpu_layers: get("n_gpu_layers", "0").parse().unwrap_or(0),
            port: get("port", "18080").parse().unwrap_or(18080),
            idle_timeout_secs: get("idle_timeout_secs", "300").parse().unwrap_or(300),
        }
    }
    pub fn internal_port(&self) -> u16 {
        self.port.saturating_add(1)
    }
}

pub fn state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("ZEROSTUDIO_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("zerostudio").join("zero-engine");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("zerostudio")
        .join("zero-engine")
}

pub fn find_server_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("ZERO_ENGINE_SERVER") {
        let pb = PathBuf::from(&p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = exe.parent() {
        candidates.push(dir.join("zero-engine-server"));
        candidates.push(dir.join("llama-server"));
        candidates.push(dir.join("../zero-engine/upstream/build/bin/llama-server"));
        candidates.push(dir.join("../../zero-engine/upstream/build/bin/llama-server"));
    }
    candidates.push(PathBuf::from("zero-engine/upstream/build/bin/llama-server"));
    candidates.push(PathBuf::from("/tmp/zerostudio-build/llama-server"));
    candidates.into_iter().find(|p| p.exists())
}

fn server_args(cfg: &EngineConfig) -> Vec<String> {
    let mut args = vec![
        "-m".to_string(),
        cfg.model_path.to_string_lossy().into_owned(),
        "--host".to_string(),
        "127.0.0.1".to_string(),
        "--port".to_string(),
        cfg.internal_port().to_string(),
        "-c".to_string(),
        cfg.ctx_size.to_string(),
        "-t".to_string(),
        cfg.threads.to_string(),
        "-ngl".to_string(),
        cfg.n_gpu_layers.to_string(),
        "--cache-type-k".to_string(),
        cfg.kv_cache_type.clone(),
        "--cache-type-v".to_string(),
        cfg.kv_cache_type.clone(),
    ];
    if cfg.flash_attn {
        args.push("--flash-attn".to_string());
        args.push("on".to_string());
    }
    if !cfg.mmproj_path.is_empty() && Path::new(&cfg.mmproj_path).exists() {
        args.push("--mmproj".to_string());
        args.push(cfg.mmproj_path.clone());
    }
    args
}

pub fn spawn_server(cfg: &EngineConfig) -> std::io::Result<Child> {
    let binary = find_server_binary().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "zero-engine-server (llama-server) binary not found; set ZERO_ENGINE_SERVER",
        )
    })?;
    let mut cmd = Command::new("nice");
    cmd.args(["-n", "10"])
        .arg(&binary)
        .args(server_args(cfg))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn()
}

pub fn wait_for_port(port: u16, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if http_health_ok(port) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

fn http_health_ok(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    if stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 512];
    match stream.read(&mut buf) {
        Ok(n) => String::from_utf8_lossy(&buf[..n]).contains("200"),
        Err(_) => false,
    }
}

pub fn pid_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn kill_pid(pid: u32) {
    let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
    std::thread::sleep(Duration::from_millis(300));
    if pid_alive(pid) {
        let _ = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
    }
}

pub fn read_state() -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(state_dir().join("state.json")).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn write_state(pid: u32, port: u16) {
    let dir = state_dir();
    let _ = std::fs::create_dir_all(&dir);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let value = serde_json::json!({
        "pid": pid,
        "port": port,
        "started_at": now,
        "last_activity": now,
    });
    let _ = std::fs::write(dir.join("state.json"), value.to_string());
}

pub fn clear_state() {
    let _ = std::fs::remove_file(state_dir().join("state.json"));
}

pub struct Supervisor {
    pub cfg: EngineConfig,
    child: Option<Child>,
    last_activity: Instant,
}

impl Supervisor {
    pub fn new(cfg: EngineConfig) -> Self {
        Supervisor {
            cfg,
            child: None,
            last_activity: Instant::now(),
        }
    }
    pub fn is_running(&mut self) -> bool {
        match &mut self.child {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }
    pub fn ensure_running(&mut self) -> std::io::Result<()> {
        if self.is_running() {
            self.last_activity = Instant::now();
            return Ok(());
        }
        let child = spawn_server(&self.cfg)?;
        let pid = child.id();
        write_state(pid, self.cfg.port);
        self.child = Some(child);
        self.last_activity = Instant::now();
        if !wait_for_port(self.cfg.internal_port(), Duration::from_secs(120)) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
            }
            clear_state();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "zero-engine-server did not become ready",
            ));
        }
        Ok(())
    }
    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }
    pub fn idle_expired(&self, timeout: Duration) -> bool {
        self.last_activity.elapsed() >= timeout
    }
    pub fn unload(&mut self) {
        if let Some(mut child) = self.child.take() {
            let pid = child.id();
            let _ = child.kill();
            let _ = child.wait();
            let _ = pid;
        }
        clear_state();
    }
    pub fn enforce_idle(&mut self) -> bool {
        let timeout = Duration::from_secs(self.cfg.idle_timeout_secs.max(1));
        if self.child.is_some() && self.idle_expired(timeout) {
            self.unload();
            return true;
        }
        false
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.unload();
    }
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if find_subslice(&buf, b"\r\n\r\n").is_some() {
            break;
        }
        if buf.len() > 1_048_576 {
            break;
        }
    }
    let header_end = find_subslice(&buf, b"\r\n\r\n").map(|p| p + 4).unwrap_or(0);
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut content_length: usize = 0;
    for line in header_text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = buf[header_end.min(buf.len())..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok((header_text, body))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

fn proxy_request(cfg: &EngineConfig, header_text: &str, body: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut upstream = TcpStream::connect(("127.0.0.1", cfg.internal_port()))?;
    upstream.set_read_timeout(Some(Duration::from_secs(600)))?;
    let first_line = header_text.lines().next().unwrap_or("GET / HTTP/1.1");
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(format!("{first_line}\r\n").as_bytes());
    for line in header_text.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_lowercase();
        if lower.starts_with("host:") || lower.starts_with("content-length:") || lower.starts_with("connection:") {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Host: 127.0.0.1:{}\r\n", cfg.internal_port()).as_bytes());
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    upstream.write_all(&out)?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match upstream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    Ok(response)
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: content-type, authorization\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)
}

pub fn serve(cfg: EngineConfig) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", cfg.port))?;
    let supervisor = Arc::new(Mutex::new(Supervisor::new(cfg.clone())));
    {
        let sup = Arc::clone(&supervisor);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let mut guard = sup.lock().unwrap();
            guard.enforce_idle();
        });
    }
    eprintln!("zero-engine-ctl listening on 127.0.0.1:{}", cfg.port);
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let sup = Arc::clone(&supervisor);
        let cfg = cfg.clone();
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let (header_text, body) = match read_http_request(&mut stream) {
                Ok(v) => v,
                Err(_) => return,
            };
            let first_line = header_text.lines().next().unwrap_or("").to_string();
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            if method == "OPTIONS" {
                let _ = write_response(&mut stream, "204 No Content", "text/plain", b"");
                return;
            }
            if path == "/health" || path == "/v1/health" {
                let mut guard = sup.lock().unwrap();
                let running = guard.is_running();
                let body = serde_json::json!({"ok": true, "running": running, "port": cfg.port}).to_string();
                let _ = write_response(&mut stream, "200 OK", "application/json", body.as_bytes());
                return;
            }
            if path == "/status" {
                let mut guard = sup.lock().unwrap();
                let running = guard.is_running();
                let pid = guard.child.as_ref().map(|c| c.id());
                let body = serde_json::json!({
                    "running": running,
                    "pid": pid,
                    "port": cfg.port,
                    "internal_port": cfg.internal_port(),
                    "model_path": cfg.model_path.to_string_lossy(),
                    "idle_timeout_secs": cfg.idle_timeout_secs,
                    "oom_risk_hint": "see config toml",
                })
                .to_string();
                let _ = write_response(&mut stream, "200 OK", "application/json", body.as_bytes());
                return;
            }
            if path == "/unload" || path == "/stop" {
                let mut guard = sup.lock().unwrap();
                guard.unload();
                let _ = write_response(&mut stream, "200 OK", "application/json", br#"{"unloaded":true}"#);
                return;
            }
            {
                let mut guard = sup.lock().unwrap();
                if let Err(e) = guard.ensure_running() {
                    let body = serde_json::json!({"error": e.to_string()}).to_string();
                    let _ = write_response(&mut stream, "502 Bad Gateway", "application/json", body.as_bytes());
                    return;
                }
                guard.touch();
            }
            match proxy_request(&cfg, &header_text, &body) {
                Ok(response) => {
                    let _ = stream.write_all(&response);
                }
                Err(e) => {
                    let body = serde_json::json!({"error": e.to_string()}).to_string();
                    let _ = write_response(&mut stream, "502 Bad Gateway", "application/json", body.as_bytes());
                }
            }
        });
    }
    Ok(())
}

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  zero-engine-ctl inspect <model.gguf|dir> [--json]");
    eprintln!("  zero-engine-ctl detect <model.gguf>        write optimal config toml");
    eprintln!("  zero-engine-ctl config <model.gguf>        print config path and contents");
    eprintln!("  zero-engine-ctl start --config <toml>       spawn server on demand");
    eprintln!("  zero-engine-ctl serve --config <toml>       loopback OpenAI-compatible proxy");
    eprintln!("  zero-engine-ctl stop                        unload running server");
    eprintln!("  zero-engine-ctl status                      show supervisor state");
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let mut positional: Vec<String> = Vec::new();
    let mut skip_next = false;
    for a in args.iter().skip(2) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--config" {
            skip_next = true;
            continue;
        }
        if !a.starts_with("--") {
            positional.push(a.clone());
        }
    }
    let target = positional.first().cloned().unwrap_or_default();
    match command {
        "inspect" => {
            let path = PathBuf::from(&target);
            let paths: Vec<PathBuf> = if path.is_dir() {
                gguf_inspect::scan_dir(&path)
            } else {
                vec![path]
            };
            let host = gguf_inspect::probe_host();
            let mut failures = 0;
            for p in &paths {
                match gguf_inspect::inspect_path(p) {
                    Ok(info) => {
                        let cfg = gguf_inspect::generate_config(&info, &host);
                        if args.iter().any(|a| a == "--json") {
                            println!("{}", serde_json::to_string_pretty(&cfg).unwrap());
                        } else {
                            println!("model: {}", info.path.display());
                            println!("architecture: {}", info.architecture.as_deref().unwrap_or("unknown"));
                            println!("parameters: {}", info.parameter_count.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into()));
                            println!("quant: {}", info.file_type_label.as_deref().unwrap_or("unknown"));
                            println!("context_length: {}", info.context_length.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into()));
                            println!("chat_template: {}", if info.has_chat_template { "present" } else { "absent" });
                            println!("mmproj: {}", cfg.mmproj_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "none".into()));
                            println!("threads: {}", cfg.threads);
                            println!("ctx_size: {}", cfg.ctx_size);
                            println!("kv_cache_type: {}", cfg.kv_cache_type);
                            println!("n_gpu_layers: {}", cfg.n_gpu_layers);
                            println!("oom_risk: {}", cfg.oom_risk);
                        }
                    }
                    Err(e) => {
                        eprintln!("{}: {e}", p.display());
                        failures += 1;
                    }
                }
            }
            if failures > 0 || paths.is_empty() {
                std::process::exit(1);
            }
        }
        "detect" | "config" => {
            let path = PathBuf::from(&target);
            let info = match gguf_inspect::inspect_path(&path) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            let host = gguf_inspect::probe_host();
            let cfg = gguf_inspect::generate_config(&info, &host);
            let dest = gguf_inspect::config_path_for(&path);
            if command == "detect" {
                if let Some(parent) = dest.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = std::fs::write(&dest, gguf_inspect::config_to_toml(&cfg)) {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
            println!("config_path: {}", dest.display());
            println!("model_path: {}", path.display());
            if let Some(mm) = &cfg.mmproj_path {
                println!("mmproj_path: {}", mm.display());
            }
            print!("{}", gguf_inspect::config_to_toml(&cfg));
        }
        "start" => {
            let config_arg = arg_value(&args, "--config").unwrap_or_else(|| target.clone());
            let cfg = match EngineConfig::from_toml_file(Path::new(&config_arg)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            let mut sup = Supervisor::new(cfg.clone());
            match sup.ensure_running() {
                Ok(()) => {
                    if let Some(state) = read_state() {
                        println!("{state}");
                    }
                    println!("zero-engine-server ready on 127.0.0.1:{}", cfg.internal_port());
                    std::mem::forget(sup);
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "serve" => {
            let config_arg = arg_value(&args, "--config").unwrap_or_else(|| target.clone());
            let cfg = match EngineConfig::from_toml_file(Path::new(&config_arg)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = serve(cfg) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        "stop" => {
            if let Some(state) = read_state() {
                if let Some(pid) = state.get("pid").and_then(|v| v.as_u64()) {
                    kill_pid(pid as u32);
                    println!("unloaded pid {pid}");
                }
            }
            clear_state();
        }
        "status" => {
            match read_state() {
                Some(state) => {
                    let alive = state
                        .get("pid")
                        .and_then(|v| v.as_u64())
                        .map(|pid| pid_alive(pid as u32))
                        .unwrap_or(false);
                    println!("{{\"running\":{alive},\"state\":{state}}}");
                }
                None => println!("{{\"running\":false}}"),
            }
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_expires_after_timeout() {
        let cfg = EngineConfig {
            model_path: PathBuf::from("/nonexistent/model.gguf"),
            mmproj_path: String::new(),
            threads: 1,
            ctx_size: 512,
            kv_cache_type: "q4_0".into(),
            flash_attn: false,
            n_gpu_layers: 0,
            port: 19090,
            idle_timeout_secs: 1,
        };
        let mut sup = Supervisor::new(cfg);
        sup.last_activity = Instant::now() - Duration::from_secs(2);
        assert!(sup.enforce_idle() == false);
        assert!(sup.idle_expired(Duration::from_secs(1)));
    }

    #[test]
    fn unload_kills_child() {
        let cfg = EngineConfig {
            model_path: PathBuf::from("/nonexistent/model.gguf"),
            mmproj_path: String::new(),
            threads: 1,
            ctx_size: 512,
            kv_cache_type: "q4_0".into(),
            flash_attn: false,
            n_gpu_layers: 0,
            port: 19091,
            idle_timeout_secs: 1,
        };
        let mut sup = Supervisor::new(cfg);
        let child = Command::new("sleep").arg("30").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let pid = child.id();
        sup.child = Some(child);
        sup.last_activity = Instant::now() - Duration::from_secs(5);
        assert!(sup.enforce_idle());
        assert!(!pid_alive(pid));
    }

    #[test]
    fn parses_engine_config() {
        let mut map = BTreeMap::new();
        map.insert("model_path".into(), "/tmp/m.gguf".into());
        map.insert("threads".into(), "2".into());
        map.insert("port".into(), "18080".into());
        let cfg = EngineConfig::from_map(&map);
        assert_eq!(cfg.threads, 2);
        assert_eq!(cfg.internal_port(), 18081);
    }
}
