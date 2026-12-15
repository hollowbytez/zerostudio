use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HARNESS_DATA_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("zerostudio").join("harness");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("zerostudio")
        .join("harness")
}

pub fn slugify(text: &str) -> String {
    let lowered = text.to_lowercase();
    let mut slug = String::new();
    let mut last_dash = true;
    for ch in lowered.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_end_matches('-');
    if trimmed.is_empty() {
        "learned-skill".to_string()
    } else {
        trimmed.chars().take(64).collect::<String>().trim_end_matches('-').to_string()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const STOPWORDS: &[&str] = &[
    "the", "a", "an", "and", "or", "to", "of", "in", "on", "for", "is", "was", "were", "it", "this",
    "that", "with", "when", "failed", "failure", "error", "user", "thread", "tool",
];

pub fn keywords(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for word in text
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
    {
        let w = word.trim_matches('-');
        if w.len() >= 4 && !STOPWORDS.contains(&w) && seen.insert(w.to_string()) {
            out.push(w.to_string());
        }
        if out.len() >= 6 {
            break;
        }
    }
    out
}

pub fn synthesize_skill(event: &serde_json::Value) -> (String, String, String) {
    let kind = event
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("reflection");
    let summary = event
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("learned from execution");
    let detail = event.get("detail").and_then(|v| v.as_str()).unwrap_or("");
    let thread_id = event
        .get("thread_id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let kw = keywords(&format!("{summary} {detail}"));
    let slug_base = if kw.is_empty() {
        slugify(summary)
    } else {
        kw.join("-")
    };
    let slug = format!("{}-{}", slugify(kind), slugify(&slug_base));
    let guidance = match kind {
        "tool_error" => format!(
            "Before calling the affected tool again, verify its arguments against the failure below and prefer the smallest valid invocation. Failure: {detail}"
        ),
        "user_correction" => format!(
            "Apply this correction proactively in similar situations: {summary}. Context: {detail}"
        ),
        "thread_complete" => format!(
            "Successful pattern from thread {thread_id}: {summary}. Reuse this approach when the same conditions recur."
        ),
        _ => format!("Reflection for thread {thread_id}: {summary}. {detail}"),
    };
    let before = if detail.is_empty() {
        "(no prior attempt recorded)".to_string()
    } else {
        detail.to_string()
    };
    let diff = format!(
        "--- before\n+++ after\n@@ skill/{slug} @@\n-{before}\n+{}\n",
        guidance.replace('\n', " ")
    );
    let body = format!(
        "---\nname: {slug}\ndescription: {summary}\nkind: {kind}\nthread_id: {thread_id}\nupdated_at: {}\n---\n\n# {slug}\n\n## Trigger\n\n{summary}\n\n## Guidance\n\n{guidance}\n\n## Before\n\n{before}\n\n## After\n\n{guidance}\n",
        now_secs()
    );
    (slug, body, diff)
}

pub fn skills_root(dir: &Path) -> PathBuf {
    dir.join("skills")
}

pub fn write_skill(dir: &Path, event: &serde_json::Value) -> std::io::Result<String> {
    let (slug, body, diff) = synthesize_skill(event);
    let skill_dir = skills_root(dir).join(&slug);
    std::fs::create_dir_all(&skill_dir)?;
    std::fs::write(skill_dir.join("SKILL.md"), &body)?;
    std::fs::write(skill_dir.join("diff.patch"), &diff)?;
    let enabled = skill_dir.join("disabled");
    if enabled.exists() {
        let _ = std::fs::remove_file(enabled);
    }
    std::fs::create_dir_all(dir)?;
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("events.jsonl"))?;
    writeln!(log, "{}", event.to_string())?;
    Ok(slug)
}

pub fn list_skills(dir: &Path) -> Vec<serde_json::Value> {
    let root = skills_root(dir);
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let skill_file = path.join("SKILL.md");
            let content = std::fs::read_to_string(&skill_file).unwrap_or_default();
            let preview: String = content.chars().take(400).collect();
            out.push(serde_json::json!({
                "name": name,
                "path": skill_file.to_string_lossy(),
                "enabled": !path.join("disabled").exists(),
                "pinned": path.join("pinned").exists(),
                "preview": preview,
            }));
        }
    }
    out.sort_by(|a, b| {
        a.get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("name").and_then(|v| v.as_str()).unwrap_or(""))
    });
    out
}

pub fn prompt_injection(dir: &Path) -> String {
    let mut parts = Vec::new();
    for skill in list_skills(dir) {
        if skill.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
            if let Some(path) = skill.get("path").and_then(|v| v.as_str()) {
                if let Ok(content) = std::fs::read_to_string(path) {
                    parts.push(content);
                }
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("# Learned skills (harness)\n\n{}", parts.join("\n\n"))
    }
}

fn reflect(dir: &Path, thread_id: &str) -> std::io::Result<Vec<String>> {
    let log_path = dir.join("events.jsonl");
    let text = std::fs::read_to_string(&log_path).unwrap_or_default();
    let mut slugs = Vec::new();
    let mut combined_detail = String::new();
    let mut count = 0usize;
    for line in text.lines() {
        if let Ok(event) = serde_json::from_str::<serde_json::Value>(line) {
            let tid = event.get("thread_id").and_then(|v| v.as_str()).unwrap_or("");
            if thread_id.is_empty() || tid == thread_id {
                count += 1;
                if let Some(d) = event.get("detail").and_then(|v| v.as_str()) {
                    combined_detail.push_str(d);
                    combined_detail.push(' ');
                }
                if let Some(s) = event.get("summary").and_then(|v| v.as_str()) {
                    combined_detail.push_str(s);
                    combined_detail.push(' ');
                }
            }
        }
    }
    let event = serde_json::json!({
        "kind": "reflection",
        "thread_id": thread_id,
        "summary": format!("reflection over {count} events for thread {thread_id}"),
        "detail": combined_detail.trim().to_string(),
    });
    slugs.push(write_skill(dir, &event)?);
    Ok(slugs)
}

fn which_cmd(cmd: &str) -> Option<String> {
    let out = std::process::Command::new("which").arg(cmd).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn provider_session_dir(dir: &Path, provider: &str) -> PathBuf {
    let shm = Path::new("/dev/shm");
    if shm.exists() {
        shm.join(format!("zerostudio-{provider}"))
    } else {
        dir.join("sessions").join(provider)
    }
}

fn provider_log(session: &Path, line: &str) {
    let _ = std::fs::create_dir_all(session);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(session.join("session.log")) {
        let _ = writeln!(f, "[{}] {line}", now_secs());
    }
}

fn start_provider(dir: &Path, provider: &str) -> std::io::Result<serde_json::Value> {
    if provider != "kaggle" && provider != "colab" && provider != "other-gpu" {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "unknown provider"));
    }
    let session = provider_session_dir(dir, provider);
    std::fs::create_dir_all(&session)?;
    let launch = session.join("launch.sh");
    let script = "#!/bin/sh\nset -e\ncd \"$(dirname \"$0\")\"\nexec python3 -m zeon_worker --ram-only --mode b3 \"$@\"\n";
    std::fs::write(&launch, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&launch, std::fs::Permissions::from_mode(0o755));
    }
    provider_log(&session, &format!("prepared {provider} RAM-only session in {}", session.display()));
    let mut pid: Option<u32> = None;
    let auto_env = format!("{}_AUTO_LAUNCH", provider.to_uppercase().replace('-', "_"));
    if std::env::var(&auto_env).map(|v| v == "1").unwrap_or(false) {
        match std::process::Command::new("sh").arg(&launch).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() {
            Ok(child) => {
                pid = Some(child.id());
                std::mem::forget(child);
                provider_log(&session, &format!("launched pid {}", pid.unwrap()));
            }
            Err(e) => provider_log(&session, &format!("launch failed: {e}")),
        }
    } else {
        provider_log(&session, "auto-launch disabled; run launch.sh inside the provider session");
    }
    let state = serde_json::json!({
        "provider": provider,
        "dir": session.to_string_lossy(),
        "pid": pid,
        "ram_only": true,
        "started_at": now_secs(),
    });
    std::fs::write(session.join("session.json"), state.to_string())?;
    Ok(state)
}

fn stop_provider(dir: &Path, provider: &str) -> std::io::Result<serde_json::Value> {
    let session = provider_session_dir(dir, provider);
    let mut stopped: Option<u32> = None;
    if let Ok(text) = std::fs::read_to_string(session.join("session.json")) {
        if let Ok(state) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(pid) = state.get("pid").and_then(|v| v.as_u64()) {
                let _ = std::process::Command::new("kill").args(["-TERM", &pid.to_string()]).status();
                stopped = Some(pid as u32);
            }
        }
    }
    provider_log(&session, &format!("stopped {provider} pid={stopped:?}"));
    let _ = std::fs::remove_file(session.join("session.json"));
    Ok(serde_json::json!({"provider": provider, "stopped_pid": stopped}))
}

fn expand_home(raw: &str) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    if raw == "~" {
        PathBuf::from(&home)
    } else if let Some(rest) = raw.strip_prefix("~/") {
        Path::new(&home).join(rest)
    } else {
        PathBuf::from(raw)
    }
}

fn models_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("ZEROSTUDIO_CONFIG_DIR") {
        return PathBuf::from(dir).join("models");
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("zerostudio").join("models");
    }
    Path::new(&std::env::var("HOME").unwrap_or_default())
        .join(".config")
        .join("zerostudio")
        .join("models")
}

fn parse_port(text: &str) -> u16 {
    for line in text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "port" {
                if let Ok(p) = v.trim().parse::<u16>() {
                    return p;
                }
            }
        }
    }
    18080
}

fn sanitize_stem(stem: &str) -> String {
    let cleaned: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "model".to_string()
    } else {
        trimmed.to_string()
    }
}

fn find_ctl_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("ZERO_ENGINE_CTL") {
        let pb = PathBuf::from(&p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let local = Path::new(&home).join(".local/bin/zero-engine-ctl");
    if local.exists() {
        return Some(local);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let mut up = dir.to_path_buf();
            for _ in 0..4 {
                up.pop();
            }
            for cand in [
                up.join("zero-engine/zero-engine-ctl/target/release/zero-engine-ctl"),
                up.join("zero-engine/zero-engine-ctl/target/debug/zero-engine-ctl"),
            ] {
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    which_cmd("zero-engine-ctl").map(PathBuf::from)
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

fn engine_state_path(dir: &Path) -> PathBuf {
    dir.join("engine-state.json")
}

fn start_engine(dir: &Path, payload: &serde_json::Value) -> std::io::Result<serde_json::Value> {
    let toml = payload.get("toml").and_then(|v| v.as_str()).unwrap_or("");
    let stem = sanitize_stem(payload.get("stem").and_then(|v| v.as_str()).unwrap_or("model"));
    let config_arg = payload.get("config").and_then(|v| v.as_str()).unwrap_or("");
    let config_path: PathBuf = if !toml.trim().is_empty() {
        let dest = models_dir().join(format!("{stem}.toml"));
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, toml)?;
        dest
    } else if !config_arg.trim().is_empty() {
        expand_home(config_arg.trim())
    } else {
        let preferred = models_dir().join(format!("{stem}.toml"));
        if preferred.exists() {
            preferred
        } else {
            let mut found: Vec<PathBuf> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(models_dir()) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().map(|e| e == "toml").unwrap_or(false) && p.is_file() {
                        found.push(p);
                    }
                }
            }
            found.sort();
            found.into_iter().next().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "no model config found; drop a .gguf in the UI first")
            })?
        }
    };
    let text = std::fs::read_to_string(&config_path)?;
    let port = parse_port(&text);
    if http_health_ok(port) {
        return Ok(serde_json::json!({
            "started": false,
            "reachable": true,
            "port": port,
            "config": config_path.to_string_lossy(),
        }));
    }
    let binary = find_ctl_binary().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "zero-engine-ctl binary not found (looked in ~/.local/bin and the repo build output)",
        )
    })?;
    std::fs::create_dir_all(dir)?;
    let log_path = dir.join("engine-ctl.log");
    let log = std::fs::OpenOptions::new().create(true).append(true).open(&log_path)?;
    let log_err = log.try_clone()?;
    let mut child = std::process::Command::new(&binary)
        .args(["serve", "--config"])
        .arg(&config_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err))
        .env("ZERO_ENGINE_SERVER", find_server_binary_for_engine().unwrap_or_default())
        .spawn()?;
    let pid = child.id();
    std::mem::forget(child);
    let state = serde_json::json!({
        "pid": pid,
        "port": port,
        "config": config_path.to_string_lossy(),
    });
    std::fs::write(engine_state_path(dir), state.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut reachable = false;
    while std::time::Instant::now() < deadline {
        if http_health_ok(port) {
            reachable = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Ok(serde_json::json!({
        "started": true,
        "reachable": reachable,
        "pid": pid,
        "port": port,
        "config": config_path.to_string_lossy(),
        "binary": binary.to_string_lossy(),
    }))
}

fn find_server_binary_for_engine() -> Option<String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let local = Path::new(&home).join(".local/bin/zero-engine-server");
    if local.exists() {
        return Some(local.to_string_lossy().into_owned());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let mut up = dir.to_path_buf();
            for _ in 0..4 {
                up.pop();
            }
            for cand in [
                up.join("zero-engine/zero-engine-server"),
                up.join("zero-engine/upstream/build/bin/llama-server"),
            ] {
                if cand.exists() {
                    return Some(cand.to_string_lossy().into_owned());
                }
            }
        }
    }
    which_cmd("zero-engine-server")
}

fn stop_engine(dir: &Path) -> std::io::Result<serde_json::Value> {
    let state_path = engine_state_path(dir);
    let text = std::fs::read_to_string(&state_path).unwrap_or_default();
    let state: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::json!({}));
    let port = state.get("port").and_then(|v| v.as_u64()).unwrap_or(18080) as u16;
    if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.write_all(b"POST /unload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.read(&mut [0u8; 256]);
    }
    let mut stopped: Option<u64> = None;
    if let Some(pid) = state.get("pid").and_then(|v| v.as_u64()) {
        let _ = std::process::Command::new("kill").args(["-TERM", &pid.to_string()]).status();
        std::thread::sleep(Duration::from_millis(300));
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if alive {
            let _ = std::process::Command::new("kill").args(["-KILL", &pid.to_string()]).status();
        }
        stopped = Some(pid);
    }
    let _ = std::fs::remove_file(&state_path);
    Ok(serde_json::json!({"stopped_pid": stopped, "port": port}))
}

fn engine_status(dir: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(engine_state_path(dir)).unwrap_or_default();
    let state: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::json!({}));
    let port = state.get("port").and_then(|v| v.as_u64()).unwrap_or(18080) as u16;
    serde_json::json!({
        "reachable": http_health_ok(port),
        "port": port,
        "pid": state.get("pid").cloned().unwrap_or(serde_json::Value::Null),
        "config": state.get("config").cloned().unwrap_or(serde_json::Value::Null),
        "ctl_binary": find_ctl_binary().map(|p| p.to_string_lossy().into_owned()),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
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
    let header_end = find_subslice(&buf, b"\r\n\r\n").map(|p| p + 4).unwrap_or(buf.len());
    let header = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut content_length = 0usize;
    for line in header.lines() {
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
    Ok((header, body))
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: content-type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)
}

fn json_response(stream: &mut TcpStream, status: &str, value: &serde_json::Value) -> std::io::Result<()> {
    respond(stream, status, "application/json", value.to_string().as_bytes())
}

fn handle(stream: &mut TcpStream, dir: &Path) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let (header, body) = read_request(stream)?;
    let first = header.lines().next().unwrap_or("").to_string();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let path = raw_path.split('?').next().unwrap_or("/").to_string();
    if method == "OPTIONS" {
        return respond(stream, "204 No Content", "text/plain", b"");
    }
    if path == "/health" {
        return json_response(stream, "200 OK", &serde_json::json!({"ok": true, "data_dir": dir.to_string_lossy()}));
    }
    if path == "/skills" && method == "GET" {
        return json_response(stream, "200 OK", &serde_json::json!({"skills": list_skills(dir)}));
    }
    if path == "/prompt-injection" && method == "GET" {
        let text = prompt_injection(dir);
        return respond(stream, "200 OK", "text/plain; charset=utf-8", text.as_bytes());
    }
    if path == "/events" && method == "POST" {
        let event: serde_json::Value = serde_json::from_slice(&body)
            .unwrap_or_else(|_| serde_json::json!({"kind": "reflection", "summary": String::from_utf8_lossy(&body).into_owned()}));
        return match write_skill(dir, &event) {
            Ok(slug) => json_response(stream, "200 OK", &serde_json::json!({"slug": slug, "injection": prompt_injection(dir)})),
            Err(e) => json_response(stream, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()})),
        };
    }
    if path == "/reflect" && method == "POST" {
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
        let thread_id = payload.get("thread_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        return match reflect(dir, &thread_id) {
            Ok(slugs) => json_response(stream, "200 OK", &serde_json::json!({"slugs": slugs, "injection": prompt_injection(dir)})),
            Err(e) => json_response(stream, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()})),
        };
    }
    if path == "/providers/detect" && method == "GET" {
        let kaggle_cli = which_cmd("kaggle");
        let colab_cli = which_cmd("colab").or_else(|| which_cmd("google-colab"));
        let home = std::env::var("HOME").unwrap_or_default();
        let kaggle_auth = Path::new(&home).join(".kaggle").join("kaggle.json").exists();
        let gcloud_auth = Path::new(&home)
            .join(".config")
            .join("gcloud")
            .join("application_default_credentials.json")
            .exists();
        return json_response(
            stream,
            "200 OK",
            &serde_json::json!({
                "kaggle": {"cli": kaggle_cli, "auth": kaggle_auth},
                "colab": {"cli": colab_cli, "auth": gcloud_auth},
                "zeroEngine": {"server": std::env::var("ZERO_ENGINE_SERVER").ok(), "ctl": which_cmd("zero-engine-ctl")},
                "harnessBridge": true,
            }),
        );
    }
    if path.starts_with("/providers/") && method == "POST" {
        let rest = path.trim_start_matches("/providers/").to_string();
        let mut seg = rest.split('/');
        let provider = seg.next().unwrap_or("").to_string();
        let action = seg.next().unwrap_or("").to_string();
        if action == "start" {
            return match start_provider(dir, &provider) {
                Ok(v) => json_response(stream, "200 OK", &v),
                Err(e) => json_response(stream, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()})),
            };
        }
        if action == "stop" {
            return match stop_provider(dir, &provider) {
                Ok(v) => json_response(stream, "200 OK", &v),
                Err(e) => json_response(stream, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()})),
            };
        }
    }
    if path == "/providers/logs" && method == "GET" {
        let provider = raw_path
            .split("provider=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .unwrap_or("kaggle")
            .to_string();
        let session = provider_session_dir(dir, &provider);
        let logs = std::fs::read_to_string(session.join("session.log")).unwrap_or_default();
        let tail: String = logs.chars().rev().take(8000).collect::<String>().chars().rev().collect();
        return json_response(stream, "200 OK", &serde_json::json!({"provider": provider, "logs": tail}));
    }
    if path == "/engine/start" && method == "POST" {
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
        return match start_engine(dir, &payload) {
            Ok(v) => json_response(stream, "200 OK", &v),
            Err(e) => json_response(stream, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()})),
        };
    }
    if path == "/engine/stop" && method == "POST" {
        return match stop_engine(dir) {
            Ok(v) => json_response(stream, "200 OK", &v),
            Err(e) => json_response(stream, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()})),
        };
    }
    if path == "/engine/status" && method == "GET" {
        return json_response(stream, "200 OK", &engine_status(dir));
    }
    if let Some(rest) = path.strip_prefix("/skills/") {
        let segments: Vec<&str> = rest.split('/').collect();
        let slug = segments.first().cloned().unwrap_or("").to_string();
        let action = segments.get(1).cloned().unwrap_or("");
        let skill_dir = skills_root(dir).join(&slug);
        if method == "GET" && action.is_empty() {
            let content = std::fs::read_to_string(skill_dir.join("SKILL.md")).unwrap_or_default();
            let diff = std::fs::read_to_string(skill_dir.join("diff.patch")).unwrap_or_default();
            return json_response(stream, "200 OK", &serde_json::json!({
                "name": slug,
                "content": content,
                "diff": diff,
                "enabled": !skill_dir.join("disabled").exists(),
                "pinned": skill_dir.join("pinned").exists(),
            }));
        }
        if method == "POST" && action == "toggle" {
            let marker = skill_dir.join("disabled");
            if marker.exists() {
                let _ = std::fs::remove_file(&marker);
            } else {
                let _ = std::fs::write(&marker, "");
            }
            return json_response(stream, "200 OK", &serde_json::json!({"enabled": !marker.exists()}));
        }
        if method == "POST" && action == "edit" {
            let payload: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
            let content = payload.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let old = std::fs::read_to_string(skill_dir.join("SKILL.md")).unwrap_or_default();
            let mut diff = String::from("--- before\n+++ after\n@@ edit @@\n");
            for line in old.lines().take(80) {
                diff.push_str(&format!("-{line}\n"));
            }
            for line in content.lines().take(80) {
                diff.push_str(&format!("+{line}\n"));
            }
            let _ = std::fs::create_dir_all(&skill_dir);
            if let Err(e) = std::fs::write(skill_dir.join("SKILL.md"), &content) {
                return json_response(stream, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()}));
            }
            let _ = std::fs::write(skill_dir.join("diff.patch"), diff);
            return json_response(stream, "200 OK", &serde_json::json!({"edited": slug}));
        }
        if method == "POST" && action == "pin" {
            let payload: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
            let pinned = payload.get("pinned").and_then(|v| v.as_bool()).unwrap_or(true);
            let marker = skill_dir.join("pinned");
            if pinned {
                let _ = std::fs::write(&marker, "");
            } else {
                let _ = std::fs::remove_file(&marker);
            }
            return json_response(stream, "200 OK", &serde_json::json!({"pinned": pinned}));
        }
    }
    json_response(stream, "404 Not Found", &serde_json::json!({"error": "not found"}))
}

pub fn serve(dir: PathBuf, port: u16) -> std::io::Result<()> {
    std::fs::create_dir_all(skills_root(&dir))?;
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    eprintln!("harness-bridge listening on 127.0.0.1:{port} data_dir={}", dir.display());
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let dir = dir.clone();
        std::thread::spawn(move || {
            let _ = handle(&mut stream, &dir);
        });
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = std::env::var("HARNESS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .or_else(|| args.iter().position(|a| a == "--port").and_then(|i| args.get(i + 1)).and_then(|v| v.parse().ok()))
        .unwrap_or(47831);
    let dir = data_dir();
    if let Err(e) = serve(dir, port) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugifies_and_extracts_keywords() {
        assert_eq!(slugify("Fix the Build Error!"), "fix-the-build-error");
        let kw = keywords("the cargo build failed when linking oqs library");
        assert!(kw.contains(&"cargo".to_string()));
    }

    #[test]
    fn synthesizes_tool_error_skill() {
        let event = serde_json::json!({
            "kind": "tool_error",
            "thread_id": "t1",
            "summary": "cargo linker failed",
            "detail": "undefined reference to OQS_KEM_new"
        });
        let (slug, body, diff) = synthesize_skill(&event);
        assert!(slug.contains("tool-error"));
        assert!(body.contains("name:"));
        assert!(body.contains("OQS_KEM_new"));
        assert!(diff.contains("--- before"));
    }

    #[test]
    fn writes_and_lists_skill() {
        let dir = std::env::temp_dir().join(format!("harness-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let event = serde_json::json!({
            "kind": "user_correction",
            "thread_id": "t9",
            "summary": "always run cargo test before committing",
            "detail": "user corrected the agent for skipping tests"
        });
        let slug = write_skill(&dir, &event).unwrap();
        assert!(dir.join("skills").join(&slug).join("SKILL.md").exists());
        assert_eq!(list_skills(&dir).len(), 1);
        assert!(prompt_injection(&dir).contains("cargo test"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
