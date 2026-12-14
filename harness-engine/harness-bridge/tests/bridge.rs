use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn request(port: u16, method: &str, path: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn body_of(response: &str) -> &str {
    response.split("\r\n\r\n").nth(1).unwrap_or("")
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn failure_capture_to_skill_to_prompt_injection() {
    let port = free_port();
    let dir: PathBuf = std::env::temp_dir().join(format!("harness-it-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let binary = env!("CARGO_BIN_EXE_harness-bridge");
    let child = Command::new(binary)
        .env("HARNESS_DATA_DIR", &dir)
        .env("HARNESS_PORT", port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = Guard(child);
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut healthy = false;
    while Instant::now() < deadline {
        if let Ok(resp) = std::panic::catch_unwind(|| request(port, "GET", "/health", "")) {
            if resp.contains("\"ok\":true") {
                healthy = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(healthy, "bridge did not become healthy");
    let event = serde_json::json!({
        "kind": "tool_error",
        "thread_id": "thread-it-1",
        "summary": "linker failed for oqs-sys vendored build",
        "detail": "undefined reference to OQS_KEM_new_ml_kem_1024; fix by ensuring clang builds vendor liboqs first"
    })
    .to_string();
    let resp = request(port, "POST", "/events", &event);
    assert!(resp.contains("200"), "event post failed: {resp}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut found = false;
    while Instant::now() < deadline {
        let resp = request(port, "GET", "/skills", "");
        let value: serde_json::Value = serde_json::from_str(body_of(&resp)).unwrap();
        if value["skills"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(found, "no skill synthesized");
    let injection = request(port, "GET", "/prompt-injection", "");
    assert!(body_of(&injection).contains("OQS_KEM_new"), "injection missing guidance: {injection}");
    let skills_dir = dir.join("skills");
    let mut skill_files = Vec::new();
    for entry in std::fs::read_dir(&skills_dir).unwrap() {
        let entry = entry.unwrap();
        let md = entry.path().join("SKILL.md");
        if md.exists() {
            skill_files.push(String::from_utf8_lossy(&std::fs::read(&md).unwrap()).into_owned());
        }
    }
    assert_eq!(skill_files.len(), 1);
    assert!(skill_files[0].contains("name:"));
    let _ = std::fs::remove_dir_all(&dir);
}
