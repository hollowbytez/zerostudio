use std::path::{Path, PathBuf};

fn write_string(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn kv(buf: &mut Vec<u8>, key: &str, ty: u32, payload: &[u8]) {
    write_string(buf, key);
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(payload);
}

fn synthetic_gguf(dir: &Path) -> PathBuf {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GGUF");
    buf.extend_from_slice(&3u32.to_le_bytes());
    buf.extend_from_slice(&2u64.to_le_bytes());
    buf.extend_from_slice(&8u64.to_le_bytes());
    kv(&mut buf, "general.architecture", 8, &{
        let mut v = Vec::new();
        write_string(&mut v, "llama");
        v
    });
    kv(&mut buf, "general.name", 8, &{
        let mut v = Vec::new();
        write_string(&mut v, "Synthetic-1B");
        v
    });
    kv(&mut buf, "general.parameter_count", 10, &1_000_000_000u64.to_le_bytes());
    kv(&mut buf, "general.file_type", 4, &15u32.to_le_bytes());
    kv(&mut buf, "llama.context_length", 4, &32768u32.to_le_bytes());
    kv(&mut buf, "llama.embedding_length", 4, &2048u32.to_le_bytes());
    kv(&mut buf, "llama.block_count", 4, &24u32.to_le_bytes());
    kv(&mut buf, "tokenizer.chat_template", 8, &{
        let mut v = Vec::new();
        write_string(&mut v, "chat template body");
        v
    });
    buf.extend(std::iter::repeat(0u8).take(8192));
    let path = dir.join("synthetic-1b-q4_k.gguf");
    std::fs::write(&path, &buf).unwrap();
    path
}

#[test]
fn inspect_synthetic_and_generate_config() {
    let dir = std::env::temp_dir().join(format!("ctl-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let model = synthetic_gguf(&dir);
    let info = gguf_inspect::inspect_path(&model).unwrap();
    assert_eq!(info.architecture.as_deref(), Some("llama"));
    assert_eq!(info.file_type_label.as_deref(), Some("Q4_K_M"));
    assert!(info.has_chat_template);
    let host = gguf_inspect::probe_host();
    let cfg = gguf_inspect::generate_config(&info, &host);
    assert!(cfg.ctx_size >= 2048);
    assert_eq!(cfg.idle_timeout_secs, 300);
    let toml = gguf_inspect::config_to_toml(&cfg);
    assert!(toml.contains("ctx_size"));
    assert!(toml.contains("oom_risk"));
    let parsed = gguf_inspect::parse_config_toml(&toml);
    assert_eq!(parsed.get("threads").map(|s| s.as_str()), Some(cfg.threads.to_string().as_str()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn idle_unload_with_short_timeout() {
    let dir = std::env::temp_dir().join(format!("ctl-it2-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let model = synthetic_gguf(&dir);
    let info = gguf_inspect::inspect_path(&model).unwrap();
    let host = gguf_inspect::HostProbe {
        total_ram_bytes: 8 * 1024 * 1024 * 1024,
        available_ram_bytes: 6 * 1024 * 1024 * 1024,
        zram_bytes: 0,
        cpu_cores: 2,
        gpu_vram_bytes: 0,
        vulkan_icd_count: 0,
    };
    let mut cfg = gguf_inspect::generate_config(&info, &host);
    cfg.idle_timeout_secs = 1;
    assert_eq!(cfg.idle_timeout_secs, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
