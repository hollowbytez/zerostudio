use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut json_out = false;
    let mut target: Option<PathBuf> = None;
    let mut write_config = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--write-config" => write_config = true,
            other if !other.starts_with("--") => target = Some(PathBuf::from(other)),
            _ => {}
        }
        i += 1;
    }
    let Some(target) = target else {
        eprintln!("usage: gguf_inspect <model.gguf|dir> [--json] [--write-config]");
        std::process::exit(2);
    };
    let paths: Vec<PathBuf> = if target.is_dir() {
        gguf_inspect::scan_dir(&target)
    } else {
        vec![target]
    };
    if paths.is_empty() {
        eprintln!("no .gguf files found");
        std::process::exit(1);
    }
    let host = gguf_inspect::probe_host();
    for path in &paths {
        match gguf_inspect::inspect_path(path) {
            Ok(info) => {
                let cfg = gguf_inspect::generate_config(&info, &host);
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&cfg).unwrap());
                } else {
                    println!("model: {}", info.path.display());
                    println!("architecture: {}", info.architecture.as_deref().unwrap_or("unknown"));
                    println!("name: {}", info.name.as_deref().unwrap_or("unknown"));
                    println!("parameters: {}", info.parameter_count.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into()));
                    println!("quant: {}", info.file_type_label.as_deref().unwrap_or("unknown"));
                    println!("context_length: {}", info.context_length.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into()));
                    println!("chat_template: {}", if info.has_chat_template { "present" } else { "absent" });
                    println!("mmproj: {}", cfg.mmproj_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "none".into()));
                    println!("suggested_threads: {}", cfg.threads);
                    println!("suggested_ctx_size: {}", cfg.ctx_size);
                    println!("suggested_kv_cache_type: {}", cfg.kv_cache_type);
                    println!("suggested_n_gpu_layers: {}", cfg.n_gpu_layers);
                    println!("oom_risk: {}", cfg.oom_risk);
                }
                if write_config {
                    let dest = gguf_inspect::config_path_for(path);
                    if let Some(parent) = dest.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let toml = gguf_inspect::config_to_toml(&cfg);
                    if let Err(e) = std::fs::write(&dest, &toml) {
                        eprintln!("failed to write config: {e}");
                        std::process::exit(1);
                    }
                    println!("config: {}", dest.display());
                    println!("{toml}");
                }
            }
            Err(e) => {
                eprintln!("{}: {e}", path.display());
                std::process::exit(1);
            }
        }
    }
}
