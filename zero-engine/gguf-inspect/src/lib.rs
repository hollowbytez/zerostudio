use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum GgufValue {
    Uint(u64),
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Array(Vec<GgufValue>),
}

impl GgufValue {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            GgufValue::Uint(v) => Some(*v),
            GgufValue::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }
    pub fn as_string(&self) -> Option<String> {
        match self {
            GgufValue::Str(s) => Some(s.clone()),
            GgufValue::Uint(v) => Some(v.to_string()),
            GgufValue::Int(v) => Some(v.to_string()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GgufInfo {
    pub path: PathBuf,
    pub file_size: u64,
    pub gguf_version: u32,
    pub tensor_count: u64,
    pub architecture: Option<String>,
    pub name: Option<String>,
    pub parameter_count: Option<u64>,
    pub file_type: Option<u32>,
    pub file_type_label: Option<String>,
    pub context_length: Option<u64>,
    pub embedding_length: Option<u64>,
    pub block_count: Option<u64>,
    pub has_chat_template: bool,
    pub chat_template_len: usize,
    pub tokenizer_model: Option<String>,
    pub metadata: BTreeMap<String, GgufValue>,
}

pub fn file_type_label(file_type: Option<u32>) -> Option<String> {
    file_type.map(|code| match code {
        0 => "F32".to_string(),
        1 => "F16".to_string(),
        2 => "Q4_0".to_string(),
        3 => "Q4_1".to_string(),
        7 => "Q8_0".to_string(),
        8 => "Q5_0".to_string(),
        9 => "Q5_1".to_string(),
        10 => "Q2_K".to_string(),
        11 => "Q3_K_S".to_string(),
        12 => "Q3_K_M".to_string(),
        13 => "Q3_K_L".to_string(),
        14 => "Q4_K_S".to_string(),
        15 => "Q4_K_M".to_string(),
        16 => "Q5_K_S".to_string(),
        17 => "Q5_K_M".to_string(),
        18 => "Q6_K".to_string(),
        19 => "IQ2_XXS".to_string(),
        20 => "IQ2_XS".to_string(),
        21 => "Q2_K_S".to_string(),
        22 => "IQ3_XS".to_string(),
        23 => "IQ3_XXS".to_string(),
        24 => "IQ1_S".to_string(),
        25 => "IQ4_NL".to_string(),
        26 => "IQ3_S".to_string(),
        27 => "IQ3_M".to_string(),
        28 => "IQ2_S".to_string(),
        29 => "IQ2_M".to_string(),
        30 => "IQ4_XS".to_string(),
        31 => "IQ1_M".to_string(),
        32 => "BF16".to_string(),
        _ => format!("TYPE_{code}"),
    })
}

struct Reader<R: Read> {
    inner: R,
}

impl<R: Read> Reader<R> {
    fn bytes(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; n];
        self.inner.read_exact(&mut buf)?;
        Ok(buf)
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
    }
    fn string(&mut self) -> io::Result<String> {
        let len = self.u64()? as usize;
        if len > 100_000_000 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "gguf string too large"));
        }
        let raw = self.bytes(len)?;
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }
    fn value(&mut self, ty: u32, depth: usize) -> io::Result<GgufValue> {
        if depth > 8 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "gguf nesting too deep"));
        }
        Ok(match ty {
            0 => GgufValue::Uint(self.bytes(1)?[0] as u64),
            1 => GgufValue::Int(self.bytes(1)?[0] as i8 as i64),
            2 => GgufValue::Uint(u16::from_le_bytes(self.bytes(2)?.try_into().unwrap()) as u64),
            3 => GgufValue::Int(i16::from_le_bytes(self.bytes(2)?.try_into().unwrap()) as i64),
            4 => GgufValue::Uint(self.u32()? as u64),
            5 => GgufValue::Int(self.u32()? as i32 as i64),
            6 => GgufValue::Float(f32::from_le_bytes(self.bytes(4)?.try_into().unwrap()) as f64),
            7 => GgufValue::Bool(self.bytes(1)?[0] != 0),
            8 => GgufValue::Str(self.string()?),
            9 => {
                let elem_ty = self.u32()?;
                let len = self.u64()? as usize;
                if len > 10_000_000 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "gguf array too large"));
                }
                let mut items = Vec::with_capacity(len.min(4096));
                for _ in 0..len {
                    items.push(self.value(elem_ty, depth + 1)?);
                }
                GgufValue::Array(items)
            }
            10 => GgufValue::Uint(self.u64()?),
            11 => GgufValue::Int(self.u64()? as i64),
            12 => GgufValue::Float(f64::from_le_bytes(self.bytes(8)?.try_into().unwrap())),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown gguf value type {other}"),
                ))
            }
        })
    }
}

pub fn parse_bytes<R: Read>(mut inner: R) -> io::Result<(u32, u64, BTreeMap<String, GgufValue>)> {
    let mut r = Reader { inner: &mut inner };
    let magic = r.bytes(4)?;
    if magic != b"GGUF" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a GGUF file"));
    }
    let version = r.u32()?;
    let (tensor_count, kv_count) = if version >= 3 {
        (r.u64()?, r.u64()?)
    } else {
        (r.u32()? as u64, r.u32()? as u64)
    };
    let mut metadata = BTreeMap::new();
    for _ in 0..kv_count {
        let key = r.string()?;
        let ty = r.u32()?;
        let value = r.value(ty, 0)?;
        metadata.insert(key, value);
    }
    Ok((version, tensor_count, metadata))
}

pub fn inspect_path(path: &Path) -> io::Result<GgufInfo> {
    let file_size = std::fs::metadata(path)?.len();
    let mut file = std::fs::File::open(path)?;
    let (version, tensor_count, metadata) = parse_bytes(&mut file)?;
    let get = |k: &str| metadata.get(k);
    let architecture = get("general.architecture").and_then(|v| v.as_string());
    let arch_key = |suffix: &str| -> Option<u64> {
        let arch = architecture.as_ref()?;
        get(&format!("{arch}.{suffix}")).and_then(|v| v.as_u64())
    };
    let context_length = arch_key("context_length");
    let embedding_length = arch_key("embedding_length");
    let block_count = arch_key("block_count");
    let param_count = get("general.parameter_count").and_then(|v| v.as_u64());
    let file_type = get("general.file_type").and_then(|v| v.as_u64()).map(|v| v as u32);
    let chat_template = get("tokenizer.chat_template").and_then(|v| v.as_string());
    Ok(GgufInfo {
        path: path.to_path_buf(),
        file_size,
        gguf_version: version,
        tensor_count,
        architecture,
        name: get("general.name").and_then(|v| v.as_string()),
        parameter_count: param_count,
        file_type,
        file_type_label: file_type_label(file_type),
        context_length,
        embedding_length,
        block_count,
        has_chat_template: chat_template.is_some(),
        chat_template_len: chat_template.map(|s| s.len()).unwrap_or(0),
        tokenizer_model: get("tokenizer.ggml.model").and_then(|v| v.as_string()),
        metadata,
    })
}

pub fn find_mmproj(model_path: &Path) -> Option<PathBuf> {
    let dir = model_path.parent()?;
    let stem = model_path.file_stem()?.to_string_lossy().to_lowercase();
    let base = stem.split('.').next().unwrap_or(&stem).to_string();
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let p = entry.path();
        let name = p.file_name()?.to_string_lossy().to_lowercase();
        if name.starts_with(&base) && name.contains("mmproj") {
            return Some(p);
        }
        if name.contains("mmproj") && name.ends_with(".gguf") {
            candidates.push(p);
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbe {
    pub total_ram_bytes: u64,
    pub available_ram_bytes: u64,
    pub zram_bytes: u64,
    pub cpu_cores: usize,
    pub gpu_vram_bytes: u64,
    pub vulkan_icd_count: usize,
}

pub fn probe_host() -> HostProbe {
    let mut total = 0u64;
    let mut available = 0u64;
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let key = parts.next().unwrap_or("");
            let val: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            match key {
                "MemTotal:" => total = val * 1024,
                "MemAvailable:" => available = val * 1024,
                _ => {}
            }
        }
    }
    if available == 0 {
        available = total;
    }
    let mut zram: u64 = 0;
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("zram") {
                if let Ok(s) = std::fs::read_to_string(entry.path().join("disksize")) {
                    zram += s.trim().parse::<u64>().unwrap_or(0);
                }
            }
        }
    }
    let cpu_cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let gpu_vram_bytes = probe_nvidia_vram();
    let vulkan_icd_count = std::fs::read_dir("/usr/share/vulkan/icd.d")
        .map(|d| d.count())
        .unwrap_or(0);
    HostProbe {
        total_ram_bytes: total,
        available_ram_bytes: available,
        zram_bytes: zram,
        cpu_cores,
        gpu_vram_bytes,
        vulkan_icd_count,
    }
}

fn probe_nvidia_vram() -> u64 {
    let out = std::process::Command::new("nvidia-smi")
        .args(["--query-gpu=memory.total", "--format=csv,noheader,nounits"])
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|mib| mib * 1024 * 1024)
            .unwrap_or(0),
        _ => 0,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelConfig {
    pub model_path: PathBuf,
    pub mmproj_path: Option<PathBuf>,
    pub threads: usize,
    pub ctx_size: u64,
    pub kv_cache_type: String,
    pub flash_attn: bool,
    pub n_gpu_layers: u64,
    pub port: u16,
    pub idle_timeout_secs: u64,
    pub oom_risk: String,
    pub detected: GgufInfo,
    pub host: HostProbe,
}

pub fn estimate_kv_bytes_per_token(info: &GgufInfo, kv_cache_type: &str) -> u64 {
    let layers = info.block_count.unwrap_or(32).max(1) as u64;
    let emb = info.embedding_length.unwrap_or(4096).max(256) as u64;
    let bytes_per_elem = match kv_cache_type {
        "q8_0" => 1,
        "q4_0" => 1,
        "f16" => 2,
        _ => 2,
    };
    let elems_per_token = 2 * layers * emb;
    if kv_cache_type == "q4_0" {
        elems_per_token / 2
    } else {
        elems_per_token * bytes_per_elem
    }
}

pub fn generate_config(info: &GgufInfo, host: &HostProbe) -> ModelConfig {
    let threads = host.cpu_cores.max(1);
    let budget_ram = (host.available_ram_bytes as f64 * 0.55) as u64;
    let kv_type = if host.total_ram_bytes >= 16 * 1024 * 1024 * 1024 {
        "q8_0".to_string()
    } else {
        "q4_0".to_string()
    };
    let per_token = estimate_kv_bytes_per_token(info, &kv_type).max(1);
    let spare = budget_ram.saturating_sub(info.file_size);
    let mut ctx_from_ram = spare / per_token;
    let native_ctx = info.context_length.unwrap_or(8192);
    if ctx_from_ram > native_ctx {
        ctx_from_ram = native_ctx;
    }
    let mut ctx_size = (ctx_from_ram / 1024).max(1) * 1024;
    if ctx_size < 2048 {
        ctx_size = 2048;
    }
    if ctx_size > native_ctx && native_ctx >= 2048 {
        ctx_size = (native_ctx / 1024).max(1) * 1024;
    }
    let n_gpu_layers = if host.gpu_vram_bytes > 0 {
        let layers = info.block_count.unwrap_or(0);
        if layers == 0 {
            0
        } else {
            let per_layer = info.file_size / layers.max(1);
            if per_layer == 0 {
                layers
            } else {
                let fit = (host.gpu_vram_bytes as f64 * 0.8) as u64 / per_layer;
                fit.min(layers)
            }
        }
    } else {
        0
    };
    let est_total = info.file_size + per_token * ctx_size;
    let oom_risk = if est_total > host.available_ram_bytes {
        "high"
    } else if est_total > host.available_ram_bytes * 3 / 4 {
        "medium"
    } else {
        "low"
    }
    .to_string();
    ModelConfig {
        model_path: info.path.clone(),
        mmproj_path: find_mmproj(&info.path),
        threads,
        ctx_size,
        kv_cache_type: kv_type,
        flash_attn: true,
        n_gpu_layers,
        port: 18080,
        idle_timeout_secs: 300,
        oom_risk,
        detected: info.clone(),
        host: host.clone(),
    }
}

pub fn config_to_toml(cfg: &ModelConfig) -> String {
    let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
    let mmproj = cfg
        .mmproj_path
        .as_ref()
        .map(|p| format!("\"{}\"", esc(p)))
        .unwrap_or_else(|| "\"\"".to_string());
    format!(
        "model_path = \"{}\"\nmmproj_path = {mmproj}\nthreads = {}\nctx_size = {}\nkv_cache_type = \"{}\"\nflash_attn = {}\nn_gpu_layers = {}\nport = {}\nidle_timeout_secs = {}\noom_risk = \"{}\"\n",
        esc(&cfg.model_path),
        cfg.threads,
        cfg.ctx_size,
        cfg.kv_cache_type,
        cfg.flash_attn,
        cfg.n_gpu_layers,
        cfg.port,
        cfg.idle_timeout_secs,
        cfg.oom_risk
    )
}

pub fn parse_config_toml(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').to_string();
            map.insert(k.trim().to_string(), v);
        }
    }
    map
}

pub fn models_config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("ZEROSTUDIO_CONFIG_DIR") {
        return PathBuf::from(dir).join("models");
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("zerostudio").join("models");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config").join("zerostudio").join("models")
}

pub fn config_path_for(model_path: &Path) -> PathBuf {
    let stem = model_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "model".to_string());
    models_config_dir().join(format!("{stem}.toml"))
}

pub fn scan_dir(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension().map(|e| e == "gguf").unwrap_or(false)
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

pub fn seek_len(path: &Path) -> io::Result<u64> {
    let mut f = std::fs::File::open(path)?;
    let len = f.seek(SeekFrom::End(0))?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_value(buf: &mut Vec<u8>, ty: u32, val: &GgufValue) {
        match (ty, val) {
            (4, GgufValue::Uint(v)) => buf.extend_from_slice(&(*v as u32).to_le_bytes()),
            (10, GgufValue::Uint(v)) => buf.extend_from_slice(&v.to_le_bytes()),
            (8, GgufValue::Str(s)) => {
                buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
                buf.extend_from_slice(s.as_bytes());
            }
            (7, GgufValue::Bool(b)) => buf.push(if *b { 1 } else { 0 }),
            _ => panic!("unsupported fixture type"),
        }
    }

    pub fn synthetic_gguf(dir: &Path, extra_bytes: usize) -> PathBuf {
        let mut kv: Vec<(String, u32, GgufValue)> = vec![
            ("general.architecture".into(), 8, GgufValue::Str("llama".into())),
            ("general.name".into(), 8, GgufValue::Str("Synthetic-1B".into())),
            ("general.parameter_count".into(), 10, GgufValue::Uint(1_000_000_000)),
            ("general.file_type".into(), 4, GgufValue::Uint(15)),
            ("llama.context_length".into(), 4, GgufValue::Uint(32768)),
            ("llama.embedding_length".into(), 4, GgufValue::Uint(2048)),
            ("llama.block_count".into(), 4, GgufValue::Uint(24)),
            ("tokenizer.ggml.model".into(), 8, GgufValue::Str("gpt2".into())),
            ("tokenizer.chat_template".into(), 8, GgufValue::Str("{% for m in messages %}{{ m.content }}{% endfor %}".into())),
        ];
        let _ = &mut kv;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&4u64.to_le_bytes());
        buf.extend_from_slice(&(kv.len() as u64).to_le_bytes());
        for (k, ty, v) in &kv {
            buf.extend_from_slice(&(k.len() as u64).to_le_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&ty.to_le_bytes());
            write_value(&mut buf, *ty, v);
        }
        buf.extend(std::iter::repeat(0u8).take(extra_bytes));
        let path = dir.join("synthetic-1b-q4_k.gguf");
        std::fs::write(&path, &buf).unwrap();
        path
    }

    #[test]
    fn parses_synthetic_gguf_header() {
        let dir = std::env::temp_dir().join(format!("gguf-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = synthetic_gguf(&dir, 4096);
        let info = inspect_path(&path).unwrap();
        assert_eq!(info.gguf_version, 3);
        assert_eq!(info.tensor_count, 4);
        assert_eq!(info.architecture.as_deref(), Some("llama"));
        assert_eq!(info.parameter_count, Some(1_000_000_000));
        assert_eq!(info.context_length, Some(32768));
        assert_eq!(info.block_count, Some(24));
        assert!(info.has_chat_template);
        assert_eq!(info.file_type_label.as_deref(), Some("Q4_K_M"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_non_gguf() {
        let dir = std::env::temp_dir().join(format!("gguf-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.gguf");
        std::fs::write(&path, b"NOPE1234").unwrap();
        assert!(inspect_path(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generates_bounded_config() {
        let dir = std::env::temp_dir().join(format!("gguf-test3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = synthetic_gguf(&dir, 1_000_000);
        let info = inspect_path(&path).unwrap();
        let host = HostProbe {
            total_ram_bytes: 8 * 1024 * 1024 * 1024,
            available_ram_bytes: 6 * 1024 * 1024 * 1024,
            zram_bytes: 0,
            cpu_cores: 4,
            gpu_vram_bytes: 0,
            vulkan_icd_count: 0,
        };
        let cfg = generate_config(&info, &host);
        assert_eq!(cfg.threads, 4);
        assert!(cfg.ctx_size >= 2048 && cfg.ctx_size <= 32768);
        assert_eq!(cfg.n_gpu_layers, 0);
        assert!(cfg.flash_attn);
        assert!(matches!(cfg.oom_risk.as_str(), "low" | "medium" | "high"));
        let toml = config_to_toml(&cfg);
        let parsed = parse_config_toml(&toml);
        assert_eq!(parsed.get("kv_cache_type").map(|s| s.as_str()), Some(cfg.kv_cache_type.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_mmproj_sibling() {
        let dir = std::env::temp_dir().join(format!("gguf-test4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let model = synthetic_gguf(&dir, 16);
        std::fs::write(dir.join("synthetic-1b-mmproj.gguf"), b"x").unwrap();
        let found = find_mmproj(&model).unwrap();
        assert!(found.to_string_lossy().contains("mmproj"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
