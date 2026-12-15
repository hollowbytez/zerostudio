use crate::error::{CryptoError, Result};
use crate::frame::{Channel, Mode, NodeRole};
use crate::identity::{IdentitySecrets, MLDSA_PK_LEN, SLH_PK_LEN, X25519_LEN};
use serde::Deserialize;

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str, expected_len: usize) -> Result<Vec<u8>> {
    if s.len() != expected_len * 2 {
        return Err(CryptoError::internal("invalid hex length in config"));
    }
    let mut out = Vec::with_capacity(expected_len);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(CryptoError::internal("invalid hex in config")),
    }
}

pub fn hex_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = hex_decode(s, N)?;
    let mut a = [0u8; N];
    a.copy_from_slice(&v);
    Ok(a)
}

#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub peer_id: String,
    pub role: NodeRole,
    pub x25519_static_pk: [u8; 32],
    pub mldsa87_pk: Vec<u8>,
    pub slh_dsa_pk: Vec<u8>,
    pub provider_manifest_sha512: [u8; 64],
    pub tee_policy_sha512: Option<[u8; 64]>,
    pub allowed_modes: Vec<Mode>,
}

#[derive(Debug, Deserialize)]
pub struct PeerConfigJson {
    pub peer_id: String,
    pub role: String,
    pub x25519_static_pk: String,
    pub mldsa87_pk: String,
    pub slh_dsa_pk: String,
    pub provider_manifest_sha512: String,
    pub tee_policy_sha512: Option<String>,
    pub allowed_modes: Vec<String>,
}

impl TryFrom<PeerConfigJson> for PeerConfig {
    type Error = CryptoError;

    fn try_from(j: PeerConfigJson) -> Result<Self> {
        if j.peer_id.is_empty() {
            return Err(CryptoError::internal("empty peer_id"));
        }
        let allowed_modes = j
            .allowed_modes
            .iter()
            .map(|m| Mode::from_name(m))
            .collect::<Result<Vec<_>>>()?;
        if allowed_modes.is_empty() {
            return Err(CryptoError::internal("empty allowed_modes"));
        }
        Ok(Self {
            peer_id: j.peer_id,
            role: NodeRole::from_name(&j.role)?,
            x25519_static_pk: hex_array::<X25519_LEN>(&j.x25519_static_pk)?,
            mldsa87_pk: hex_decode(&j.mldsa87_pk, MLDSA_PK_LEN)?,
            slh_dsa_pk: hex_decode(&j.slh_dsa_pk, SLH_PK_LEN)?,
            provider_manifest_sha512: hex_array::<64>(&j.provider_manifest_sha512)?,
            tee_policy_sha512: match &j.tee_policy_sha512 {
                Some(s) => Some(hex_array::<64>(s)?),
                None => None,
            },
            allowed_modes,
        })
    }
}

pub struct NodeConfig {
    pub role: NodeRole,
    pub node_id: String,
    pub identity: IdentitySecrets,
    pub peer: PeerConfig,
    pub own_provider_manifest_sha512: [u8; 64],
    pub own_tee_policy_sha512: Option<[u8; 64]>,
}

#[derive(Clone, Debug)]
pub struct JobContext {
    pub job_id: [u8; 16],
    pub mode: Mode,
    pub manifest_sha512: [u8; 64],
    pub role_override: Option<NodeRole>,
    pub channel_override: Option<Channel>,
    pub provider_a: Option<ProviderManifest>,
    pub provider_b: Option<ProviderManifest>,
}

#[derive(Debug, Deserialize)]
struct JobContextJson {
    job_id: String,
    mode: String,
    manifest_sha512: String,
    role: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    provider_a: Option<ProviderManifest>,
    #[serde(default)]
    provider_b: Option<ProviderManifest>,
}

impl JobContext {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let j: JobContextJson = serde_json::from_slice(bytes)
            .map_err(|_| CryptoError::internal("invalid job context json"))?;
        let job_id = hex_array::<16>(&j.job_id)?;
        if job_id == [0u8; 16] {
            return Err(CryptoError::internal("job_id must be non-zero"));
        }
        Ok(Self {
            job_id,
            mode: Mode::from_name(&j.mode)?,
            manifest_sha512: hex_array::<64>(&j.manifest_sha512)?,
            role_override: match &j.role {
                Some(r) => Some(NodeRole::from_name(r)?),
                None => None,
            },
            channel_override: match &j.channel {
                Some(c) => Some(Channel::from_name(c)?),
                None => None,
            },
            provider_a: j.provider_a,
            provider_b: j.provider_b,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProviderManifest {
    pub provider_id: String,
    pub operator_id: String,
    pub parent_id: Option<String>,
    pub jurisdiction: String,
    pub hypervisor_operator: String,
}

pub fn check_provider_independence(a: &ProviderManifest, b: &ProviderManifest) -> Result<()> {
    let same_provider = a.provider_id == b.provider_id && !a.provider_id.is_empty();
    let same_operator = a.operator_id == b.operator_id && !a.operator_id.is_empty()
        || (!a.operator_id.is_empty() && a.parent_id.as_deref() == Some(b.operator_id.as_str()))
        || (!b.operator_id.is_empty() && b.parent_id.as_deref() == Some(a.operator_id.as_str()));
    let same_parent = match (&a.parent_id, &b.parent_id) {
        (Some(x), Some(y)) => x == y && !x.is_empty(),
        _ => false,
    };
    let cross = a.parent_id.as_deref() == Some(a.operator_id.as_str())
        && b.parent_id.as_deref() == Some(b.operator_id.as_str())
        && a.parent_id.is_some()
        && a.parent_id == b.parent_id;
    if same_provider || same_operator || same_parent || cross {
        return Err(CryptoError::ProviderNotIndependent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(operator: &str, parent: Option<&str>) -> ProviderManifest {
        ProviderManifest {
            provider_id: format!("p-{operator}"),
            operator_id: operator.to_string(),
            parent_id: parent.map(|s| s.to_string()),
            jurisdiction: "DE".to_string(),
            hypervisor_operator: "hv".to_string(),
        }
    }

    #[test]
    fn independence_rules() {
        let a = manifest("google", None);
        let b = manifest("google", None);
        assert!(matches!(
            check_provider_independence(&a, &b),
            Err(CryptoError::ProviderNotIndependent)
        ));
        let c = manifest("acme", Some("parent-x"));
        let d = manifest("globex", Some("parent-x"));
        assert!(check_provider_independence(&c, &d).is_err());
        let e = manifest("acme", None);
        let f = manifest("globex", Some("other"));
        assert!(check_provider_independence(&e, &f).is_ok());
    }

    #[test]
    fn job_context_parse() {
        let json = format!(
            "{{\"job_id\":\"{}\",\"mode\":\"A\",\"manifest_sha512\":\"{}\"}}",
            "01".repeat(16),
            "ab".repeat(64)
        );
        let ctx = JobContext::from_json(json.as_bytes()).unwrap();
        assert_eq!(ctx.mode, Mode::A);
        assert_eq!(ctx.job_id[0], 1);
    }
}
