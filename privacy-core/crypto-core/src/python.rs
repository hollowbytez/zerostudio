use crate::config::{
    JobContext, NodeConfig, PeerConfig, PeerConfigJson, ProviderManifest,
    check_provider_independence, hex_array, hex_encode,
};
use crate::error::{CryptoError, Result as CryptoResult};
use crate::frame::{Channel, NodeRole};
use crate::identity::{IdentitySecrets, SLH_SK_LEN, sha512, slh_generate, slh_public_from_secret};
use crate::secret::SecretVec;
use crate::session::Session as CoreSession;
use crate::tensor::{TensorInfo, ztensor_build, ztensor_parse};
use crate::vault::{IdentityKeyEntry, VaultHandle, argon2id_derive, vault_create_with_options};
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyModule;
use serde::Deserialize;

pyo3::create_exception!(zeon_core, ZeonError, PyException);

fn to_py_err(e: CryptoError) -> PyErr {
    Python::attach(|py| {
        let code = e.code();
        let msg = e.to_string();
        let err = PyErr::new::<ZeonError, _>((code, msg.clone()));
        let value = err.value(py);
        let _ = value.setattr("code", code);
        let _ = value.setattr("msg", msg);
        err
    })
}

type PResult<T> = std::result::Result<T, PyErr>;

#[derive(Deserialize)]
struct NodeConfigJson {
    role: String,
    node_id: String,
    own_provider_manifest_sha512: String,
    own_tee_policy_sha512: Option<String>,
    peer: PeerConfigJson,
    identity_entries: Vec<IdentityKeyEntry>,
}

struct NodeCore {
    role: NodeRole,
    node_id: String,
    peer: PeerConfig,
    own_provider_manifest_sha512: [u8; 64],
    own_tee_policy_sha512: Option<[u8; 64]>,
    entries: Vec<IdentityKeyEntry>,
    vault: Option<VaultHandle>,
    identity: Option<IdentitySecrets>,
    provider: Option<Py<PyAny>>,
}

impl NodeCore {
    fn from_config_json(bytes: &[u8]) -> Result<Self, CryptoError> {
        let cfg: NodeConfigJson = serde_json::from_slice(bytes)
            .map_err(|_| CryptoError::internal("invalid node config json"))?;
        Ok(Self {
            role: NodeRole::from_name(&cfg.role)?,
            node_id: cfg.node_id,
            peer: PeerConfig::try_from(cfg.peer)?,
            own_provider_manifest_sha512: hex_array::<64>(&cfg.own_provider_manifest_sha512)?,
            own_tee_policy_sha512: match &cfg.own_tee_policy_sha512 {
                Some(s) => Some(hex_array::<64>(s)?),
                None => None,
            },
            entries: cfg.identity_entries,
            vault: None,
            identity: None,
            provider: None,
        })
    }

    fn unlock(
        &mut self,
        password: &[u8],
        vault_bytes: &[u8],
        keyfile: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        let handle = VaultHandle::unlock_with_keyfile(password, vault_bytes, keyfile)?;
        let find_entry = |alg: &str| -> CryptoResult<SecretVec> {
            let entry = self
                .entries
                .iter()
                .find(|e| e.alg == alg)
                .ok_or(CryptoError::VaultUnwrapFail)?;
            let json = serde_json::to_vec(entry)
                .map_err(|_| CryptoError::internal("entry encode failed"))?;
            handle.unwrap_entry(&json)
        };
        let x_seed = find_entry("x25519-static-seed")?;
        let mldsa_seed = find_entry("mldsa87-seed")?;
        let slh_sk = find_entry("slh-dsa-shake256s-secret")?;
        if x_seed.len() != 32 || mldsa_seed.len() != 32 || slh_sk.len() != SLH_SK_LEN {
            return Err(CryptoError::VaultUnwrapFail);
        }
        let identity = IdentitySecrets::from_seeds(x_seed, mldsa_seed, slh_sk)?;
        if let Some(mut old) = self.identity.take() {
            old.wipe();
        }
        self.vault = Some(handle);
        self.identity = Some(identity);
        Ok(())
    }

    fn lock(&mut self) {
        if let Some(mut handle) = self.vault.take() {
            handle.lock();
        }
        if let Some(mut id) = self.identity.take() {
            id.wipe();
        }
    }

    fn make_session(
        &self,
        py: Python<'_>,
        job_json: &[u8],
    ) -> Result<(CoreSession, Option<Py<PyAny>>), CryptoError> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(CryptoError::HandshakeState)?
            .duplicate()?;
        let job = JobContext::from_json(job_json)?;
        let effective_role = job.role_override.unwrap_or(self.role);
        let channel = match job.channel_override {
            Some(c) => c,
            None => match effective_role {
                NodeRole::Server0 | NodeRole::Server1 => Channel::ServerServer,
                _ => Channel::ClientWorker,
            },
        };
        let config = NodeConfig {
            role: effective_role,
            node_id: self.node_id.clone(),
            identity,
            peer: self.peer.clone(),
            own_provider_manifest_sha512: self.own_provider_manifest_sha512,
            own_tee_policy_sha512: self.own_tee_policy_sha512,
        };
        let session = CoreSession::new(config, job, channel)?;
        let provider = self.provider.as_ref().map(|p| p.clone_ref(py));
        Ok((session, provider))
    }
}

#[pyclass(name = "Client")]
pub struct PyClient {
    core: NodeCore,
}

#[pymethods]
impl PyClient {
    #[new]
    fn new(config_json: Vec<u8>) -> PResult<Self> {
        Ok(Self {
            core: NodeCore::from_config_json(&config_json).map_err(to_py_err)?,
        })
    }

    fn unlock_vault(mut slf: PyRefMut<'_, Self>, password: Vec<u8>, vault: Vec<u8>) -> PResult<()> {
        let pw = SecretVec::from_vec(password);
        let result = slf.core.unlock(pw.as_slice(), &vault, None);
        result.map_err(to_py_err)
    }

    fn unlock_vault_with_keyfile(
        mut slf: PyRefMut<'_, Self>,
        password: Vec<u8>,
        vault: Vec<u8>,
        keyfile: Option<Vec<u8>>,
    ) -> PResult<()> {
        let pw = SecretVec::from_vec(password);
        let kf = keyfile.map(SecretVec::from_vec);
        let kf_ref = kf.as_ref().map(|v| v.as_slice());
        let result = slf.core.unlock(pw.as_slice(), &vault, kf_ref);
        result.map_err(to_py_err)
    }

    fn lock_vault(mut slf: PyRefMut<'_, Self>) {
        slf.core.lock();
    }

    fn client_session(slf: PyRef<'_, Self>, job_context_json: Vec<u8>) -> PResult<PySession> {
        let py = slf.py();
        let (inner, provider) = slf
            .core
            .make_session(py, &job_context_json)
            .map_err(to_py_err)?;
        Ok(PySession { inner, provider })
    }

    fn set_provider(mut slf: PyRefMut<'_, Self>, obj: Py<PyAny>) {
        slf.core.provider = Some(obj);
    }

    fn has_provider(&self) -> bool {
        self.core.provider.is_some()
    }
}

#[pyclass(name = "Worker")]
pub struct PyWorker {
    core: NodeCore,
}

#[pymethods]
impl PyWorker {
    #[new]
    fn new(config_json: Vec<u8>) -> PResult<Self> {
        Ok(Self {
            core: NodeCore::from_config_json(&config_json).map_err(to_py_err)?,
        })
    }

    fn unlock_vault(mut slf: PyRefMut<'_, Self>, password: Vec<u8>, vault: Vec<u8>) -> PResult<()> {
        let pw = SecretVec::from_vec(password);
        let result = slf.core.unlock(pw.as_slice(), &vault, None);
        result.map_err(to_py_err)
    }

    fn unlock_vault_with_keyfile(
        mut slf: PyRefMut<'_, Self>,
        password: Vec<u8>,
        vault: Vec<u8>,
        keyfile: Option<Vec<u8>>,
    ) -> PResult<()> {
        let pw = SecretVec::from_vec(password);
        let kf = keyfile.map(SecretVec::from_vec);
        let kf_ref = kf.as_ref().map(|v| v.as_slice());
        let result = slf.core.unlock(pw.as_slice(), &vault, kf_ref);
        result.map_err(to_py_err)
    }

    fn lock_vault(mut slf: PyRefMut<'_, Self>) {
        slf.core.lock();
    }

    fn worker_session(slf: PyRef<'_, Self>, job_context_json: Vec<u8>) -> PResult<PySession> {
        let py = slf.py();
        let (inner, provider) = slf
            .core
            .make_session(py, &job_context_json)
            .map_err(to_py_err)?;
        Ok(PySession { inner, provider })
    }

    fn set_provider(mut slf: PyRefMut<'_, Self>, obj: Py<PyAny>) {
        slf.core.provider = Some(obj);
    }

    fn has_provider(&self) -> bool {
        self.core.provider.is_some()
    }
}

#[pyclass(name = "Session")]
pub struct PySession {
    inner: CoreSession,
    provider: Option<Py<PyAny>>,
}

impl PySession {
    fn require_provider(&self, py: Python<'_>) -> Result<Py<PyAny>, CryptoError> {
        self.provider
            .as_ref()
            .map(|p| p.clone_ref(py))
            .ok_or(CryptoError::Provider {
                code: 0x2001,
                msg: "no inference provider configured on session".to_string(),
            })
    }
}

#[pymethods]
impl PySession {
    fn state(&self) -> String {
        self.inner.state_name().to_string()
    }

    fn next_outgoing(mut slf: PyRefMut<'_, Self>) -> Option<Vec<u8>> {
        slf.inner.next_outgoing()
    }

    fn pending_attestation(&self) -> Option<Vec<u8>> {
        self.inner.pending_attestation()
    }

    fn attest_nonce(slf: PyRefMut<'_, Self>) -> PResult<Vec<u8>> {
        slf.inner.attest_nonce().map_err(to_py_err)
    }

    fn attest_ok(mut slf: PyRefMut<'_, Self>, evidence_sha512_hex: String) -> PResult<()> {
        slf.inner.attest_ok(&evidence_sha512_hex).map_err(to_py_err)
    }

    fn attest_reject(mut slf: PyRefMut<'_, Self>) -> PResult<()> {
        slf.inner.attest_reject().map_err(to_py_err)
    }

    fn inbound(mut slf: PyRefMut<'_, Self>, frame: Vec<u8>) -> PResult<()> {
        slf.inner.inbound(&frame).map_err(to_py_err)
    }

    fn next_inbound(mut slf: PyRefMut<'_, Self>) -> Option<(u8, Vec<u8>)> {
        slf.inner.next_inbound()
    }

    fn seal(mut slf: PyRefMut<'_, Self>, msg_type: u8, payload: Vec<u8>) -> PResult<Vec<u8>> {
        slf.inner.seal(msg_type, &payload).map_err(to_py_err)
    }

    fn open(mut slf: PyRefMut<'_, Self>, frame: Vec<u8>) -> PResult<(u8, Vec<u8>)> {
        let (msg_type, payload, _) = slf.inner.open(&frame).map_err(to_py_err)?;
        Ok((msg_type, payload))
    }

    fn export_key(slf: PyRefMut<'_, Self>, label: Vec<u8>) -> PResult<Vec<u8>> {
        Ok(slf.inner.export_key(&label).map_err(to_py_err)?.to_vec())
    }

    fn close(mut slf: PyRefMut<'_, Self>) {
        slf.inner.close();
    }

    fn set_attestation_evidence(mut slf: PyRefMut<'_, Self>, evidence: Vec<u8>) {
        slf.inner.set_attestation_evidence(&evidence);
    }

    fn set_chaff_every(mut slf: PyRefMut<'_, Self>, every: u64) {
        slf.inner.set_chaff_every(every);
    }

    fn set_chaff_size(mut slf: PyRefMut<'_, Self>, size: usize) -> PResult<()> {
        slf.inner.set_chaff_payload_size(size).map_err(to_py_err)
    }

    fn seal_chaff(mut slf: PyRefMut<'_, Self>) -> PResult<Vec<u8>> {
        slf.inner.seal_chaff().map_err(to_py_err)
    }

    fn take_chaff(mut slf: PyRefMut<'_, Self>) -> PResult<Option<Vec<u8>>> {
        slf.inner.take_pending_chaff().map_err(to_py_err)
    }

    fn set_shaping(mut slf: PyRefMut<'_, Self>, tick_ms: u64) {
        slf.inner.set_shaping(tick_ms);
    }

    fn shaping_tick_ms(slf: PyRef<'_, Self>) -> u64 {
        slf.inner.shaping_tick_ms()
    }

    fn shaping_enabled(slf: PyRef<'_, Self>) -> bool {
        slf.inner.shaping_enabled()
    }

    fn queue_shaped(mut slf: PyRefMut<'_, Self>, msg_type: u8, payload: Vec<u8>) -> PResult<()> {
        slf.inner
            .queue_shaped(msg_type, &payload)
            .map_err(to_py_err)
    }

    fn shaped_pending(slf: PyRef<'_, Self>) -> usize {
        slf.inner.shaped_pending_count()
    }

    fn pump_tick(mut slf: PyRefMut<'_, Self>) -> PResult<Option<Vec<u8>>> {
        slf.inner.pump_tick().map_err(to_py_err)
    }

    fn pump_tick_forced(mut slf: PyRefMut<'_, Self>) -> PResult<Vec<u8>> {
        slf.inner.pump_tick_forced().map_err(to_py_err)
    }

    fn seal_shaped(
        mut slf: PyRefMut<'_, Self>,
        msg_type: u8,
        payload: Vec<u8>,
    ) -> PResult<Vec<u8>> {
        slf.inner.seal_shaped(msg_type, &payload).map_err(to_py_err)
    }

    fn set_provider(mut slf: PyRefMut<'_, Self>, obj: Py<PyAny>) {
        slf.provider = Some(obj);
    }

    fn has_provider(&self) -> bool {
        self.provider.is_some()
    }

    fn provider_encode_condition(
        slf: PyRef<'_, Self>,
        manifest: Vec<u8>,
        prompt_utf8: Vec<u8>,
        refs: Vec<Vec<u8>>,
    ) -> PResult<Vec<u8>> {
        let provider = slf.require_provider(slf.py()).map_err(to_py_err)?;
        crate::provider::provider_encode_condition(&provider, &manifest, &prompt_utf8, &refs)
            .map_err(to_py_err)
    }

    fn provider_noise_latent(slf: PyRef<'_, Self>, manifest: Vec<u8>) -> PResult<Vec<u8>> {
        let provider = slf.require_provider(slf.py()).map_err(to_py_err)?;
        crate::provider::provider_noise_latent(&provider, &manifest).map_err(to_py_err)
    }

    fn provider_dit_segment(
        slf: PyRef<'_, Self>,
        manifest: Vec<u8>,
        condition: Vec<u8>,
        latent_in: Vec<u8>,
        seg_index: u64,
    ) -> PResult<(Vec<u8>, Vec<u8>)> {
        let provider = slf.require_provider(slf.py()).map_err(to_py_err)?;
        crate::provider::provider_dit_segment(
            &provider, &manifest, &condition, &latent_in, seg_index,
        )
        .map_err(to_py_err)
    }

    fn provider_decode_latent(
        slf: PyRef<'_, Self>,
        manifest: Vec<u8>,
        latent: Vec<u8>,
    ) -> PResult<Vec<u8>> {
        let provider = slf.require_provider(slf.py()).map_err(to_py_err)?;
        crate::provider::provider_decode_latent(&provider, &manifest, &latent).map_err(to_py_err)
    }

    fn provider_mpc_round(
        slf: PyRef<'_, Self>,
        manifest: Vec<u8>,
        incoming: Vec<u8>,
    ) -> PResult<Vec<u8>> {
        let provider = slf.require_provider(slf.py()).map_err(to_py_err)?;
        crate::provider::provider_mpc_round(&provider, &manifest, &incoming).map_err(to_py_err)
    }

    fn verify_attestation_with_provider(
        mut slf: PyRefMut<'_, Self>,
        policy: Vec<u8>,
    ) -> PResult<bool> {
        let provider = slf.require_provider(slf.py()).map_err(to_py_err)?;
        let evidence = slf
            .inner
            .pending_attestation()
            .ok_or_else(|| to_py_err(CryptoError::AttestationReject))?;
        let nonce = slf.inner.attest_nonce().map_err(to_py_err)?;
        let verified =
            crate::provider::provider_verify_attestation(&provider, &evidence, &policy, &nonce)
                .map_err(to_py_err)?;
        if !verified {
            let _ = slf.inner.attest_reject();
            return Ok(false);
        }
        let digest = hex_encode(&sha512(&evidence));
        slf.inner.attest_ok(&digest).map_err(to_py_err)?;
        Ok(true)
    }

    fn seal_key_release(mut slf: PyRefMut<'_, Self>) -> PResult<Vec<u8>> {
        slf.inner.seal_key_release().map_err(to_py_err)
    }

    fn job_key(&self) -> Option<Vec<u8>> {
        self.inner.job_key()
    }

    fn seal_handle(
        mut slf: PyRefMut<'_, Self>,
        msg_type: u8,
        handle: PyRef<'_, PySecretHandle>,
    ) -> PResult<Vec<u8>> {
        slf.inner
            .seal_handle(msg_type, &handle.inner)
            .map_err(to_py_err)
    }

    fn next_inbound_handle(mut slf: PyRefMut<'_, Self>) -> Option<(u8, PySecretHandle)> {
        slf.inner
            .next_inbound_handle()
            .map(|(t, h)| (t, PySecretHandle { inner: h }))
    }

    #[getter]
    fn job_id(&self) -> Vec<u8> {
        self.inner.job_id().to_vec()
    }

    #[getter]
    fn epoch(&self) -> u32 {
        self.inner.epoch()
    }

    fn __repr__(&self) -> String {
        format!("Session(state={})", self.inner.state_name())
    }
}

#[pyclass(name = "SecretHandle")]
pub struct PySecretHandle {
    inner: SecretVec,
}

#[pymethods]
impl PySecretHandle {
    #[new]
    fn new(data: Vec<u8>) -> Self {
        Self {
            inner: SecretVec::from_vec(data),
        }
    }

    #[staticmethod]
    fn from_fd(fd: i32, max_len: usize) -> PResult<Self> {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            if buf.len() >= max_len {
                break;
            }
            let want = (max_len - buf.len()).min(chunk.len());
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), want) };
            if n < 0 {
                return Err(pyo3::exceptions::PyOSError::new_err("read from fd failed"));
            }
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n as usize]);
        }
        Ok(Self {
            inner: SecretVec::from_vec(buf),
        })
    }

    #[staticmethod]
    fn from_file(path: String) -> PResult<Self> {
        let data = std::fs::read(&path)
            .map_err(|e| pyo3::exceptions::PyOSError::new_err(e.to_string()))?;
        Ok(Self {
            inner: SecretVec::from_vec(data),
        })
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn wipe(&mut self) {
        self.inner.wipe();
    }

    fn is_wiped(&self) -> bool {
        self.inner.as_slice().iter().all(|&b| b == 0)
    }

    fn as_bytes(&self) -> Vec<u8> {
        self.inner.as_slice().to_vec()
    }

    fn write_to_fd(&self, fd: i32) -> PResult<usize> {
        let mut written: usize = 0;
        let data = self.inner.as_slice();
        while written < data.len() {
            let n =
                unsafe { libc::write(fd, data[written..].as_ptr().cast(), data.len() - written) };
            if n < 0 {
                return Err(pyo3::exceptions::PyOSError::new_err("write to fd failed"));
            }
            if n == 0 {
                break;
            }
            written += n as usize;
        }
        Ok(written)
    }

    fn __repr__(&self) -> String {
        format!("SecretHandle(len={})", self.inner.len())
    }
}

#[pyclass(name = "TensorInfo")]
pub struct PyTensorInfo {
    #[pyo3(get)]
    dtype: u8,
    #[pyo3(get)]
    shape: Vec<u32>,
    #[pyo3(get)]
    flags: u8,
    #[pyo3(get)]
    num_elements: u64,
    #[pyo3(get)]
    data_len: u64,
    #[pyo3(get)]
    sha256: Vec<u8>,
}

impl From<TensorInfo> for PyTensorInfo {
    fn from(info: TensorInfo) -> Self {
        Self {
            dtype: info.dtype,
            shape: info.shape,
            flags: info.flags,
            num_elements: info.num_elements,
            data_len: info.data_len,
            sha256: info.sha256.to_vec(),
        }
    }
}

#[pyfunction(name = "argon2id_derive")]
fn argon2id_derive_py(
    password: Vec<u8>,
    salt: Vec<u8>,
    m_kib: u32,
    t: u32,
    p: u32,
) -> PResult<Vec<u8>> {
    let pw = SecretVec::from_vec(password);
    let out = argon2id_derive(pw.as_slice(), &salt, m_kib, t, p).map_err(to_py_err)?;
    Ok(out.to_vec())
}

#[pyfunction(name = "vault_create", signature = (password, profile, keyfile=None, allow_weak=None))]
fn vault_create_py(
    password: Vec<u8>,
    profile: u8,
    keyfile: Option<Vec<u8>>,
    allow_weak: Option<bool>,
) -> PResult<Vec<u8>> {
    let pw = SecretVec::from_vec(password);
    let kf = keyfile.as_deref();
    vault_create_with_options(pw.as_slice(), profile, kf, allow_weak.unwrap_or(false))
        .map_err(to_py_err)
}

#[pyfunction(name = "ztensor_build")]
fn ztensor_build_py(dtype: u8, shape: Vec<u32>, data: Vec<u8>, flags: u8) -> PResult<Vec<u8>> {
    ztensor_build(dtype, &shape, &data, flags).map_err(to_py_err)
}

#[pyfunction(name = "ztensor_parse")]
fn ztensor_parse_py(blob: Vec<u8>) -> PResult<PyTensorInfo> {
    Ok(PyTensorInfo::from(ztensor_parse(&blob).map_err(to_py_err)?))
}

#[pyfunction(name = "identity_seeds_generate")]
fn identity_seeds_generate_py() -> PResult<(Vec<u8>, Vec<u8>)> {
    let x = SecretVec::random(32).map_err(to_py_err)?;
    let m = SecretVec::random(32).map_err(to_py_err)?;
    Ok((x.as_slice().to_vec(), m.as_slice().to_vec()))
}

#[pyfunction(name = "identity_publics")]
fn identity_publics_py(x_seed: Vec<u8>, mldsa_seed: Vec<u8>) -> PResult<(Vec<u8>, Vec<u8>)> {
    let x_arr: [u8; 32] = x_seed
        .try_into()
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("x25519 seed must be 32 bytes"))?;
    let m_arr: [u8; 32] = mldsa_seed
        .try_into()
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("ml-dsa seed must be 32 bytes"))?;
    let (_pk, slh_sk) = slh_generate().map_err(to_py_err)?;
    let identity =
        IdentitySecrets::from_seed_bytes(&x_arr, &m_arr, slh_sk.as_slice()).map_err(to_py_err)?;
    Ok((identity.x_pk.to_vec(), identity.mldsa_pk.clone()))
}

#[pyfunction(name = "identity_publics_all")]
fn identity_publics_all_py(
    x_seed: Vec<u8>,
    mldsa_seed: Vec<u8>,
    slh_sk: Vec<u8>,
) -> PResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let x_arr: [u8; 32] = x_seed
        .try_into()
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("x25519 seed must be 32 bytes"))?;
    let m_arr: [u8; 32] = mldsa_seed
        .try_into()
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("ml-dsa seed must be 32 bytes"))?;
    if slh_sk.len() != SLH_SK_LEN {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "slh-dsa secret must be 128 bytes",
        ));
    }
    let identity = IdentitySecrets::from_seed_bytes(&x_arr, &m_arr, &slh_sk).map_err(to_py_err)?;
    Ok((
        identity.x_pk.to_vec(),
        identity.mldsa_pk.clone(),
        identity.slh_pk.clone(),
    ))
}

#[pyfunction(name = "slh_identity_generate")]
fn slh_identity_generate_py() -> PResult<(Vec<u8>, Vec<u8>)> {
    let (pk, sk) = slh_generate().map_err(to_py_err)?;
    let _ = slh_public_from_secret(sk.as_slice()).map_err(to_py_err)?;
    Ok((pk, sk.as_slice().to_vec()))
}

#[pyfunction(name = "check_provider_independence")]
fn check_provider_independence_py(a_json: Vec<u8>, b_json: Vec<u8>) -> PResult<()> {
    let a: ProviderManifest = serde_json::from_slice(&a_json)
        .map_err(|_| to_py_err(CryptoError::internal("invalid provider manifest a")))?;
    let b: ProviderManifest = serde_json::from_slice(&b_json)
        .map_err(|_| to_py_err(CryptoError::internal("invalid provider manifest b")))?;
    check_provider_independence(&a, &b).map_err(to_py_err)
}

#[pyfunction(name = "vault_wrap_entry", signature = (password, vault_bytes, alg, key_id, secret, keyfile=None))]
fn vault_wrap_entry_py(
    password: Vec<u8>,
    vault_bytes: Vec<u8>,
    alg: String,
    key_id: String,
    secret: Vec<u8>,
    keyfile: Option<Vec<u8>>,
) -> PResult<Vec<u8>> {
    let pw = SecretVec::from_vec(password);
    let sec = SecretVec::from_vec(secret);
    let kf = keyfile.as_deref();
    let handle =
        VaultHandle::unlock_with_keyfile(pw.as_slice(), &vault_bytes, kf).map_err(to_py_err)?;
    handle
        .wrap_entry(&alg, &key_id, sec.as_slice())
        .map_err(to_py_err)
}

fn bytes_to_u64s(data: &[u8]) -> Result<Vec<u64>, CryptoError> {
    if !data.len().is_multiple_of(8) {
        return Err(CryptoError::internal(
            "u64 byte length must be a multiple of 8",
        ));
    }
    Ok(data
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect())
}

fn u64s_to_bytes(values: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 8);
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn alpha_from_handle(handle: &PySecretHandle) -> Result<u64, CryptoError> {
    let bytes = handle.inner.as_slice();
    if bytes.len() != 8 {
        return Err(CryptoError::internal("spdz alpha handle must be 8 bytes"));
    }
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

#[pyfunction(name = "limb_ring_matmul", signature = (weights, inputs, out_dim, in_dim, bias=None))]
fn limb_ring_matmul_py(
    weights: Vec<u8>,
    inputs: Vec<u8>,
    out_dim: usize,
    in_dim: usize,
    bias: Option<Vec<u8>>,
) -> PResult<Vec<u8>> {
    let w = bytes_to_u64s(&weights).map_err(to_py_err)?;
    let x = bytes_to_u64s(&inputs).map_err(to_py_err)?;
    let b = match bias {
        Some(raw) => Some(bytes_to_u64s(&raw).map_err(to_py_err)?),
        None => None,
    };
    let out = crate::phantom::ring_matmul_limb(&w, &x, out_dim, in_dim, b.as_deref())
        .map_err(to_py_err)?;
    Ok(u64s_to_bytes(&out))
}

#[pyfunction(name = "spdz_alpha_generate")]
fn spdz_alpha_generate_py() -> PResult<PySecretHandle> {
    let alpha = crate::phantom::generate_alpha().map_err(to_py_err)?;
    Ok(PySecretHandle {
        inner: SecretVec::from_vec(alpha.to_le_bytes().to_vec()),
    })
}

#[pyfunction(name = "spdz_mac")]
fn spdz_mac_py(alpha: PyRef<'_, PySecretHandle>, values: Vec<u8>) -> PResult<Vec<u8>> {
    let a = alpha_from_handle(&alpha).map_err(to_py_err)?;
    let vals = bytes_to_u64s(&values).map_err(to_py_err)?;
    Ok(u64s_to_bytes(&crate::phantom::spdz_mac(a, &vals)))
}

#[pyfunction(name = "spdz_verify")]
fn spdz_verify_py(
    alpha: PyRef<'_, PySecretHandle>,
    z0: Vec<u8>,
    z1: Vec<u8>,
    g0: Vec<u8>,
    g1: Vec<u8>,
) -> PResult<bool> {
    let a = alpha_from_handle(&alpha).map_err(to_py_err)?;
    let z0v = bytes_to_u64s(&z0).map_err(to_py_err)?;
    let z1v = bytes_to_u64s(&z1).map_err(to_py_err)?;
    let g0v = bytes_to_u64s(&g0).map_err(to_py_err)?;
    let g1v = bytes_to_u64s(&g1).map_err(to_py_err)?;
    Ok(crate::phantom::spdz_verify(a, &z0v, &z1v, &g0v, &g1v))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyClient>()?;
    m.add_class::<PyWorker>()?;
    m.add_class::<PySession>()?;
    m.add_class::<PyTensorInfo>()?;
    m.add_class::<PySecretHandle>()?;
    m.add_function(wrap_pyfunction!(argon2id_derive_py, m)?)?;
    m.add_function(wrap_pyfunction!(vault_create_py, m)?)?;
    m.add_function(wrap_pyfunction!(ztensor_build_py, m)?)?;
    m.add_function(wrap_pyfunction!(ztensor_parse_py, m)?)?;
    m.add_function(wrap_pyfunction!(identity_seeds_generate_py, m)?)?;
    m.add_function(wrap_pyfunction!(identity_publics_py, m)?)?;
    m.add_function(wrap_pyfunction!(identity_publics_all_py, m)?)?;
    m.add_function(wrap_pyfunction!(slh_identity_generate_py, m)?)?;
    m.add_function(wrap_pyfunction!(check_provider_independence_py, m)?)?;
    m.add_function(wrap_pyfunction!(vault_wrap_entry_py, m)?)?;
    m.add_function(wrap_pyfunction!(limb_ring_matmul_py, m)?)?;
    m.add_function(wrap_pyfunction!(spdz_alpha_generate_py, m)?)?;
    m.add_function(wrap_pyfunction!(spdz_mac_py, m)?)?;
    m.add_function(wrap_pyfunction!(spdz_verify_py, m)?)?;
    let py = m.py();
    m.add("ZeonError", py.get_type::<ZeonError>())?;
    Ok(())
}
