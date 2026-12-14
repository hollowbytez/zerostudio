use crate::error::{CryptoError, Result};
use crate::secret::{SecretVec, fill_random};
use ml_dsa::signature::Keypair as _;
use ml_dsa::{KeyExport, MlDsa87, SignatureEncoding as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const X25519_LEN: usize = 32;
pub const MLDSA_SEED_LEN: usize = 32;
pub const MLDSA_PK_LEN: usize = 2592;
pub const MLDSA_SIG_LEN: usize = 4627;
pub const MLKEM_EK_LEN: usize = 1568;
pub const MLKEM_CT_LEN: usize = 1568;
pub const FRODO_PK_LEN: usize = 21520;
pub const FRODO_CT_LEN: usize = 21632;
pub const FRODO_SK_LEN: usize = 43088;
pub const FRODO_SS_LEN: usize = 32;
pub const SLH_PK_LEN: usize = 64;
pub const SLH_SK_LEN: usize = 128;
pub const SLH_SIG_LEN: usize = 29792;

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

pub fn blake3_32(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn lp_field(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + bytes.len());
    v.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    v.extend_from_slice(bytes);
    v
}

pub fn dual_hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(&lp_field(p));
    }
    let b3 = blake3_32(&buf);
    let mut combined = Vec::with_capacity(64 + 32);
    combined.extend_from_slice(&sha512(&buf));
    combined.extend_from_slice(&b3);
    sha512(&combined)
}

pub fn oqs_init() {
    oqs::init();
}

fn frodo_kem() -> Result<oqs::kem::Kem> {
    oqs_init();
    oqs::kem::Kem::new(oqs::kem::Algorithm::FrodoKem1344Shake)
        .map_err(|_| CryptoError::internal("frodo-kem unavailable"))
}

fn slh_sig() -> Result<oqs::sig::Sig> {
    oqs_init();
    oqs::sig::Sig::new(oqs::sig::Algorithm::SphincsShake256sSimple)
        .map_err(|_| CryptoError::internal("slh-dsa unavailable"))
}

pub fn frodo_keypair() -> Result<(Vec<u8>, SecretVec)> {
    let kem = frodo_kem()?;
    if kem.length_public_key() != FRODO_PK_LEN
        || kem.length_ciphertext() != FRODO_CT_LEN
        || kem.length_secret_key() != FRODO_SK_LEN
        || kem.length_shared_secret() != FRODO_SS_LEN
    {
        return Err(CryptoError::internal("frodo length mismatch"));
    }
    let (pk, sk) = kem
        .keypair()
        .map_err(|_| CryptoError::internal("frodo keypair failed"))?;
    Ok((
        pk.as_ref().to_vec(),
        SecretVec::from_vec(sk.as_ref().to_vec()),
    ))
}

pub fn frodo_encapsulate(pk: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    if pk.len() != FRODO_PK_LEN {
        return Err(CryptoError::MlkemFail);
    }
    let kem = frodo_kem()?;
    let pk_ref = kem
        .public_key_from_bytes(pk)
        .ok_or(CryptoError::MlkemFail)?;
    let (ct, ss) = kem
        .encapsulate(pk_ref)
        .map_err(|_| CryptoError::MlkemFail)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_ref());
    Ok((ct.as_ref().to_vec(), out))
}

pub fn frodo_decapsulate(sk: &[u8], ct: &[u8]) -> Result<[u8; 32]> {
    if sk.len() != FRODO_SK_LEN || ct.len() != FRODO_CT_LEN {
        return Err(CryptoError::MlkemFail);
    }
    let kem = frodo_kem()?;
    let sk_ref = kem
        .secret_key_from_bytes(sk)
        .ok_or(CryptoError::MlkemFail)?;
    let ct_ref = kem
        .ciphertext_from_bytes(ct)
        .ok_or(CryptoError::MlkemFail)?;
    let ss = kem
        .decapsulate(sk_ref, ct_ref)
        .map_err(|_| CryptoError::MlkemFail)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_ref());
    Ok(out)
}

pub fn slh_generate() -> Result<(Vec<u8>, SecretVec)> {
    let sig = slh_sig()?;
    if sig.length_public_key() != SLH_PK_LEN
        || sig.length_secret_key() != SLH_SK_LEN
        || sig.length_signature() != SLH_SIG_LEN
    {
        return Err(CryptoError::internal("slh length mismatch"));
    }
    let (pk, sk) = sig
        .keypair()
        .map_err(|_| CryptoError::internal("slh keypair failed"))?;
    Ok((
        pk.as_ref().to_vec(),
        SecretVec::from_vec(sk.as_ref().to_vec()),
    ))
}

pub fn slh_public_from_secret(sk: &[u8]) -> Result<Vec<u8>> {
    if sk.len() != SLH_SK_LEN {
        return Err(CryptoError::internal("invalid slh secret length"));
    }
    Ok(sk[SLH_SK_LEN - SLH_PK_LEN..].to_vec())
}

pub fn slh_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    if sk.len() != SLH_SK_LEN {
        return Err(CryptoError::internal("invalid slh secret length"));
    }
    let sig = slh_sig()?;
    let sk_ref = sig
        .secret_key_from_bytes(sk)
        .ok_or(CryptoError::internal("invalid slh secret length"))?;
    let out = sig
        .sign(msg, sk_ref)
        .map_err(|_| CryptoError::internal("slh signing failed"))?;
    if out.len() != SLH_SIG_LEN {
        return Err(CryptoError::internal("slh signature length mismatch"));
    }
    Ok(out.as_ref().to_vec())
}

pub fn slh_verify(pk: &[u8], msg: &[u8], sig_bytes: &[u8]) -> Result<()> {
    if pk.len() != SLH_PK_LEN || sig_bytes.len() != SLH_SIG_LEN {
        return Err(CryptoError::SlhVerifyFail);
    }
    let scheme = slh_sig()?;
    let pk_ref = scheme
        .public_key_from_bytes(pk)
        .ok_or(CryptoError::SlhVerifyFail)?;
    let sig_ref = scheme
        .signature_from_bytes(sig_bytes)
        .ok_or(CryptoError::SlhVerifyFail)?;
    scheme
        .verify(msg, sig_ref, pk_ref)
        .map_err(|_| CryptoError::SlhVerifyFail)
}

pub fn check_library_lengths() -> Result<()> {
    let seed = ml_dsa::Seed::default();
    let sk = SigningKey::<MlDsa87>::from_seed(&seed);
    let pk = sk.verifying_key().to_bytes();
    if pk.len() != MLDSA_PK_LEN {
        return Err(CryptoError::internal("ml-dsa public key length mismatch"));
    }
    let sig = sk
        .expanded_key()
        .sign_deterministic(b"length-check", b"")
        .map_err(|_| CryptoError::internal("ml-dsa signing failed"))?;
    if sig.to_bytes().len() != MLDSA_SIG_LEN {
        return Err(CryptoError::internal("ml-dsa signature length mismatch"));
    }
    let kem = frodo_kem()?;
    if kem.length_public_key() != FRODO_PK_LEN
        || kem.length_ciphertext() != FRODO_CT_LEN
        || kem.length_secret_key() != FRODO_SK_LEN
    {
        return Err(CryptoError::internal("frodo-kem length mismatch"));
    }
    if !oqs::kem::Algorithm::FrodoKem1344Shake.is_enabled() {
        return Err(CryptoError::internal("frodo-kem not enabled"));
    }
    let scheme = slh_sig()?;
    if scheme.length_public_key() != SLH_PK_LEN
        || scheme.length_secret_key() != SLH_SK_LEN
        || scheme.length_signature() != SLH_SIG_LEN
    {
        return Err(CryptoError::internal("slh-dsa length mismatch"));
    }
    if !oqs::sig::Algorithm::SphincsShake256sSimple.is_enabled() {
        return Err(CryptoError::internal("slh-dsa not enabled"));
    }
    Ok(())
}

pub fn x25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*seed, x25519_dalek::X25519_BASEPOINT_BYTES)
}

pub struct IdentitySecrets {
    pub(crate) x_seed: SecretVec,
    pub(crate) mldsa_seed: SecretVec,
    pub(crate) slh_sk: SecretVec,
    pub x_pk: [u8; 32],
    pub mldsa_pk: Vec<u8>,
    pub slh_pk: Vec<u8>,
}

impl IdentitySecrets {
    pub fn from_seeds(x_seed: SecretVec, mldsa_seed: SecretVec, slh_sk: SecretVec) -> Result<Self> {
        if x_seed.len() != X25519_LEN
            || mldsa_seed.len() != MLDSA_SEED_LEN
            || slh_sk.len() != SLH_SK_LEN
        {
            return Err(CryptoError::internal("invalid seed length"));
        }
        check_library_lengths()?;
        let mut x_arr = [0u8; 32];
        x_arr.copy_from_slice(x_seed.as_slice());
        let x_pk = x25519_public_from_seed(&x_arr);
        x_arr.zeroize();
        let mldsa_pk = mldsa_public_from_seed(mldsa_seed.as_slice())?;
        let slh_pk = slh_public_from_secret(slh_sk.as_slice())?;
        Ok(Self {
            x_seed,
            mldsa_seed,
            slh_sk,
            x_pk,
            mldsa_pk,
            slh_pk,
        })
    }

    pub fn from_seed_bytes(
        x_seed: &[u8; 32],
        mldsa_seed: &[u8; 32],
        slh_sk: &[u8],
    ) -> Result<Self> {
        Self::from_seeds(
            SecretVec::from_vec(x_seed.to_vec()),
            SecretVec::from_vec(mldsa_seed.to_vec()),
            SecretVec::from_vec(slh_sk.to_vec()),
        )
    }

    pub fn generate() -> Result<Self> {
        let (_pk, slh_sk) = slh_generate()?;
        Self::from_seeds(
            SecretVec::random(X25519_LEN)?,
            SecretVec::random(MLDSA_SEED_LEN)?,
            slh_sk,
        )
    }

    pub(crate) fn x_seed_array(&self) -> [u8; 32] {
        let mut a = [0u8; 32];
        a.copy_from_slice(self.x_seed.as_slice());
        a
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let sk = self.signing_key();
        let sig = sk
            .expanded_key()
            .sign_deterministic(msg, b"")
            .map_err(|_| CryptoError::internal("ml-dsa signing failed"))?;
        let bytes = sig.to_bytes();
        if bytes.len() != MLDSA_SIG_LEN {
            return Err(CryptoError::internal("ml-dsa signature length mismatch"));
        }
        Ok(bytes.to_vec())
    }

    pub fn sign_slh(&self, msg: &[u8]) -> Result<Vec<u8>> {
        slh_sign(self.slh_sk.as_slice(), msg)
    }

    fn signing_key(&self) -> SigningKey<MlDsa87> {
        let mut seed = ml_dsa::Seed::default();
        seed.copy_from_slice(self.mldsa_seed.as_slice());
        SigningKey::<MlDsa87>::from_seed(&seed)
    }

    pub fn wipe(&mut self) {
        self.x_seed.wipe();
        self.mldsa_seed.wipe();
        self.slh_sk.wipe();
    }

    pub fn duplicate(&self) -> Result<Self> {
        Self::from_seeds(
            SecretVec::from_vec(self.x_seed.as_slice().to_vec()),
            SecretVec::from_vec(self.mldsa_seed.as_slice().to_vec()),
            SecretVec::from_vec(self.slh_sk.as_slice().to_vec()),
        )
    }
}

pub fn mldsa_public_from_seed(seed: &[u8]) -> Result<Vec<u8>> {
    if seed.len() != MLDSA_SEED_LEN {
        return Err(CryptoError::internal("invalid ml-dsa seed length"));
    }
    let mut arr = ml_dsa::Seed::default();
    arr.copy_from_slice(seed);
    let sk = SigningKey::<MlDsa87>::from_seed(&arr);
    let pk = sk.verifying_key().to_bytes();
    if pk.len() != MLDSA_PK_LEN {
        return Err(CryptoError::internal("ml-dsa public key length mismatch"));
    }
    Ok(pk.to_vec())
}

pub fn mldsa_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if pk.len() != MLDSA_PK_LEN || sig.len() != MLDSA_SIG_LEN {
        return Err(CryptoError::MldsaVerifyFail);
    }
    let mut enc_pk = ml_dsa::EncodedVerifyingKey::<MlDsa87>::default();
    enc_pk.copy_from_slice(pk);
    let vk = VerifyingKey::<MlDsa87>::decode(&enc_pk);
    let mut enc_sig = ml_dsa::EncodedSignature::<MlDsa87>::default();
    enc_sig.copy_from_slice(sig);
    let signature = ml_dsa::Signature::decode(&enc_sig).ok_or(CryptoError::MldsaVerifyFail)?;
    if vk.verify_with_context(msg, b"", &signature) {
        Ok(())
    } else {
        Err(CryptoError::MldsaVerifyFail)
    }
}

pub fn random_bytes32() -> Result<[u8; 32]> {
    let mut a = [0u8; 32];
    fill_random(&mut a)?;
    Ok(a)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_sign_verify_roundtrip() {
        check_library_lengths().unwrap();
        let id = IdentitySecrets::generate().unwrap();
        assert_eq!(id.mldsa_pk.len(), MLDSA_PK_LEN);
        assert_eq!(id.slh_pk.len(), SLH_PK_LEN);
        let sig = id.sign(b"transcript").unwrap();
        assert_eq!(sig.len(), MLDSA_SIG_LEN);
        mldsa_verify(&id.mldsa_pk, b"transcript", &sig).unwrap();
        assert!(mldsa_verify(&id.mldsa_pk, b"other", &sig).is_err());
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(mldsa_verify(&id.mldsa_pk, b"transcript", &bad).is_err());
        assert!(mldsa_verify(&id.mldsa_pk[..100], b"transcript", &sig).is_err());
    }

    #[test]
    fn slh_roundtrip_and_dual_hash() {
        let (pk, sk) = slh_generate().unwrap();
        let msg = dual_hash(&[b"a", b"b"]);
        let sig = slh_sign(sk.as_slice(), &msg).unwrap();
        assert_eq!(sig.len(), SLH_SIG_LEN);
        slh_verify(&pk, &msg, &sig).unwrap();
        assert!(slh_verify(&pk, b"other", &sig).is_err());
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(slh_verify(&pk, &msg, &bad).is_err());
        assert_eq!(slh_public_from_secret(sk.as_slice()).unwrap(), pk);
    }

    #[test]
    fn frodo_roundtrip() {
        let (pk, sk) = frodo_keypair().unwrap();
        assert_eq!(pk.len(), FRODO_PK_LEN);
        assert_eq!(sk.len(), FRODO_SK_LEN);
        let (ct, ss1) = frodo_encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), FRODO_CT_LEN);
        let ss2 = frodo_decapsulate(sk.as_slice(), &ct).unwrap();
        assert_eq!(ss1, ss2);
    }

    #[test]
    fn deterministic_seed_reproduces_pk() {
        let (_pk, slh_sk) = slh_generate().unwrap();
        let slh_bytes = slh_sk.as_slice().to_vec();
        let id = IdentitySecrets::from_seed_bytes(&[3u8; 32], &[4u8; 32], &slh_bytes).unwrap();
        let again = mldsa_public_from_seed(&[4u8; 32]).unwrap();
        assert_eq!(id.mldsa_pk, again);
        assert_eq!(id.x_pk, x25519_public_from_seed(&[3u8; 32]));
        assert_eq!(id.slh_pk, slh_public_from_secret(&slh_bytes).unwrap());
    }
}
