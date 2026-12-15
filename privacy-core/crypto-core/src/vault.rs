use crate::error::{CryptoError, Result};
use crate::secret::{Key32, SecretVec, fill_random};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha512;

fn hkdf_expand32(prk: &[u8], info: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha512>::new_from_slice(prk).expect("hmac accepts any key length");
    mac.update(info);
    mac.update(&[1u8]);
    let out = mac.finalize().into_bytes();
    let mut okm = [0u8; 32];
    okm.copy_from_slice(&out[..32]);
    okm
}
use zeroize::Zeroize;

pub const VAULT_MAGIC: [u8; 4] = *b"ZVLT";
pub const VAULT_VERSION: u8 = 0x01;
pub const VAULT_VERSION_V2: u8 = 0x02;
pub const VAULT_FILE_LEN_V1: usize = 96;
pub const VAULT_FILE_LEN: usize = 120;
const VAULT_HEADER_LEN: usize = 48;
const VAULT_HEADER_LEN_V2: usize = 72;
const VAULT_FLAG_KEYFILE: u8 = 0x01;
pub const KEYFILE_LEN: usize = 32;
const SALT_LEN: usize = 16;
const WRAP_NONCE_LEN: usize = 12;
const ARGON2_VERSION_BYTE: u8 = 0x13;
const OUTPUT_LEN: usize = 32;
const MAX_M_KIB: u32 = 2_097_152;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

pub const PROFILE_A: ProfileParams = ProfileParams {
    m_kib: 1_048_576,
    t: 1,
    p: 4,
};

pub const PROFILE_B: ProfileParams = ProfileParams {
    m_kib: 65_536,
    t: 3,
    p: 4,
};

pub fn profile_params(profile: u8) -> Result<ProfileParams> {
    match profile {
        0 => Ok(PROFILE_A),
        1 => Ok(PROFILE_B),
        _ => Err(CryptoError::VaultParamsInvalid),
    }
}

fn stored_params_accepted(m_kib: u32, t: u32, p: u32) -> bool {
    p == 4 && m_kib <= MAX_M_KIB && ((t == 1 && m_kib >= 1_048_576) || (t == 3 && m_kib >= 65_536))
}

const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "letmein",
    "admin",
    "secret",
    "changeme",
    "hunter2",
    "iloveyou",
    "dragon",
    "monkey",
    "football",
    "sunshine",
    "master",
    "shadow",
    "superman",
    "trustno1",
    "welcome",
    "login",
    "princess",
    "solo",
    "starwars",
    "freedom",
    "whatever",
    "qazwsx",
    "password1",
    "123123",
    "111111",
    "000000",
    "abc123",
    "password123",
    "admin123",
    "root",
    "toor",
    "zeon",
    "zeon123",
    "vault",
    "correcthorsebatterystaple",
];

pub fn passphrase_estimated_bits(password: &[u8]) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_other = false;
    for &b in password {
        match b {
            b'a'..=b'z' => has_lower = true,
            b'A'..=b'Z' => has_upper = true,
            b'0'..=b'9' => has_digit = true,
            0x21..=0x7e => has_symbol = true,
            _ => has_other = true,
        }
    }
    let mut charset: f64 = 0.0;
    if has_lower {
        charset += 26.0;
    }
    if has_upper {
        charset += 26.0;
    }
    if has_digit {
        charset += 10.0;
    }
    if has_symbol {
        charset += 33.0;
    }
    if has_other {
        charset += 100.0;
    }
    if charset <= 1.0 {
        return 0.0;
    }
    password.len() as f64 * charset.log2()
}

pub fn check_passphrase_strength(password: &[u8], allow_weak: bool) -> Result<()> {
    if allow_weak {
        return Ok(());
    }
    if password.len() < 12 {
        return Err(CryptoError::WeakPassphrase);
    }
    if password.iter().all(|&b| b == password[0]) {
        return Err(CryptoError::WeakPassphrase);
    }
    let mut run = 1usize;
    let mut max_run = 1usize;
    for w in password.windows(2) {
        if w[1] == w[0].wrapping_add(1) {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 1;
        }
    }
    if max_run >= 8 {
        return Err(CryptoError::WeakPassphrase);
    }
    if passphrase_estimated_bits(password) < 55.0 {
        return Err(CryptoError::WeakPassphrase);
    }
    let lowered = String::from_utf8_lossy(password).to_lowercase();
    if COMMON_PASSWORDS.contains(&lowered.as_str()) {
        return Err(CryptoError::WeakPassphrase);
    }
    for word in [
        "password", "letmein", "qwerty", "123456", "changeme", "admin123",
    ] {
        if lowered.contains(word) {
            return Err(CryptoError::WeakPassphrase);
        }
    }
    Ok(())
}

pub fn argon2id_derive_with_secret(
    password: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    secret: Option<&[u8]>,
) -> Result<[u8; 32]> {
    if salt.len() < 8 || m_kib > MAX_M_KIB || t == 0 || t > 16 || p == 0 || p > 64 {
        return Err(CryptoError::VaultParamsInvalid);
    }
    if let Some(s) = secret
        && s.len() != KEYFILE_LEN
    {
        return Err(CryptoError::VaultParamsInvalid);
    }
    let params =
        Params::new(m_kib, t, p, Some(OUTPUT_LEN)).map_err(|_| CryptoError::VaultParamsInvalid)?;
    let ctx = match secret {
        Some(s) => Argon2::new_with_secret(s, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|_| CryptoError::VaultParamsInvalid)?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
    };
    let mut out = [0u8; OUTPUT_LEN];
    ctx.hash_password_into(password, salt, &mut out)
        .map_err(|_| CryptoError::VaultParamsInvalid)?;
    Ok(out)
}

pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<[u8; 32]> {
    argon2id_derive_with_secret(password, salt, m_kib, t, p, None)
}

fn wrap_master(
    password: &[u8],
    profile: u8,
    params: ProfileParams,
    master: &[u8; 32],
    keyfile: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if let Some(k) = keyfile
        && k.len() != KEYFILE_LEN
    {
        return Err(CryptoError::VaultParamsInvalid);
    }
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    let mut nonce = [0u8; WRAP_NONCE_LEN];
    fill_random(&mut nonce)?;
    let flags: u8 = if keyfile.is_some() {
        VAULT_FLAG_KEYFILE
    } else {
        0
    };
    let mut header = Vec::with_capacity(VAULT_HEADER_LEN_V2);
    header.extend_from_slice(&VAULT_MAGIC);
    header.push(VAULT_VERSION_V2);
    header.push(profile);
    header.push(ARGON2_VERSION_BYTE);
    header.push(OUTPUT_LEN as u8);
    header.extend_from_slice(&params.m_kib.to_le_bytes());
    header.extend_from_slice(&params.t.to_le_bytes());
    header.extend_from_slice(&params.p.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let keyfile_id: [u8; 16] = match keyfile {
        Some(k) => crate::identity::blake3_32(k)[0..16].try_into().unwrap(),
        None => [0u8; 16],
    };
    header.push(flags);
    header.extend_from_slice(&[0u8; 7]);
    header.extend_from_slice(&keyfile_id);
    let mut derived =
        argon2id_derive_with_secret(password, &salt, params.m_kib, params.t, params.p, keyfile)?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(&derived).map_err(|_| CryptoError::VaultParamsInvalid)?;
    let nonce_arr = {
        let mut a = Nonce::default();
        a.copy_from_slice(&nonce);
        a
    };
    let ciphertext = cipher
        .encrypt(
            &nonce_arr,
            Payload {
                msg: master.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::internal("vault wrap failed"))?;
    derived.zeroize();
    let mut file = header;
    file.extend_from_slice(&ciphertext);
    debug_assert_eq!(file.len(), VAULT_FILE_LEN);
    Ok(file)
}

pub fn vault_create_with_options(
    password: &[u8],
    profile: u8,
    keyfile: Option<&[u8]>,
    allow_weak: bool,
) -> Result<Vec<u8>> {
    let params = profile_params(profile)?;
    check_passphrase_strength(password, allow_weak)?;
    let master = Key32::random()?;
    wrap_master(password, profile, params, master.as_bytes(), keyfile)
}

pub fn vault_create(password: &[u8], profile: u8) -> Result<Vec<u8>> {
    vault_create_with_options(password, profile, None, false)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityKeyEntry {
    pub alg: String,
    pub key_id: String,
    pub nonce_b64: String,
    pub ct_b64: String,
}

const KNOWN_ALGS: [&str; 5] = [
    "x25519-static-seed",
    "mldsa87-seed",
    "mlkem1024-ephemeral-seed",
    "slh-dsa-shake256s-secret",
    "api-key",
];

pub struct VaultHandle {
    master: Key32,
    locked: bool,
}

impl VaultHandle {
    pub fn unlock(password: &[u8], file: &[u8]) -> Result<Self> {
        Self::unlock_with_keyfile(password, file, None)
    }

    pub fn unlock_with_keyfile(
        password: &[u8],
        file: &[u8],
        keyfile: Option<&[u8]>,
    ) -> Result<Self> {
        if file.len() < 8 {
            return Err(CryptoError::VaultUnwrapFail);
        }
        if file[0..4] != VAULT_MAGIC {
            return Err(CryptoError::BadMagic);
        }
        let version = file[4];
        let (header_len, wrapped) = match version {
            VAULT_VERSION => {
                if file.len() != VAULT_FILE_LEN_V1 {
                    return Err(CryptoError::VaultUnwrapFail);
                }
                if keyfile.is_some() {
                    return Err(CryptoError::VaultUnwrapFail);
                }
                (VAULT_HEADER_LEN, &file[48..96])
            }
            VAULT_VERSION_V2 => {
                if file.len() != VAULT_FILE_LEN {
                    return Err(CryptoError::VaultUnwrapFail);
                }
                let flags = file[48];
                if flags & !VAULT_FLAG_KEYFILE != 0 {
                    return Err(CryptoError::VaultParamsInvalid);
                }
                let keyfile_present = flags & VAULT_FLAG_KEYFILE != 0;
                match (keyfile_present, keyfile) {
                    (true, Some(k)) => {
                        if k.len() != KEYFILE_LEN {
                            return Err(CryptoError::VaultUnwrapFail);
                        }
                        let expect: [u8; 16] =
                            crate::identity::blake3_32(k)[0..16].try_into().unwrap();
                        if !crate::identity::ct_eq(&expect, &file[56..72]) {
                            return Err(CryptoError::VaultUnwrapFail);
                        }
                    }
                    (true, None) => return Err(CryptoError::VaultUnwrapFail),
                    (false, Some(_)) => return Err(CryptoError::VaultUnwrapFail),
                    (false, None) => {}
                }
                (VAULT_HEADER_LEN_V2, &file[72..120])
            }
            _ => return Err(CryptoError::BadVersion),
        };
        let profile = file[5];
        if profile > 1 || file[6] != ARGON2_VERSION_BYTE || file[7] != OUTPUT_LEN as u8 {
            return Err(CryptoError::VaultParamsInvalid);
        }
        let m_kib = u32::from_le_bytes(file[8..12].try_into().unwrap());
        let t = u32::from_le_bytes(file[12..16].try_into().unwrap());
        let p = u32::from_le_bytes(file[16..20].try_into().unwrap());
        if !stored_params_accepted(m_kib, t, p) {
            return Err(CryptoError::VaultParamsInvalid);
        }
        let salt = &file[20..36];
        let nonce = &file[36..48];
        let effective_secret: Option<&[u8]> = if version == VAULT_VERSION_V2 {
            keyfile
        } else {
            None
        };
        let mut derived =
            argon2id_derive_with_secret(password, salt, m_kib, t, p, effective_secret)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&derived)
            .map_err(|_| CryptoError::VaultParamsInvalid)?;
        let nonce_arr = {
            let mut a = Nonce::default();
            a.copy_from_slice(nonce);
            a
        };
        let plaintext = cipher.decrypt(
            &nonce_arr,
            Payload {
                msg: wrapped,
                aad: &file[0..header_len],
            },
        );
        derived.zeroize();
        let plaintext = plaintext.map_err(|_| CryptoError::VaultUnwrapFail)?;
        let master = Key32::from_slice(&plaintext).map_err(|_| CryptoError::VaultUnwrapFail)?;
        let mut pt = plaintext;
        pt.zeroize();
        Ok(Self {
            master,
            locked: false,
        })
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn lock(&mut self) {
        self.master.wipe();
        self.locked = true;
    }

    fn entry_key(&self, alg: &str, key_id: &str) -> Result<Key32> {
        if self.locked {
            return Err(CryptoError::VaultUnwrapFail);
        }
        let mut info = Vec::with_capacity(32 + alg.len() + key_id.len());
        info.extend_from_slice(b"ZEONP1 vault entry");
        info.extend_from_slice(alg.as_bytes());
        info.extend_from_slice(key_id.as_bytes());
        Ok(Key32::from_array(hkdf_expand32(
            self.master.as_bytes(),
            &info,
        )))
    }

    pub fn wrap_entry(&self, alg: &str, key_id: &str, secret: &[u8]) -> Result<Vec<u8>> {
        if !KNOWN_ALGS.contains(&alg)
            || key_id.is_empty()
            || secret.is_empty()
            || secret.len() > 1024
        {
            return Err(CryptoError::internal("invalid identity entry request"));
        }
        let mut entry_key = self.entry_key(alg, key_id)?;
        let mut nonce = [0u8; WRAP_NONCE_LEN];
        fill_random(&mut nonce)?;
        let cipher = ChaCha20Poly1305::new_from_slice(entry_key.as_bytes())
            .map_err(|_| CryptoError::internal("invalid entry key"))?;
        let nonce_arr = {
            let mut a = Nonce::default();
            a.copy_from_slice(&nonce);
            a
        };
        let mut aad = Vec::with_capacity(alg.len() + key_id.len());
        aad.extend_from_slice(alg.as_bytes());
        aad.extend_from_slice(key_id.as_bytes());
        let ciphertext = cipher
            .encrypt(
                &nonce_arr,
                Payload {
                    msg: secret,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::internal("entry wrap failed"))?;
        entry_key.wipe();
        let entry = IdentityKeyEntry {
            alg: alg.to_string(),
            key_id: key_id.to_string(),
            nonce_b64: B64.encode(nonce),
            ct_b64: B64.encode(ciphertext),
        };
        serde_json::to_vec(&entry).map_err(|_| CryptoError::internal("entry encode failed"))
    }

    pub fn unwrap_entry(&self, entry_json: &[u8]) -> Result<SecretVec> {
        let entry: IdentityKeyEntry =
            serde_json::from_slice(entry_json).map_err(|_| CryptoError::VaultUnwrapFail)?;
        if !KNOWN_ALGS.contains(&entry.alg.as_str()) || entry.key_id.is_empty() {
            return Err(CryptoError::VaultUnwrapFail);
        }
        let nonce = B64
            .decode(&entry.nonce_b64)
            .map_err(|_| CryptoError::VaultUnwrapFail)?;
        let ciphertext = B64
            .decode(&entry.ct_b64)
            .map_err(|_| CryptoError::VaultUnwrapFail)?;
        if nonce.len() != WRAP_NONCE_LEN || ciphertext.len() <= 16 {
            return Err(CryptoError::VaultUnwrapFail);
        }
        let mut entry_key = self.entry_key(&entry.alg, &entry.key_id)?;
        let cipher = ChaCha20Poly1305::new_from_slice(entry_key.as_bytes())
            .map_err(|_| CryptoError::VaultUnwrapFail)?;
        let nonce_arr = {
            let mut a = Nonce::default();
            a.copy_from_slice(&nonce);
            a
        };
        let mut aad = Vec::with_capacity(entry.alg.len() + entry.key_id.len());
        aad.extend_from_slice(entry.alg.as_bytes());
        aad.extend_from_slice(entry.key_id.as_bytes());
        let plaintext = cipher.decrypt(
            &nonce_arr,
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        );
        entry_key.wipe();
        let plaintext = plaintext.map_err(|_| CryptoError::VaultUnwrapFail)?;
        Ok(SecretVec::from_vec(plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STRONG: &[u8] = b"Tr7!wqZ9mK2pX8vLxQ4!z";

    #[test]
    fn profile_b_roundtrip() {
        let file = vault_create(STRONG, 1).unwrap();
        assert_eq!(file.len(), VAULT_FILE_LEN);
        assert_eq!(&file[0..4], b"ZVLT");
        assert_eq!(file[4], VAULT_VERSION_V2);
        let handle = VaultHandle::unlock(STRONG, &file).unwrap();
        assert!(!handle.is_locked());
        assert!(VaultHandle::unlock(b"wrong-wrong-wrong", &file).is_err());
        let entry = handle
            .wrap_entry("x25519-static-seed", "main-key", &[7u8; 32])
            .unwrap();
        let secret = handle.unwrap_entry(&entry).unwrap();
        assert_eq!(secret.as_slice(), &[7u8; 32]);
        let bad_key = handle
            .wrap_entry("x25519-static-seed", "other", &[7u8; 32])
            .unwrap();
        let mut tampered: IdentityKeyEntry = serde_json::from_slice(&bad_key).unwrap();
        tampered.key_id = "main-key".to_string();
        let tampered_json = serde_json::to_vec(&tampered).unwrap();
        assert!(handle.unwrap_entry(&tampered_json).is_err());
    }

    #[test]
    fn weak_stored_params_rejected() {
        let mut file = vault_create(STRONG, 1).unwrap();
        file[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(
            VaultHandle::unlock(STRONG, &file),
            Err(CryptoError::VaultParamsInvalid)
        ));
        let mut file2 = vault_create(STRONG, 1).unwrap();
        file2[16..20].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            VaultHandle::unlock(STRONG, &file2),
            Err(CryptoError::VaultParamsInvalid)
        ));
    }

    #[test]
    fn weak_passphrase_rejected_unless_allowed() {
        assert!(matches!(
            vault_create(b"hunter2", 1),
            Err(CryptoError::WeakPassphrase)
        ));
        assert!(matches!(
            vault_create(b"password", 1),
            Err(CryptoError::WeakPassphrase)
        ));
        assert!(matches!(
            vault_create(b"aaaaaaaaaaaaaaaaaaaa", 1),
            Err(CryptoError::WeakPassphrase)
        ));
        let file = vault_create_with_options(b"hunter2", 1, None, true).unwrap();
        assert!(VaultHandle::unlock(b"hunter2", &file).is_ok());
        assert!(passphrase_estimated_bits(STRONG) >= 55.0);
    }

    #[test]
    fn keyfile_mixing_roundtrip() {
        let keyfile = [42u8; KEYFILE_LEN];
        let file = vault_create_with_options(STRONG, 1, Some(&keyfile), false).unwrap();
        assert!(VaultHandle::unlock(STRONG, &file).is_err());
        assert!(
            VaultHandle::unlock_with_keyfile(STRONG, &file, Some(&[1u8; KEYFILE_LEN])).is_err()
        );
        assert!(VaultHandle::unlock_with_keyfile(STRONG, &file, Some(&keyfile)).is_ok());
        let plain = vault_create(STRONG, 1).unwrap();
        assert!(VaultHandle::unlock_with_keyfile(STRONG, &plain, Some(&keyfile)).is_err());
    }

    #[test]
    fn profile_values() {
        assert_eq!(profile_params(0).unwrap().m_kib, 1_048_576);
        assert_eq!(profile_params(1).unwrap().t, 3);
        assert!(profile_params(2).is_err());
        assert!(stored_params_accepted(1_048_576, 1, 4));
        assert!(stored_params_accepted(65_536, 3, 4));
        assert!(!stored_params_accepted(65_536, 1, 4));
        assert!(!stored_params_accepted(1_048_576, 3, 1));
    }

    #[test]
    fn lock_wipes_handle() {
        let file = vault_create(STRONG, 1).unwrap();
        let mut handle = VaultHandle::unlock(STRONG, &file).unwrap();
        handle.lock();
        assert!(handle.is_locked());
        assert!(handle.wrap_entry("mldsa87-seed", "k", &[1u8; 32]).is_err());
    }
}
