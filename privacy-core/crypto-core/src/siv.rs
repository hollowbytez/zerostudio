use crate::error::{CryptoError, Result};
use aes_gcm_siv::Aes256GcmSiv;
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};

fn nonce12(nonce: &[u8; 12]) -> aes_gcm_siv::Nonce {
    let mut a = aes_gcm_siv::Nonce::default();
    a.copy_from_slice(nonce);
    a
}

pub fn aes256_gcm_siv_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher =
        Aes256GcmSiv::new_from_slice(key).map_err(|_| CryptoError::internal("invalid siv key"))?;
    cipher
        .encrypt(
            &nonce12(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::internal("siv encrypt failed"))
}

pub fn aes256_gcm_siv_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher =
        Aes256GcmSiv::new_from_slice(key).map_err(|_| CryptoError::internal("invalid siv key"))?;
    cipher
        .decrypt(
            &nonce12(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadAuthFail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_nonce_reuse_tolerance() {
        let key = [9u8; 32];
        let nonce = [1u8; 12];
        let ct = aes256_gcm_siv_encrypt(&key, &nonce, b"payload", b"aad").unwrap();
        assert_eq!(
            aes256_gcm_siv_decrypt(&key, &nonce, &ct, b"aad").unwrap(),
            b"payload"
        );
        let ct2 = aes256_gcm_siv_encrypt(&key, &nonce, b"payload", b"aad").unwrap();
        assert_eq!(ct, ct2);
        assert!(aes256_gcm_siv_decrypt(&key, &nonce, &ct, b"wrong-aad").is_err());
    }
}
