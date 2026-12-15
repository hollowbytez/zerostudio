use crate::error::{CryptoError, Result};
use std::fmt;
use zeroize::Zeroize;

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| CryptoError::internal("randomness failure"))
}

pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(target_os = "linux")]
fn lock_region(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    unsafe {
        let _ = libc::mlock(ptr.cast(), len);
        let _ = libc::madvise(ptr.cast(), len, libc::MADV_DONTDUMP);
    }
}

#[cfg(target_os = "linux")]
fn unlock_region(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    unsafe {
        let _ = libc::madvise(ptr.cast(), len, libc::MADV_NORMAL);
        let _ = libc::munlock(ptr.cast(), len);
    }
}

#[cfg(not(target_os = "linux"))]
fn lock_region(_ptr: *mut u8, _len: usize) {}

#[cfg(not(target_os = "linux"))]
fn unlock_region(_ptr: *mut u8, _len: usize) {}

pub struct SecretVec(Vec<u8>);

impl SecretVec {
    pub fn from_vec(mut v: Vec<u8>) -> Self {
        lock_region(v.as_mut_ptr(), v.len());
        Self(v)
    }

    pub fn zeros(len: usize) -> Self {
        Self::from_vec(vec![0u8; len])
    }

    pub fn random(len: usize) -> Result<Self> {
        let mut v = vec![0u8; len];
        fill_random(&mut v)?;
        Ok(Self::from_vec(v))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        self.0.zeroize();
        unlock_region(self.0.as_mut_ptr(), self.0.len());
    }
}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVec")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

pub struct Key32([u8; 32]);

impl Key32 {
    pub fn from_array(a: [u8; 32]) -> Self {
        Self(a)
    }

    pub fn from_slice(s: &[u8]) -> Result<Self> {
        let arr: &[u8; 32] = s
            .try_into()
            .map_err(|_| CryptoError::internal("invalid key length"))?;
        Ok(Self(*arr))
    }

    pub fn random() -> Result<Self> {
        let mut a = [0u8; 32];
        fill_random(&mut a)?;
        Ok(Self(a))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn wipe(&mut self) {
        self.0.zeroize();
    }

    pub fn duplicate(&self) -> Self {
        Self(self.0)
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key32").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_vec_wipe_zeroes() {
        let mut s = SecretVec::from_vec(vec![9u8; 16]);
        s.wipe();
        assert!(s.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn key32_wipe_and_random() {
        let mut k = Key32::from_array([3u8; 32]);
        k.wipe();
        assert!(k.as_bytes().iter().all(|&b| b == 0));
        let r1 = Key32::random().unwrap();
        let r2 = Key32::random().unwrap();
        assert_ne!(r1.as_bytes(), r2.as_bytes());
    }

    #[test]
    fn debug_redacts() {
        let s = SecretVec::from_vec(vec![1, 2, 3]);
        assert!(!format!("{s:?}").contains("1, 2"));
        let k = Key32::from_array([5u8; 32]);
        assert!(!format!("{k:?}").contains("5"));
    }
}
