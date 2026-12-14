use crate::crc::crc32c;
use crate::error::{CryptoError, Result};
use sha2::{Digest, Sha256};

pub const TENSOR_MAGIC: [u8; 4] = *b"ZTEN";
pub const TENSOR_VERSION: u8 = 0x01;
pub const ZTENSOR_HEADER_LEN: usize = 96;
pub const MAX_TENSOR_BYTES_WORKER: u64 = 1_073_741_824;

pub const FLAG_CONTINUOUS: u8 = 0x01;
pub const FLAG_SHARE: u8 = 0x02;
pub const FLAG_NO_CONVERT: u8 = 0x04;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TensorInfo {
    pub dtype: u8,
    pub shape: Vec<u32>,
    pub flags: u8,
    pub num_elements: u64,
    pub data_len: u64,
    pub sha256: [u8; 32],
}

pub fn dtype_elem_size(dtype: u8) -> Result<u64> {
    match dtype {
        1 | 2 => Ok(2),
        3 | 5 => Ok(4),
        4 => Ok(8),
        6 | 7 => Ok(1),
        _ => Err(CryptoError::TensorHeaderInvalid),
    }
}

fn checked_shape(shape: &[u32]) -> Result<u64> {
    if shape.is_empty() || shape.len() > 4 {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    let mut n: u64 = 1;
    for &d in shape {
        if d == 0 {
            return Err(CryptoError::TensorHeaderInvalid);
        }
        n = n
            .checked_mul(d as u64)
            .ok_or(CryptoError::TensorHeaderInvalid)?;
    }
    Ok(n)
}

pub fn ztensor_build(dtype: u8, shape: &[u32], data: &[u8], flags: u8) -> Result<Vec<u8>> {
    let elem = dtype_elem_size(dtype)?;
    if flags & !(FLAG_CONTINUOUS | FLAG_SHARE | FLAG_NO_CONVERT) != 0 {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    if flags & FLAG_CONTINUOUS == 0 {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    let num_elements = checked_shape(shape)?;
    let data_len = num_elements
        .checked_mul(elem)
        .ok_or(CryptoError::TensorHeaderInvalid)?;
    if data_len > MAX_TENSOR_BYTES_WORKER {
        return Err(CryptoError::TensorTooLarge);
    }
    if data.len() as u64 != data_len {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    let digest = Sha256::digest(data);
    let mut out = vec![0u8; ZTENSOR_HEADER_LEN + data.len()];
    out[0..4].copy_from_slice(&TENSOR_MAGIC);
    out[4] = TENSOR_VERSION;
    out[5] = dtype;
    out[6] = shape.len() as u8;
    out[7] = flags;
    for (i, &d) in shape.iter().enumerate() {
        out[8 + i * 4..12 + i * 4].copy_from_slice(&d.to_le_bytes());
    }
    out[40..48].copy_from_slice(&num_elements.to_le_bytes());
    out[48..56].copy_from_slice(&data_len.to_le_bytes());
    out[56..88].copy_from_slice(&digest);
    let crc = crc32c(&out[0..88]);
    out[88..92].copy_from_slice(&crc.to_le_bytes());
    out[ZTENSOR_HEADER_LEN..].copy_from_slice(data);
    Ok(out)
}

pub fn ztensor_parse(blob: &[u8]) -> Result<TensorInfo> {
    if blob.len() < ZTENSOR_HEADER_LEN {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    if blob[0..4] != TENSOR_MAGIC {
        return Err(CryptoError::BadMagic);
    }
    if blob[4] != TENSOR_VERSION {
        return Err(CryptoError::BadVersion);
    }
    let stored_crc = u32::from_le_bytes(blob[88..92].try_into().unwrap());
    if crc32c(&blob[0..88]) != stored_crc {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    if blob[92..96] != [0u8; 4] {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    let dtype = blob[5];
    let elem = dtype_elem_size(dtype)?;
    let rank = blob[6] as usize;
    let flags = blob[7];
    if flags & !(FLAG_CONTINUOUS | FLAG_SHARE | FLAG_NO_CONVERT) != 0 {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    if flags & FLAG_CONTINUOUS == 0 {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    if rank == 0 || rank > 4 {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    let mut shape = Vec::with_capacity(rank);
    for i in 0..8 {
        let d = u32::from_le_bytes(blob[8 + i * 4..12 + i * 4].try_into().unwrap());
        if i < rank {
            if d == 0 {
                return Err(CryptoError::TensorHeaderInvalid);
            }
            shape.push(d);
        } else if d != 0 {
            return Err(CryptoError::TensorHeaderInvalid);
        }
    }
    let num_elements = checked_shape(&shape)?;
    let declared_num = u64::from_le_bytes(blob[40..48].try_into().unwrap());
    if declared_num != num_elements {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    let expected_len = num_elements
        .checked_mul(elem)
        .ok_or(CryptoError::TensorHeaderInvalid)?;
    let data_len = u64::from_le_bytes(blob[48..56].try_into().unwrap());
    if data_len != expected_len {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    if data_len > MAX_TENSOR_BYTES_WORKER {
        return Err(CryptoError::TensorTooLarge);
    }
    let total = ZTENSOR_HEADER_LEN as u64 + data_len;
    if blob.len() as u64 != total {
        return Err(CryptoError::TensorHeaderInvalid);
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&blob[56..88]);
    let actual = Sha256::digest(&blob[ZTENSOR_HEADER_LEN..]);
    if actual.as_slice() != sha256.as_slice() {
        return Err(CryptoError::TensorHashMismatch);
    }
    Ok(TensorInfo {
        dtype,
        shape,
        flags,
        num_elements,
        data_len,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = vec![0xAAu8; 24];
        let blob = ztensor_build(2, &[3, 2, 2], &data, FLAG_CONTINUOUS).unwrap();
        let info = ztensor_parse(&blob).unwrap();
        assert_eq!(info.dtype, 2);
        assert_eq!(info.shape, vec![3, 2, 2]);
        assert_eq!(info.num_elements, 12);
        assert_eq!(info.data_len, 24);
        assert_eq!(info.sha256.as_slice(), Sha256::digest(&data).as_slice());
    }

    #[test]
    fn rejects_tamper_and_trailing() {
        let mut blob = ztensor_build(
            3,
            &[4],
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            FLAG_CONTINUOUS,
        )
        .unwrap();
        let mut bad = blob.clone();
        bad[100] ^= 1;
        assert!(matches!(
            ztensor_parse(&bad),
            Err(CryptoError::TensorHashMismatch)
        ));
        blob.push(0);
        assert!(ztensor_parse(&blob).is_err());
        let mut bad2 = ztensor_build(3, &[4], &[0u8; 16], FLAG_CONTINUOUS).unwrap();
        bad2[8] = 9;
        assert!(ztensor_parse(&bad2).is_err());
    }

    #[test]
    fn rejects_bad_shapes_and_dtypes() {
        assert!(ztensor_build(0, &[1], &[0], 1).is_err());
        assert!(ztensor_build(8, &[1], &[0], 1).is_err());
        assert!(ztensor_build(1, &[0], &[0], 1).is_err());
        assert!(ztensor_build(1, &[1, 1, 1, 1, 1], &[0; 2], 1).is_err());
        assert!(ztensor_build(1, &[2], &[0; 3], 1).is_err());
        assert!(ztensor_build(1, &[2], &[0; 4], 0).is_err());
    }
}
