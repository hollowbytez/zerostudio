use crate::error::{CryptoError, Result};
use crate::secret::fill_random;
use subtle::{Choice, ConstantTimeEq};

pub fn decompose_limbs(value: u64) -> [u16; 4] {
    [
        (value & 0xFFFF) as u16,
        ((value >> 16) & 0xFFFF) as u16,
        ((value >> 32) & 0xFFFF) as u16,
        ((value >> 48) & 0xFFFF) as u16,
    ]
}

pub fn recompose_limbs(limbs: &[u16; 4]) -> u64 {
    (limbs[0] as u64)
        | ((limbs[1] as u64) << 16)
        | ((limbs[2] as u64) << 32)
        | ((limbs[3] as u64) << 48)
}

pub fn ring_matmul_limb(
    weights: &[u64],
    inputs: &[u64],
    out_dim: usize,
    in_dim: usize,
    bias: Option<&[u64]>,
) -> Result<Vec<u64>> {
    if out_dim == 0 || in_dim == 0 {
        return Err(CryptoError::internal(
            "ring matmul dimensions must be positive",
        ));
    }
    if weights.len()
        != out_dim
            .checked_mul(in_dim)
            .ok_or(CryptoError::FrameTooLarge)?
    {
        return Err(CryptoError::internal("ring matmul weight length mismatch"));
    }
    if inputs.len() != in_dim {
        return Err(CryptoError::internal("ring matmul input length mismatch"));
    }
    if let Some(b) = bias
        && b.len() != out_dim
    {
        return Err(CryptoError::internal("ring matmul bias length mismatch"));
    }
    let input_limbs: Vec<[u16; 4]> = inputs.iter().map(|v| decompose_limbs(*v)).collect();
    let mut out = Vec::with_capacity(out_dim);
    for o in 0..out_dim {
        let mut acc: u128 = bias.map(|b| b[o] as u128).unwrap_or(0);
        for i in 0..in_dim {
            let wl = decompose_limbs(weights[o * in_dim + i]);
            let xl = &input_limbs[i];
            for (a, &wa) in wl.iter().enumerate() {
                if wa == 0 {
                    continue;
                }
                for (b, &xb) in xl.iter().enumerate() {
                    if xb == 0 {
                        continue;
                    }
                    let prod = (wa as u128) * (xb as u128);
                    acc = acc.wrapping_add(prod << (16 * (a + b)));
                }
            }
        }
        out.push(acc as u64);
    }
    Ok(out)
}

pub fn spdz_mac(alpha: u64, values: &[u64]) -> Vec<u64> {
    values.iter().map(|v| alpha.wrapping_mul(*v)).collect()
}

pub fn spdz_verify(alpha: u64, z0: &[u64], z1: &[u64], g0: &[u64], g1: &[u64]) -> bool {
    if z0.is_empty() || z0.len() != z1.len() || z0.len() != g0.len() || z0.len() != g1.len() {
        return false;
    }
    let mut ok = Choice::from(1u8);
    for i in 0..z0.len() {
        let z = z0[i].wrapping_add(z1[i]);
        let g = g0[i].wrapping_add(g1[i]);
        let expected = alpha.wrapping_mul(z);
        ok &= expected.ct_eq(&g);
    }
    bool::from(ok)
}

pub fn generate_alpha() -> Result<u64> {
    let mut buf = [0u8; 8];
    fill_random(&mut buf)?;
    Ok(u64::from_le_bytes(buf) | 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_matmul(
        weights: &[u64],
        inputs: &[u64],
        out_dim: usize,
        in_dim: usize,
        bias: Option<&[u64]>,
    ) -> Vec<u64> {
        let mut out = Vec::with_capacity(out_dim);
        for o in 0..out_dim {
            let mut acc = bias.map(|b| b[o]).unwrap_or(0);
            for i in 0..in_dim {
                acc = acc.wrapping_add(weights[o * in_dim + i].wrapping_mul(inputs[i]));
            }
            out.push(acc);
        }
        out
    }

    #[test]
    fn limb_decomposition_roundtrip() {
        for v in [0u64, 1, 0xFFFF, 0x1_0000, 0xDEAD_BEEF_CAFE_F00D, u64::MAX] {
            assert_eq!(recompose_limbs(&decompose_limbs(v)), v);
        }
        assert_eq!(decompose_limbs(0x0001_0002_0003_0004), [4, 3, 2, 1]);
    }

    #[test]
    fn ring_matmul_matches_wrapping_reference() {
        let weights: Vec<u64> = vec![
            u64::MAX,
            2,
            0xFFFF_FFFF_FFFF_FFFF,
            7,
            3,
            0,
            1,
            0x8000_0000_0000_0000,
            0xDEAD_BEEF,
            0x1234_5678_9ABC_DEF0,
            5,
            9,
        ];
        let inputs: Vec<u64> = vec![u64::MAX, 0xFFFF, 3, 0x1_0000_0001];
        let bias = vec![10u64, 0, u64::MAX];
        let got = ring_matmul_limb(&weights, &inputs, 3, 4, Some(&bias)).unwrap();
        let want = reference_matmul(&weights, &inputs, 3, 4, Some(&bias));
        assert_eq!(got, want);
        let got_plain = ring_matmul_limb(&weights, &inputs, 3, 4, None).unwrap();
        assert_eq!(got_plain, reference_matmul(&weights, &inputs, 3, 4, None));
        assert!(ring_matmul_limb(&weights, &inputs, 3, 5, None).is_err());
        assert!(ring_matmul_limb(&weights, &inputs, 0, 4, None).is_err());
    }

    #[test]
    fn spdz_verify_accepts_valid_and_rejects_tamper() {
        let alpha = 0x9E37_79B9_7F4A_7C15u64 | 1;
        let z = vec![0u64, 1, u64::MAX, 0xDEAD_BEEF_CAFE_F00D];
        let z0: Vec<u64> = vec![111, 222, 333, 444];
        let z1: Vec<u64> = z.iter().zip(&z0).map(|(v, a)| v.wrapping_sub(*a)).collect();
        let g = spdz_mac(alpha, &z);
        let g0: Vec<u64> = vec![9, 8, 7, 6];
        let g1: Vec<u64> = g.iter().zip(&g0).map(|(v, a)| v.wrapping_sub(*a)).collect();
        assert!(spdz_verify(alpha, &z0, &z1, &g0, &g1));
        let mut bad_g1 = g1.clone();
        bad_g1[2] ^= 1;
        assert!(!spdz_verify(alpha, &z0, &z1, &g0, &bad_g1));
        let mut bad_z1 = z1.clone();
        bad_z1[0] ^= 1;
        assert!(!spdz_verify(alpha, &z0, &bad_z1, &g0, &g1));
        assert!(!spdz_verify(alpha ^ 2, &z0, &z1, &g0, &g1));
        assert!(!spdz_verify(alpha, &z0, &z1[..3], &g0, &g1));
        assert!(!spdz_verify(alpha, &[], &[], &[], &[]));
    }

    #[test]
    fn generated_alpha_is_odd_and_nonzero() {
        for _ in 0..16 {
            let a = generate_alpha().unwrap();
            assert_ne!(a, 0);
            assert_eq!(a & 1, 1);
        }
    }
}
