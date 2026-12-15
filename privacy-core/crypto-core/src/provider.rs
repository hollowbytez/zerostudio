use crate::error::{CryptoError, Result};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList};

fn provider_code(py: Python<'_>, err: &PyErr) -> CryptoError {
    let value = err.value(py);
    if let Ok(code) = value.getattr("code").and_then(|c| c.extract::<u32>()) {
        let msg = value
            .getattr("msg")
            .and_then(|m| m.extract::<String>())
            .unwrap_or_else(|_| err.to_string());
        return CryptoError::Provider { code, msg };
    }
    if let Ok(code) = value.getattr("zeon_code").and_then(|c| c.extract::<u32>()) {
        return CryptoError::Provider {
            code,
            msg: err.to_string(),
        };
    }
    if let Ok(args) = value.getattr("args")
        && let Ok(tuple) = args.cast::<pyo3::types::PyTuple>()
        && tuple.len() == 2
        && let (Ok(code), Ok(msg)) = (
            tuple.get_item(0).and_then(|v| v.extract::<u32>()),
            tuple.get_item(1).and_then(|v| v.extract::<String>()),
        )
    {
        return CryptoError::Provider { code, msg };
    }
    CryptoError::Provider {
        code: 0x2001,
        msg: err.to_string(),
    }
}

fn call_bytes_method(
    provider: &Py<PyAny>,
    method: &str,
    make_args: impl FnOnce(Python<'_>) -> PyResult<Bound<'_, pyo3::types::PyTuple>>,
) -> Result<Vec<u8>> {
    Python::attach(|py| {
        let obj = provider.bind(py);
        let func = obj.getattr(method).map_err(|_| CryptoError::Provider {
            code: 0x2001,
            msg: format!("provider missing method {method}"),
        })?;
        let args = make_args(py).map_err(|e| provider_code(py, &e))?;
        let result = func.call1(args).map_err(|e| provider_code(py, &e))?;
        result
            .extract::<Vec<u8>>()
            .map_err(|e| provider_code(py, &e))
    })
}

pub fn provider_encode_condition(
    provider: &Py<PyAny>,
    manifest: &[u8],
    prompt_utf8: &[u8],
    refs: &[Vec<u8>],
) -> Result<Vec<u8>> {
    call_bytes_method(provider, "encode_condition", |py| {
        let refs_list = PyList::new(py, refs.iter().map(|r| PyBytes::new(py, r)))?;
        pyo3::types::PyTuple::new(
            py,
            [
                PyBytes::new(py, manifest).into_any(),
                PyBytes::new(py, prompt_utf8).into_any(),
                refs_list.into_any(),
            ],
        )
    })
}

pub fn provider_noise_latent(provider: &Py<PyAny>, manifest: &[u8]) -> Result<Vec<u8>> {
    call_bytes_method(provider, "noise_latent", |py| {
        pyo3::types::PyTuple::new(py, [PyBytes::new(py, manifest).into_any()])
    })
}

pub fn provider_dit_segment(
    provider: &Py<PyAny>,
    manifest: &[u8],
    condition: &[u8],
    latent_in: &[u8],
    seg_index: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    Python::attach(|py| {
        let obj = provider.bind(py);
        let func = obj
            .getattr("dit_segment")
            .map_err(|_| CryptoError::Provider {
                code: 0x2001,
                msg: "provider missing method dit_segment".to_string(),
            })?;
        let args = pyo3::types::PyTuple::new(
            py,
            [
                PyBytes::new(py, manifest).into_any(),
                PyBytes::new(py, condition).into_any(),
                PyBytes::new(py, latent_in).into_any(),
                pyo3::types::PyInt::new(py, seg_index).into_any(),
            ],
        )
        .map_err(|e| provider_code(py, &e))?;
        let result = func.call1(args).map_err(|e| provider_code(py, &e))?;
        let tuple = result
            .cast::<pyo3::types::PyTuple>()
            .map_err(|_| CryptoError::Provider {
                code: 0x2001,
                msg: "dit_segment must return (latent, step_commit)".to_string(),
            })?;
        if tuple.len() != 2 {
            return Err(CryptoError::Provider {
                code: 0x2001,
                msg: "dit_segment must return (latent, step_commit)".to_string(),
            });
        }
        let latent = tuple
            .get_item(0)
            .map_err(|e| provider_code(py, &e))?
            .extract::<Vec<u8>>()
            .map_err(|e| provider_code(py, &e))?;
        let commit = tuple
            .get_item(1)
            .map_err(|e| provider_code(py, &e))?
            .extract::<Vec<u8>>()
            .map_err(|e| provider_code(py, &e))?;
        Ok((latent, commit))
    })
}

pub fn provider_decode_latent(
    provider: &Py<PyAny>,
    manifest: &[u8],
    latent: &[u8],
) -> Result<Vec<u8>> {
    call_bytes_method(provider, "decode_latent", |py| {
        pyo3::types::PyTuple::new(
            py,
            [
                PyBytes::new(py, manifest).into_any(),
                PyBytes::new(py, latent).into_any(),
            ],
        )
    })
}

pub fn provider_verify_attestation(
    provider: &Py<PyAny>,
    evidence: &[u8],
    policy: &[u8],
    attest_nonce: &[u8],
) -> Result<bool> {
    Python::attach(|py| {
        let obj = provider.bind(py);
        let func = obj
            .getattr("verify_attestation")
            .map_err(|_| CryptoError::Provider {
                code: 0x2001,
                msg: "provider missing method verify_attestation".to_string(),
            })?;
        let args = pyo3::types::PyTuple::new(
            py,
            [
                PyBytes::new(py, evidence).into_any(),
                PyBytes::new(py, policy).into_any(),
                PyBytes::new(py, attest_nonce).into_any(),
            ],
        )
        .map_err(|e| provider_code(py, &e))?;
        let result = func.call1(args).map_err(|e| provider_code(py, &e))?;
        result.extract::<bool>().map_err(|e| provider_code(py, &e))
    })
}

pub fn provider_mpc_round(
    provider: &Py<PyAny>,
    manifest: &[u8],
    incoming: &[u8],
) -> Result<Vec<u8>> {
    call_bytes_method(provider, "mpc_round", |py| {
        pyo3::types::PyTuple::new(
            py,
            [
                PyBytes::new(py, manifest).into_any(),
                PyBytes::new(py, incoming).into_any(),
            ],
        )
    })
}
