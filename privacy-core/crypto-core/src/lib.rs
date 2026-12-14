pub mod config;
pub mod crc;
pub mod error;
pub mod frame;
pub mod identity;
pub mod phantom;
pub mod provider;
mod python;
pub mod secret;
pub mod session;
pub mod siv;
pub mod tensor;
pub mod vault;

pub use config::{
    JobContext, NodeConfig, PeerConfig, ProviderManifest, check_provider_independence,
};
pub use error::{CryptoError, Result};
pub use frame::{Channel, Header, Mode, NodeRole};
pub use identity::IdentitySecrets;
pub use phantom::{decompose_limbs, generate_alpha, ring_matmul_limb, spdz_mac, spdz_verify};
pub use session::{Session, SessionState};
pub use tensor::TensorInfo;
pub use vault::{VaultHandle, vault_create};

use pyo3::prelude::*;
use pyo3::types::PyModule;

#[pymodule]
fn zeon_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    python::register(m)
}
