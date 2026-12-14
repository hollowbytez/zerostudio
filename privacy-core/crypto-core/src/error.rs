use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("bad magic")]
    BadMagic,
    #[error("bad version")]
    BadVersion,
    #[error("frame too large")]
    FrameTooLarge,
    #[error("frame truncated")]
    FrameTruncated,
    #[error("bad header crc")]
    BadHeaderCrc,
    #[error("sequence mismatch")]
    SeqMismatch,
    #[error("epoch skip")]
    EpochSkip,
    #[error("aead authentication failed")]
    AeadAuthFail,
    #[error("bad padding length")]
    BadPaddingLen,
    #[error("unknown message type")]
    UnknownMsgType,
    #[error("wrong direction")]
    WrongDirection,
    #[error("handshake state error")]
    HandshakeState,
    #[error("x25519 bad point")]
    X25519BadPoint,
    #[error("ml-kem failure")]
    MlkemFail,
    #[error("ml-dsa verification failed")]
    MldsaVerifyFail,
    #[error("transcript mismatch")]
    TranscriptMismatch,
    #[error("pin mismatch")]
    PinMismatch,
    #[error("attestation rejected")]
    AttestationReject,
    #[error("manifest invalid")]
    ManifestInvalid,
    #[error("tensor header invalid")]
    TensorHeaderInvalid,
    #[error("tensor hash mismatch")]
    TensorHashMismatch,
    #[error("tensor too large")]
    TensorTooLarge,
    #[error("fragmentation invalid")]
    FragInvalid,
    #[error("vault params invalid")]
    VaultParamsInvalid,
    #[error("vault unwrap failed")]
    VaultUnwrapFail,
    #[error("weak passphrase")]
    WeakPassphrase,
    #[error("cookie challenge invalid")]
    CookieInvalid,
    #[error("slh-dsa verification failed")]
    SlhVerifyFail,
    #[error("hpke key release failed")]
    HpkeFail,
    #[error("spdz mac verification failed")]
    SpdzMacFail,
    #[error("haystack batch invalid")]
    HaystackInvalid,
    #[error("provider error {code}: {msg}")]
    Provider { code: u32, msg: String },
    #[error("mode not allowed")]
    ModeNotAllowed,
    #[error("provider not independent")]
    ProviderNotIndependent,
    #[error("internal error: {0}")]
    Internal(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl CryptoError {
    pub fn code(&self) -> u32 {
        match self {
            CryptoError::BadMagic => 0x1001,
            CryptoError::BadVersion => 0x1002,
            CryptoError::FrameTooLarge => 0x1003,
            CryptoError::FrameTruncated => 0x1004,
            CryptoError::BadHeaderCrc => 0x1005,
            CryptoError::SeqMismatch => 0x1006,
            CryptoError::EpochSkip => 0x1007,
            CryptoError::AeadAuthFail => 0x1008,
            CryptoError::BadPaddingLen => 0x1009,
            CryptoError::UnknownMsgType => 0x100A,
            CryptoError::WrongDirection => 0x100B,
            CryptoError::HandshakeState => 0x100C,
            CryptoError::X25519BadPoint => 0x100D,
            CryptoError::MlkemFail => 0x100E,
            CryptoError::MldsaVerifyFail => 0x100F,
            CryptoError::TranscriptMismatch => 0x1010,
            CryptoError::PinMismatch => 0x1011,
            CryptoError::AttestationReject => 0x1012,
            CryptoError::ManifestInvalid => 0x1013,
            CryptoError::TensorHeaderInvalid => 0x1014,
            CryptoError::TensorHashMismatch => 0x1015,
            CryptoError::TensorTooLarge => 0x1016,
            CryptoError::FragInvalid => 0x1017,
            CryptoError::VaultParamsInvalid => 0x1018,
            CryptoError::VaultUnwrapFail => 0x1019,
            CryptoError::WeakPassphrase => 0x101A,
            CryptoError::CookieInvalid => 0x101B,
            CryptoError::SlhVerifyFail => 0x101C,
            CryptoError::HpkeFail => 0x101D,
            CryptoError::SpdzMacFail => 0x101E,
            CryptoError::HaystackInvalid => 0x101F,
            CryptoError::Provider { code, .. } => *code,
            CryptoError::ModeNotAllowed => 0x3001,
            CryptoError::ProviderNotIndependent => 0x3002,
            CryptoError::Internal(_) | CryptoError::Io(_) => 0x7FFF,
        }
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        CryptoError::Internal(msg.into())
    }
}

pub type Result<T> = std::result::Result<T, CryptoError>;
