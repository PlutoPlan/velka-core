use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid pattern: {0}")]
    InvalidPattern(&'static str),

    #[error("invalid recovery phrase: {0}")]
    InvalidRecoveryPhrase(&'static str),

    #[error("kdf error: {0}")]
    Kdf(&'static str),

    #[error("authentication failed")]
    AuthFailed,

    #[error("invalid format: {0}")]
    InvalidFormat(&'static str),

    #[error("unsupported version or cipher")]
    Unsupported,

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid license key")]
    InvalidLicense,
}
