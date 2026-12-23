use ring::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::VaultError;

pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherId {
    Aes256Gcm = 1,
    ChaCha20Poly1305 = 2,
}

impl CipherId {
    pub fn from_u16(v: u16) -> Result<Self, VaultError> {
        match v {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::ChaCha20Poly1305),
            _ => Err(VaultError::Unsupported),
        }
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }

    fn ring_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

/// Runtime cipher selection at file creation:
/// Uses AES-256-GCM if hardware AES+PMULL (aarch64) or AES+PCLMULQDQ (x86_64)
/// is available; otherwise falls back to ChaCha20-Poly1305.
pub fn select_runtime_cipher() -> CipherId {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            return CipherId::Aes256Gcm;
        }
        CipherId::ChaCha20Poly1305
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
        {
            return CipherId::Aes256Gcm;
        }
        CipherId::ChaCha20Poly1305
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64")))]
    {
        CipherId::ChaCha20Poly1305
    }
}

pub struct AeadKey {
    cipher_id: CipherId,
    inner: LessSafeKey,
}

impl AeadKey {
    pub fn new(cipher_id: CipherId, key_bytes: &[u8; 32]) -> Result<Self, VaultError> {
        let unbound = UnboundKey::new(cipher_id.ring_alg(), key_bytes)
            .map_err(|_| VaultError::Kdf("invalid AEAD key"))?;
        Ok(Self {
            cipher_id,
            inner: LessSafeKey::new(unbound),
        })
    }

    pub fn cipher_id(&self) -> CipherId {
        self.cipher_id
    }

    pub fn seal_vec(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
        buf.extend_from_slice(plaintext);
        self.inner
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
            .map_err(|_| VaultError::AuthFailed)?;
        Ok(buf)
    }

    pub fn open_vec(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        if ciphertext_and_tag.len() < TAG_LEN {
            return Err(VaultError::AuthFailed);
        }
        let mut buf = ciphertext_and_tag.to_vec();
        let plain_len = self
            .inner
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
            .map_err(|_| VaultError::AuthFailed)?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }

    /// Decrypts in-place inside `buf` (which holds `ciphertext || 16B tag`) and
    /// returns the plaintext length.
    pub fn open_in_place_slice(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, VaultError> {
        if buf.len() < TAG_LEN {
            return Err(VaultError::AuthFailed);
        }
        let plain = self
            .inner
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), buf)
            .map_err(|_| VaultError::AuthFailed)?;
        Ok(plain.len())
    }
}

pub fn random_bytes(out: &mut [u8]) -> Result<(), VaultError> {
    let rng = SystemRandom::new();
    rng.fill(out).map_err(|_| VaultError::Kdf("CSPRNG failure"))
}
