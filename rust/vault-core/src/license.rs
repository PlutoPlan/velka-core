use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::error::VaultError;

/// Production Ed25519 public key for offline `VLT1-...` Pro licenses.
pub const VELKA_PRO_PUBLIC_KEY_BYTES: [u8; 32] = [
    0x6b, 0x71, 0x3d, 0x07, 0xae, 0x3b, 0x8d, 0xb7,
    0x4c, 0xa5, 0x6e, 0xf2, 0x79, 0xc3, 0xf6, 0x6f,
    0x90, 0x93, 0x2b, 0x49, 0x72, 0x4b, 0x66, 0xa6,
    0xfc, 0xa7, 0x93, 0x60, 0x47, 0x7d, 0xb2, 0x47,
];

pub fn verify_license_key(license: &str) -> Result<Vec<u8>, VaultError> {
    verify_license_key_with_pubkey(license, &VELKA_PRO_PUBLIC_KEY_BYTES)
}

/// Verifies `VLT1-<base32(payload)>-<base32(sig)>` against the given 32-byte Ed25519 public key.
pub fn verify_license_key_with_pubkey(
    license: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    let trimmed = license.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 3 || parts[0] != "VLT1" {
        return Err(VaultError::InvalidLicense);
    }

    let payload = BASE32_NOPAD
        .decode(parts[1].as_bytes())
        .map_err(|_| VaultError::InvalidLicense)?;
    let sig_bytes = BASE32_NOPAD
        .decode(parts[2].as_bytes())
        .map_err(|_| VaultError::InvalidLicense)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VaultError::InvalidLicense)?;

    let key = VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| VaultError::InvalidLicense)?;
    let sig = Signature::from_bytes(&sig_arr);
    key.verify(&payload, &sig)
        .map_err(|_| VaultError::InvalidLicense)?;

    Ok(payload)
}
