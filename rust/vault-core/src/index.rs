use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::aead::{AeadKey, CipherId, NONCE_LEN, TAG_LEN, random_bytes};
use crate::error::VaultError;
use crate::kdf::hkdf_sha256;

pub const VLTI_MAGIC: [u8; 4] = *b"VLTI";
pub const VLTI_VERSION: u16 = 1;
pub const VLTI_HEADER_LEN: usize = 4 + 2 + 2 + NONCE_LEN; // 20 bytes

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlbumEntry {
    pub name: String,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemEntry {
    pub blob: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumb_blob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sprite_blob: Option<String>,
    pub orig_name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub partial_hash: String,
    #[serde(default)]
    pub album_ids: Vec<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TombstoneEntry {
    pub deleted_at_ms: u64,
    #[serde(default)]
    pub blobs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultIndex {
    pub schema_version: u32,
    pub vault_id: String,
    pub master_key_b64: String,
    pub revision: u64,
    pub device_id: String,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub albums: BTreeMap<String, AlbumEntry>,
    #[serde(default)]
    pub items: BTreeMap<String, ItemEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trash: BTreeMap<String, ItemEntry>,
    #[serde(default)]
    pub tombstones: BTreeMap<String, TombstoneEntry>,
}

fn derive_index_key(vault_key: &[u8; 32], vault_id_bytes: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>, VaultError> {
    hkdf_sha256(vault_key, vault_id_bytes, b"vlt-index-key-v1")
}

pub fn encode_index_with_nonce(
    vault_key: &[u8; 32],
    vault_id_bytes: &[u8; 16],
    filename: &str,
    index: &VaultIndex,
    cipher_id: CipherId,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, VaultError> {
    let index_key = derive_index_key(vault_key, vault_id_bytes)?;
    let aead = AeadKey::new(cipher_id, &index_key)?;

    let mut header = [0u8; VLTI_HEADER_LEN];
    header[0..4].copy_from_slice(&VLTI_MAGIC);
    header[4..6].copy_from_slice(&VLTI_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&cipher_id.as_u16().to_le_bytes());
    header[8..20].copy_from_slice(nonce);

    let mut aad = Vec::with_capacity(VLTI_HEADER_LEN + filename.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(filename.as_bytes());

    let json = Zeroizing::new(serde_json::to_vec(index)?);
    let ct = aead.seal_vec(nonce, &aad, &json)?;

    let mut out = Vec::with_capacity(VLTI_HEADER_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn encode_index(
    vault_key: &[u8; 32],
    vault_id_bytes: &[u8; 16],
    filename: &str,
    index: &VaultIndex,
    cipher_id: CipherId,
) -> Result<Vec<u8>, VaultError> {
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce)?;
    encode_index_with_nonce(vault_key, vault_id_bytes, filename, index, cipher_id, &nonce)
}

pub fn decode_index(
    vault_key: &[u8; 32],
    vault_id_bytes: &[u8; 16],
    filename: &str,
    blob: &[u8],
) -> Result<VaultIndex, VaultError> {
    if blob.len() < VLTI_HEADER_LEN + TAG_LEN {
        return Err(VaultError::InvalidFormat("index blob too small"));
    }
    if blob[0..4] != VLTI_MAGIC {
        return Err(VaultError::InvalidFormat("bad VLTI magic"));
    }
    let version = u16::from_le_bytes([blob[4], blob[5]]);
    if version != VLTI_VERSION {
        return Err(VaultError::Unsupported);
    }
    let cipher_id = CipherId::from_u16(u16::from_le_bytes([blob[6], blob[7]]))?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&blob[8..20]);

    let mut aad = Vec::with_capacity(VLTI_HEADER_LEN + filename.len());
    aad.extend_from_slice(&blob[0..VLTI_HEADER_LEN]);
    aad.extend_from_slice(filename.as_bytes());

    let index_key = derive_index_key(vault_key, vault_id_bytes)?;
    let aead = AeadKey::new(cipher_id, &index_key)?;
    let plain = Zeroizing::new(aead.open_vec(&nonce, &aad, &blob[VLTI_HEADER_LEN..])?);
    let index: VaultIndex = serde_json::from_slice(&plain)?;
    Ok(index)
}
