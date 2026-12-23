use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aead::{AeadKey, CipherId, TAG_LEN};
use crate::error::VaultError;
use crate::kdf::{KdfParams, argon2id_derive};
use crate::vlte::{DEFAULT_CHUNK_SIZE, chunk_nonce, total_chunks};

pub const VLTS_MAGIC: [u8; 4] = *b"VLTS";
pub const VLTS_VERSION: u16 = 1;
pub const VLTS_HEADER_SIZE: usize = 56;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VltsManifest {
    pub orig_name: String,
    pub mime_type: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VltsHeader {
    pub version: u16,
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; 32],
    pub cipher_id: CipherId,
    pub chunk_size: u32,
}

impl VltsHeader {
    pub fn to_bytes(&self) -> [u8; VLTS_HEADER_SIZE] {
        let mut out = [0u8; VLTS_HEADER_SIZE];
        out[0..4].copy_from_slice(&VLTS_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.cipher_id.as_u16().to_le_bytes());
        out[8..12].copy_from_slice(&self.m_kib.to_le_bytes());
        out[12..16].copy_from_slice(&self.t_cost.to_le_bytes());
        out[16..20].copy_from_slice(&self.p_cost.to_le_bytes());
        out[20..24].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[24..56].copy_from_slice(&self.salt);
        out
    }

    pub fn from_bytes(bytes: &[u8; VLTS_HEADER_SIZE]) -> Result<Self, VaultError> {
        if bytes[0..4] != VLTS_MAGIC {
            return Err(VaultError::InvalidFormat("bad VLTS magic"));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != VLTS_VERSION {
            return Err(VaultError::Unsupported);
        }
        let cipher_id = CipherId::from_u16(u16::from_le_bytes([bytes[6], bytes[7]]))?;
        let m_kib = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let t_cost = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let p_cost = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        if !(1024..=262_144).contains(&m_kib)
            || !(1..=16).contains(&t_cost)
            || !(1..=16).contains(&p_cost)
        {
            return Err(VaultError::InvalidFormat("invalid vlts kdf params"));
        }
        let chunk_size = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
        if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
            return Err(VaultError::InvalidFormat("invalid vlts chunk_size"));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[24..56]);
        Ok(Self {
            version,
            m_kib,
            t_cost,
            p_cost,
            salt,
            cipher_id,
            chunk_size,
        })
    }
}

pub fn encode_vlts(
    passphrase: &str,
    salt: &[u8; 32],
    cipher_id: CipherId,
    params: KdfParams,
    manifest: &VltsManifest,
    raw_bytes: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let header = VltsHeader {
        version: VLTS_VERSION,
        m_kib: params.m_kib,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
        salt: *salt,
        cipher_id,
        chunk_size: DEFAULT_CHUNK_SIZE,
    };
    let header_bytes = header.to_bytes();
    let key = argon2id_derive(passphrase.as_bytes(), salt, params)?;
    let aead = AeadKey::new(cipher_id, &key)?;

    if manifest.size_bytes != raw_bytes.len() as u64 {
        return Err(VaultError::InvalidFormat("manifest size mismatch"));
    }
    let manifest_json = serde_json::to_vec(manifest)?;
    if manifest_json.len() > u32::MAX as usize {
        return Err(VaultError::InvalidFormat("manifest too large"));
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(4 + manifest_json.len() + raw_bytes.len()));
    payload.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    payload.extend_from_slice(&manifest_json);
    payload.extend_from_slice(raw_bytes);

    let chunk_size = header.chunk_size as usize;
    let chunks = total_chunks(payload.len() as u64, header.chunk_size);
    let mut out = Vec::with_capacity(VLTS_HEADER_SIZE + payload.len() + chunks as usize * TAG_LEN);
    out.extend_from_slice(&header_bytes);

    for idx in 0..chunks {
        let start = idx as usize * chunk_size;
        let end = (start + chunk_size).min(payload.len());
        let is_final = idx == chunks - 1;
        let nonce = chunk_nonce(idx, is_final);
        let mut aad = [0u8; VLTS_HEADER_SIZE + 12];
        aad[0..VLTS_HEADER_SIZE].copy_from_slice(&header_bytes);
        aad[VLTS_HEADER_SIZE..VLTS_HEADER_SIZE + 8].copy_from_slice(&idx.to_le_bytes());
        aad[VLTS_HEADER_SIZE + 8..VLTS_HEADER_SIZE + 12]
            .copy_from_slice(&(if is_final { 1u32 } else { 0u32 }).to_le_bytes());

        let ct = aead.seal_vec(&nonce, &aad, &payload[start..end])?;
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

pub fn decode_vlts(passphrase: &str, blob: &[u8]) -> Result<(VltsManifest, Vec<u8>), VaultError> {
    if blob.len() < VLTS_HEADER_SIZE + TAG_LEN {
        return Err(VaultError::InvalidFormat("vlts too small"));
    }
    let header_bytes: [u8; VLTS_HEADER_SIZE] = blob[0..VLTS_HEADER_SIZE].try_into().unwrap();
    let header = VltsHeader::from_bytes(&header_bytes)?;
    let key = argon2id_derive(
        passphrase.as_bytes(),
        &header.salt,
        KdfParams {
            m_kib: header.m_kib,
            t_cost: header.t_cost,
            p_cost: header.p_cost,
        },
    )?;
    let aead = AeadKey::new(header.cipher_id, &key)?;

    let body = &blob[VLTS_HEADER_SIZE..];
    let stride = header.chunk_size as usize + TAG_LEN;
    let chunks = body.len().div_ceil(stride).max(1) as u64;
    let mut payload = Zeroizing::new(Vec::new());

    for idx in 0..chunks {
        let start = idx as usize * stride;
        let end = (start + stride).min(body.len());
        let is_final = idx == chunks - 1;
        let nonce = chunk_nonce(idx, is_final);
        let mut aad = [0u8; VLTS_HEADER_SIZE + 12];
        aad[0..VLTS_HEADER_SIZE].copy_from_slice(&header_bytes);
        aad[VLTS_HEADER_SIZE..VLTS_HEADER_SIZE + 8].copy_from_slice(&idx.to_le_bytes());
        aad[VLTS_HEADER_SIZE + 8..VLTS_HEADER_SIZE + 12]
            .copy_from_slice(&(if is_final { 1u32 } else { 0u32 }).to_le_bytes());

        let plain = Zeroizing::new(aead.open_vec(&nonce, &aad, &body[start..end])?);
        payload.extend_from_slice(&plain);
    }

    if payload.len() < 4 {
        return Err(VaultError::InvalidFormat("missing manifest length"));
    }
    let manifest_len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
    if payload.len().saturating_sub(4) < manifest_len {
        return Err(VaultError::InvalidFormat("truncated manifest"));
    }
    let manifest: VltsManifest = serde_json::from_slice(&payload[4..4 + manifest_len])?;
    let raw = payload[4 + manifest_len..].to_vec();
    if manifest.size_bytes != raw.len() as u64 {
        return Err(VaultError::InvalidFormat("manifest size mismatch"));
    }
    Ok((manifest, raw))
}
