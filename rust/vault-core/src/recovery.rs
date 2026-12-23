use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aead::{AeadKey, CipherId, NONCE_LEN, TAG_LEN, random_bytes};
use crate::error::VaultError;
use crate::kdf::{KdfParams, argon2id_derive, validate_recovery_phrase};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryEnvelope {
    pub version: u32,
    pub kdf: String,
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub cipher: String,
    pub wrapped_vault_key_b64: String,
}

fn recovery_aad(m_kib: u32, t_cost: u32, p_cost: u32, salt_b64: &str) -> String {
    format!("vlt-recovery-v1|{m_kib}|{t_cost}|{p_cost}|{salt_b64}")
}

pub fn create_recovery_envelope(
    phrase: &str,
    vault_key: &[u8; 32],
    vault_id: &[u8; 16],
    salt: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    params: KdfParams,
) -> Result<RecoveryEnvelope, VaultError> {
    let norm = validate_recovery_phrase(phrase)?;
    let recovery_key = argon2id_derive(norm.as_bytes(), salt, params)?;

    let salt_b64 = B64.encode(salt);
    let nonce_b64 = B64.encode(nonce);
    let aad = recovery_aad(params.m_kib, params.t_cost, params.p_cost, &salt_b64);

    let mut payload = Zeroizing::new([0u8; 48]);
    payload[0..32].copy_from_slice(vault_key);
    payload[32..48].copy_from_slice(vault_id);

    let aead = AeadKey::new(CipherId::Aes256Gcm, &recovery_key)?;
    let wrapped = aead.seal_vec(nonce, aad.as_bytes(), payload.as_ref())?;

    Ok(RecoveryEnvelope {
        version: 1,
        kdf: "argon2id".to_string(),
        m_kib: params.m_kib,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
        salt_b64,
        nonce_b64,
        cipher: "aes-256-gcm".to_string(),
        wrapped_vault_key_b64: B64.encode(wrapped),
    })
}

pub fn unwrap_recovery_envelope(
    phrase: &str,
    env: &RecoveryEnvelope,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 16]), VaultError> {
    if env.version != 1 || env.kdf != "argon2id" || env.cipher != "aes-256-gcm" {
        return Err(VaultError::Unsupported);
    }
    let norm = validate_recovery_phrase(phrase)?;
    let salt = B64
        .decode(&env.salt_b64)
        .map_err(|_| VaultError::InvalidFormat("bad salt_b64"))?;
    if salt.len() != 32 {
        return Err(VaultError::InvalidFormat("bad salt length"));
    }
    let nonce_vec = B64
        .decode(&env.nonce_b64)
        .map_err(|_| VaultError::InvalidFormat("bad nonce_b64"))?;
    let wrapped = B64
        .decode(&env.wrapped_vault_key_b64)
        .map_err(|_| VaultError::InvalidFormat("bad wrapped_vault_key_b64"))?;

    if nonce_vec.len() != NONCE_LEN {
        return Err(VaultError::InvalidFormat("bad nonce length"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_vec);

    if !(1024..=262_144).contains(&env.m_kib)
        || !(1..=16).contains(&env.t_cost)
        || !(1..=16).contains(&env.p_cost)
    {
        return Err(VaultError::InvalidFormat("invalid recovery kdf params"));
    }
    let params = KdfParams {
        m_kib: env.m_kib,
        t_cost: env.t_cost,
        p_cost: env.p_cost,
    };
    let recovery_key = argon2id_derive(norm.as_bytes(), &salt, params)?;
    let aad = recovery_aad(env.m_kib, env.t_cost, env.p_cost, &env.salt_b64);

    let aead = AeadKey::new(CipherId::Aes256Gcm, &recovery_key)?;
    let plain = Zeroizing::new(aead.open_vec(&nonce, aad.as_bytes(), &wrapped)?);
    if plain.len() != 48 {
        return Err(VaultError::InvalidFormat("unexpected unwrapped payload size"));
    }
    let mut vault_key = Zeroizing::new([0u8; 32]);
    vault_key.copy_from_slice(&plain[0..32]);
    let mut vault_id = [0u8; 16];
    vault_id.copy_from_slice(&plain[32..48]);
    Ok((vault_key, vault_id))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DuressMode {
    SoftDecoy,
    NuclearWipe,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DuressMarker {
    pub mode: DuressMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_vault_id: Option<String>,
}

pub fn encode_duress_marker(
    duress_vault_key: &[u8; 32],
    marker: &DuressMarker,
) -> Result<Vec<u8>, VaultError> {
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce)?;
    let aead = AeadKey::new(CipherId::Aes256Gcm, duress_vault_key)?;
    let json = Zeroizing::new(serde_json::to_vec(marker)?);
    let ct = aead.seal_vec(&nonce, b"vlt-duress-marker-v1", &json)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decode_duress_marker(
    duress_vault_key: &[u8; 32],
    blob: &[u8],
) -> Result<DuressMarker, VaultError> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(VaultError::InvalidFormat("duress marker too small"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&blob[0..NONCE_LEN]);
    let aead = AeadKey::new(CipherId::Aes256Gcm, duress_vault_key)?;
    let plain = Zeroizing::new(aead.open_vec(&nonce, b"vlt-duress-marker-v1", &blob[NONCE_LEN..])?);
    Ok(serde_json::from_slice(&plain)?)
}
