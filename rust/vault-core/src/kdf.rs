use argon2::{Config, ThreadMode, Variant, Version};
use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Tier 1 (>= 4 GB RAM): m=64 MiB, t=3, p=4
    pub const TIER_1: Self = Self {
        m_kib: 65_536,
        t_cost: 3,
        p_cost: 4,
    };

    /// Tier 2 (< 4 GB RAM): m=32 MiB, t=4, p=2
    pub const TIER_2: Self = Self {
        m_kib: 32_768,
        t_cost: 4,
        p_cost: 2,
    };
}

/// Canonicalizes a 5x5 pattern (nodes 0..24, >= 6 unique nodes) into
/// `"vlt-pattern-v1:<n0>-<n1>-..."`.
pub fn canonicalize_pattern(nodes: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut seen = [false; 25];
    let mut unique_count = 0usize;
    for &n in nodes {
        if n >= 25 {
            return Err(VaultError::InvalidPattern("node index out of range (0..24)"));
        }
        if !seen[n as usize] {
            seen[n as usize] = true;
            unique_count += 1;
        }
    }
    if unique_count < 6 {
        return Err(VaultError::InvalidPattern("at least 6 unique nodes required"));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(15 + nodes.len() * 3));
    out.extend_from_slice(b"vlt-pattern-v1:");
    for (i, &n) in nodes.iter().enumerate() {
        if i > 0 {
            out.push(b'-');
        }
        if n >= 10 {
            out.push(b'0' + (n / 10));
        }
        out.push(b'0' + (n % 10));
    }
    Ok(out)
}

/// Argon2id v0x13 key derivation returning a 32-byte key.
///
/// Uses up to `min(params.p_cost, available_parallelism)` threads when supported
/// by the device, falling back to sequential execution on single-core devices or
/// single-lane parameters. Output is identical across thread modes.
pub fn argon2id_derive(
    secret: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if params.p_cost < 1 || params.t_cost < 1 || params.m_kib < 8 * params.p_cost {
        return Err(VaultError::Kdf("invalid Argon2id parameters"));
    }
    let available = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let thread_mode = if params.p_cost > 1 && available > 1 {
        ThreadMode::from_threads(params.p_cost.min(available))
    } else {
        ThreadMode::Sequential
    };
    let config = Config {
        variant: Variant::Argon2id,
        version: Version::Version13,
        mem_cost: params.m_kib,
        time_cost: params.t_cost,
        lanes: params.p_cost,
        thread_mode,
        secret: &[],
        ad: &[],
        hash_length: 32,
    };
    let raw = Zeroizing::new(
        argon2::hash_raw(secret, salt, &config)
            .map_err(|_| VaultError::Kdf("Argon2id hashing failed"))?,
    );
    if raw.len() != 32 {
        return Err(VaultError::Kdf("Argon2id returned unexpected length"));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn derive_vault_key(
    pattern_bytes: &[u8],
    device_salt: &[u8; 32],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    argon2id_derive(pattern_bytes, device_salt, params)
}

/// `vault_id = SHA-256("vlt-id-v1" || vault_key)[0..16]`
pub fn compute_vault_id(vault_key: &[u8; 32]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"vlt-id-v1");
    hasher.update(vault_key);
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

pub fn vault_id_hex(vault_key: &[u8; 32]) -> String {
    hex::encode(compute_vault_id(vault_key))
}

/// `duress_id = SHA-256("vlt-duress-v1" || vault_key)[0..16]`
pub fn compute_duress_id(vault_key: &[u8; 32]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"vlt-duress-v1");
    hasher.update(vault_key);
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

pub fn duress_id_hex(vault_key: &[u8; 32]) -> String {
    hex::encode(compute_duress_id(vault_key))
}

/// HKDF-SHA256 deriving a 32-byte subkey.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| VaultError::Kdf("HKDF expand failed"))?;
    Ok(okm)
}

/// Normalizes a BIP-39 phrase via NFKD, lowercase, and single-space collapsing.
pub fn normalize_recovery_phrase(phrase: &str) -> Zeroizing<String> {
    let nfkd: String = phrase.nfkd().collect();
    let normalized = nfkd
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    Zeroizing::new(normalized)
}

/// Generates a 12-word English BIP-39 phrase from 16 bytes (128 bits) of entropy.
pub fn generate_recovery_phrase(entropy: &[u8; 16]) -> Result<Zeroizing<String>, VaultError> {
    let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy)
        .map_err(|_| VaultError::InvalidRecoveryPhrase("entropy conversion failed"))?;
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Validates a 12-word English BIP-39 phrase (normalizing first) and returns
/// the canonical normalized phrase.
pub fn validate_recovery_phrase(phrase: &str) -> Result<Zeroizing<String>, VaultError> {
    let norm = normalize_recovery_phrase(phrase);
    let mnemonic = Mnemonic::parse_in(Language::English, norm.as_str())
        .map_err(|_| VaultError::InvalidRecoveryPhrase("invalid BIP-39 mnemonic or checksum"))?;
    if mnemonic.word_count() != 12 {
        return Err(VaultError::InvalidRecoveryPhrase("expected 12 words"));
    }
    Ok(norm)
}
