use std::io::{Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

use crate::aead::{AeadKey, CipherId, NONCE_LEN, TAG_LEN};
use crate::error::VaultError;
use crate::kdf::hkdf_sha256;

pub const VLFE_MAGIC: [u8; 4] = *b"VLTV";
pub const VLFE_VERSION: u16 = 1;
pub const VLFE_HEADER_SIZE: usize = 64;
pub const DEFAULT_CHUNK_SIZE: u32 = 262_144; // 256 KiB
pub const LOW_RAM_CHUNK_SIZE: u32 = 65_536; // 64 KiB
pub const FLAG_FASTSTART_VERIFIED: u32 = 1 << 0;
pub const FLAG_AUX_ASSET: u32 = 1 << 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlfeHeader {
    pub version: u16,
    pub cipher_id: CipherId,
    pub plaintext_size: u64,
    pub chunk_size: u32,
    pub flags: u32,
    pub hkdf_salt: [u8; 32],
    pub file_id: [u8; 8],
}

impl VlfeHeader {
    pub fn to_bytes(&self) -> [u8; VLFE_HEADER_SIZE] {
        let mut out = [0u8; VLFE_HEADER_SIZE];
        out[0..4].copy_from_slice(&VLFE_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.cipher_id.as_u16().to_le_bytes());
        out[8..16].copy_from_slice(&self.plaintext_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..56].copy_from_slice(&self.hkdf_salt);
        out[56..64].copy_from_slice(&self.file_id);
        out
    }

    pub fn from_bytes(bytes: &[u8; VLFE_HEADER_SIZE]) -> Result<Self, VaultError> {
        if bytes[0..4] != VLFE_MAGIC {
            return Err(VaultError::InvalidFormat("bad VLTV magic"));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != VLFE_VERSION {
            return Err(VaultError::Unsupported);
        }
        let cipher_id = CipherId::from_u16(u16::from_le_bytes([bytes[6], bytes[7]]))?;
        let plaintext_size = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let chunk_size = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
            return Err(VaultError::InvalidFormat("invalid chunk_size"));
        }
        let flags = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
        let mut hkdf_salt = [0u8; 32];
        hkdf_salt.copy_from_slice(&bytes[24..56]);
        let mut file_id = [0u8; 8];
        file_id.copy_from_slice(&bytes[56..64]);

        Ok(Self {
            version,
            cipher_id,
            plaintext_size,
            chunk_size,
            flags,
            hkdf_salt,
            file_id,
        })
    }

    pub fn total_chunks(&self) -> u64 {
        total_chunks(self.plaintext_size, self.chunk_size)
    }

    pub fn expected_disk_size(&self) -> Result<u64, VaultError> {
        let chunks = self.total_chunks();
        let tags = chunks
            .checked_mul(TAG_LEN as u64)
            .ok_or(VaultError::InvalidFormat("vlte size overflow"))?;
        (VLFE_HEADER_SIZE as u64)
            .checked_add(self.plaintext_size)
            .and_then(|v| v.checked_add(tags))
            .ok_or(VaultError::InvalidFormat("vlte size overflow"))
    }
}

pub fn total_chunks(plaintext_size: u64, chunk_size: u32) -> u64 {
    if plaintext_size == 0 {
        1
    } else {
        plaintext_size.div_ceil(chunk_size as u64)
    }
}

pub fn derive_file_key(
    master_key: &[u8; 32],
    header: &VlfeHeader,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut info = [0u8; 16 + 2 + 2 + 4 + 8];
    info[0..16].copy_from_slice(b"vlte-file-key-v1");
    info[16..18].copy_from_slice(&header.version.to_le_bytes());
    info[18..20].copy_from_slice(&header.cipher_id.as_u16().to_le_bytes());
    info[20..24].copy_from_slice(&header.chunk_size.to_le_bytes());
    info[24..32].copy_from_slice(&header.file_id);
    hkdf_sha256(master_key, &header.hkdf_salt, &info)
}

pub fn chunk_nonce(chunk_index: u64, is_final: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[0..8].copy_from_slice(&chunk_index.to_le_bytes());
    let flags: u32 = if is_final { 1 } else { 0 };
    nonce[8..12].copy_from_slice(&flags.to_le_bytes());
    nonce
}

pub fn chunk_aad(
    header_bytes: &[u8; VLFE_HEADER_SIZE],
    chunk_index: u64,
    is_final: bool,
) -> [u8; VLFE_HEADER_SIZE + 12] {
    let mut aad = [0u8; VLFE_HEADER_SIZE + 12];
    aad[0..VLFE_HEADER_SIZE].copy_from_slice(header_bytes);
    aad[VLFE_HEADER_SIZE..VLFE_HEADER_SIZE + 8].copy_from_slice(&chunk_index.to_le_bytes());
    let flags: u32 = if is_final { 1 } else { 0 };
    aad[VLFE_HEADER_SIZE + 8..VLFE_HEADER_SIZE + 12].copy_from_slice(&flags.to_le_bytes());
    aad
}

pub fn encrypt_bytes(
    master_key: &[u8; 32],
    header: &VlfeHeader,
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    if plaintext.len() as u64 != header.plaintext_size {
        return Err(VaultError::InvalidFormat("plaintext length mismatch"));
    }
    let mut out = Vec::with_capacity(header.expected_disk_size()? as usize);
    let mut cursor = std::io::Cursor::new(plaintext);
    encrypt_stream(master_key, header, &mut cursor, &mut out)?;
    Ok(out)
}

pub fn encrypt_stream<R: Read, W: Write>(
    master_key: &[u8; 32],
    header: &VlfeHeader,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), VaultError> {
    let header_bytes = header.to_bytes();
    writer.write_all(&header_bytes)?;

    let file_key = derive_file_key(master_key, header)?;
    let aead = AeadKey::new(header.cipher_id, &file_key)?;
    let chunks = header.total_chunks();
    let chunk_size = header.chunk_size as usize;
    let mut buf = Zeroizing::new(vec![0u8; chunk_size]);

    if header.plaintext_size == 0 {
        let nonce = chunk_nonce(0, true);
        let aad = chunk_aad(&header_bytes, 0, true);
        let ct = aead.seal_vec(&nonce, &aad, &[])?;
        writer.write_all(&ct)?;
        return Ok(());
    }

    let mut remaining = header.plaintext_size;
    for idx in 0..chunks {
        let to_read = (remaining.min(chunk_size as u64)) as usize;
        reader.read_exact(&mut buf[..to_read])?;
        remaining -= to_read as u64;
        let is_final = idx == chunks - 1;
        let nonce = chunk_nonce(idx, is_final);
        let aad = chunk_aad(&header_bytes, idx, is_final);
        let ct = aead.seal_vec(&nonce, &aad, &buf[..to_read])?;
        writer.write_all(&ct)?;
    }
    Ok(())
}

pub fn decrypt_bytes(master_key: &[u8; 32], ciphertext: &[u8]) -> Result<(VlfeHeader, Vec<u8>), VaultError> {
    let mut cursor = std::io::Cursor::new(ciphertext);
    let mut out = Vec::new();
    let header = decrypt_stream(master_key, &mut cursor, &mut out)?;
    Ok((header, out))
}

pub fn decrypt_stream<R: Read + Seek, W: Write>(
    master_key: &[u8; 32],
    reader: &mut R,
    writer: &mut W,
) -> Result<VlfeHeader, VaultError> {
    let total_len = reader.seek(SeekFrom::End(0))?;
    if total_len < (VLFE_HEADER_SIZE + TAG_LEN) as u64 {
        return Err(VaultError::InvalidFormat("file too small"));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut header_bytes = [0u8; VLFE_HEADER_SIZE];
    reader.read_exact(&mut header_bytes)?;
    let header = VlfeHeader::from_bytes(&header_bytes)?;

    if total_len != header.expected_disk_size()? {
        return Err(VaultError::InvalidFormat("unexpected .vlte file length"));
    }

    let file_key = derive_file_key(master_key, &header)?;
    let aead = AeadKey::new(header.cipher_id, &file_key)?;
    let chunks = header.total_chunks();
    let chunk_size = header.chunk_size as u64;

    if header.plaintext_size == 0 {
        let mut ct = vec![0u8; TAG_LEN];
        reader.read_exact(&mut ct)?;
        let nonce = chunk_nonce(0, true);
        let aad = chunk_aad(&header_bytes, 0, true);
        let plain = aead.open_vec(&nonce, &aad, &ct)?;
        writer.write_all(&plain)?;
        return Ok(header);
    }

    let mut remaining = header.plaintext_size;
    let mut ct_buf = Zeroizing::new(vec![0u8; chunk_size as usize + TAG_LEN]);
    for idx in 0..chunks {
        let plain_len = remaining.min(chunk_size) as usize;
        let ct_len = plain_len + TAG_LEN;
        reader.read_exact(&mut ct_buf[..ct_len])?;
        remaining -= plain_len as u64;

        let is_final = idx == chunks - 1;
        let nonce = chunk_nonce(idx, is_final);
        let aad = chunk_aad(&header_bytes, idx, is_final);
        let dec_len = aead.open_in_place_slice(&nonce, &aad, &mut ct_buf[..ct_len])?;
        if dec_len != plain_len {
            return Err(VaultError::AuthFailed);
        }
        writer.write_all(&ct_buf[..dec_len])?;
    }
    Ok(header)
}
