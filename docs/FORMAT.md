# Velka Format Specification (v1)

> **Status:** Active v1 Specification (`VLTV` / `.vlte` / `.vlts` / `index_rev_*.enc` / `recovery.env` / `vault_meta.enc`).
>
> **Recent v1 extensions:** `index_rev_*.enc` supports an optional `"trash"` object for 30-day Encrypted Trash (soft-deleted items carrying `deleted_at_ms` before moving to `"tombstones"`). Each vault directory may also contain an encrypted `vault_meta.enc` storing optional `name` and `last_backup_ms`.

All multi-byte integers are **little-endian** (`u16`, `u32`, `u64`). `||` denotes byte concatenation.

---

## 1. Key Hierarchy & Derivation

```text
[User 5x5 Pattern] + [Device Salt (32B, Keystore-wrapped)]
        │
        ▼  Argon2id (Tier 1: m=64 MiB, t=3, p=4 | Tier 2: m=32 MiB, t=4, p=2)
   [vault_key (32B)] ──────► vault_id  = Hex(SHA-256("vlt-id-v1" || vault_key)[0..16])
        │                    duress_id = Hex(SHA-256("vlt-duress-v1" || vault_key)[0..16])
        │
        ├──► Decrypts `vaults/<vault_id>/index_rev_XXXXXX_<devId>.enc`
        │         └── Contains `master_key (32B)` + catalog + albums + tombstones
        │                 │
        │                 ▼  HKDF-SHA256(ikm=master_key, salt=header.hkdf_salt, info=...)
        │           [file_key (32B)] ──► Decrypts 256 KiB / 64 KiB AEAD chunks in `.vlte`
        │
[12-Word BIP-39 Phrase] + [recovery_salt (32B) in recovery.env]
        │
        ▼  Argon2id (m=64 MiB, t=3, p=4)
  [recovery_key (32B)] ──► Unwraps `vault_key (32B)` from `recovery.env`
```

### 1.1 5x5 Pattern Serialization
- Grid nodes are indexed `0..24` in row-major order.
- Minimum **6 unique nodes** required during vault creation.
- Canonical input bytes: UTF-8 string `"vlt-pattern-v1:" + nodes.joinToString("-")` (e.g., `"vlt-pattern-v1:0-1-6-11-16-21"`).
- Held in a mutable `ByteArray` in Kotlin, passed via JNI `GetByteArrayRegion`, and zeroed immediately after KDF.

### 1.2 Device Salt & Keystore KEK
- On first launch:
  - Generate 32 random bytes (`device_salt`).
  - Determine Argon2id tier:
    - **Tier 1** (`>= 4 GB RAM`): `m = 65536 KiB`, `t = 3`, `p = 4`
    - **Tier 2** (`< 4 GB RAM`): `m = 32768 KiB`, `t = 4`, `p = 2`
  - Generate non-exportable AES-256-GCM key `vlt_device_kek` in `AndroidKeyStore`:
    - `.setUnlockedDeviceRequired(true)` (API 28+)
    - `.setIsStrongBoxBacked(true)` with fallback to TEE if `StrongBoxUnavailableException` is thrown.
  - Encrypt `device_salt` with `vlt_device_kek` → `noBackupFilesDir/device_salt.enc`.
  - Write KDF parameters → `noBackupFilesDir/device_meta.json`:
    ```json
    { "kdf_m_kib": 65536, "kdf_t": 3, "kdf_p": 4 }
    ```

### 1.3 Duress Marker (`duress/<duress_id>.marker`)
- Duress pattern is **never** persisted on disk.
- Derive `duress_vault_key` on the fly and compute `duress_id = Hex(SHA-256("vlt-duress-v1" || duress_vault_key)[0..16])`.
- Encrypt JSON payload with `duress_vault_key` (AEAD, random 12-byte nonce) to `noBackupFilesDir/duress/<duress_id>.marker`:
  ```json
  { "mode": "soft_decoy", "decoy_vault_id": "<optional>" }
  ```
  (`mode` is `"soft_decoy"` or `"nuclear_wipe"`).

### 1.4 12-Word Recovery Envelope (`vaults/<vault_id>/recovery.env`)
- Generate 128 bits of CSPRNG entropy → 12 English BIP-39 words.
- Normalize user input: NFKD, lowercase, single-space collapsed before KDF.
- Envelope JSON:
  ```json
  {
    "version": 1,
    "kdf": "argon2id",
    "m_kib": 65536,
    "t_cost": 3,
    "p_cost": 4,
    "salt_b64": "<32-byte random salt>",
    "nonce_b64": "<12-byte random nonce>",
    "cipher": "aes-256-gcm",
    "wrapped_vault_key_b64": "<AEAD(recovery_key, vault_key || vault_id_bytes)>"
  }
  ```
- **AAD** for `wrapped_vault_key`: UTF-8 `"vlt-recovery-v1|" + m_kib + "|" + t_cost + "|" + p_cost + "|" + salt_b64`.

---

## 2. Chunked AEAD Media File Format (`.vlte`)

Every encrypted photo, video, thumbnail (`_th.vlte`), sprite sheet (`_sp.vlte`), and document uses this layout.

### 2.1 Fixed 64-Byte Header (`VlfeHeader`, packed, little-endian)

| Offset | Size | Type | Field | Description |
| --- | --- | --- | --- | --- |
| `0` | `4` | `u8[4]` | `magic` | ASCII `"VLTV"` (`0x56, 0x4C, 0x54, 0x56`) |
| `4` | `2` | `u16` | `version` | `1` |
| `6` | `2` | `u16` | `cipher_id` | `1` = AES-256-GCM, `2` = ChaCha20-Poly1305 (RFC 8439) |
| `8` | `8` | `u64` | `plaintext_size` | Original unencrypted byte length |
| `16` | `4` | `u32` | `chunk_size` | `262144` (256 KiB standard) or `65536` (64 KiB low-RAM) |
| `20` | `4` | `u32` | `flags` | Bit 0: MP4 faststart verified; Bit 1: thumbnail/sprite asset |
| `24` | `32` | `u8[32]` | `hkdf_salt` | Per-file CSPRNG salt |
| `56` | `8` | `u8[8]` | `file_id` | Unique 64-bit file identifier bound into every chunk's AAD |

### 2.2 Cipher Selection
- At file creation only, probe hardware capabilities (`aarch64` `aes` + `pmull`, or `x86_64` `aes` + `pclmulqdq`).
  - If supported: `cipher_id = 1` (AES-256-GCM).
  - Otherwise: `cipher_id = 2` (ChaCha20-Poly1305).
- All implementations must support decrypting both `cipher_id = 1` and `cipher_id = 2`.

### 2.3 Subkey, Nonce, AAD & Chunk Layout
- **Per-file key:**
  - `info = b"vlte-file-key-v1" || version (u16 LE) || cipher_id (u16 LE) || chunk_size (u32 LE) || file_id[0..8]`
  - `file_key = HKDF-SHA256(ikm = master_key, salt = hkdf_salt, info = info)` (32 bytes)
- **Chunk count:** `total_chunks = max(1, ceil(plaintext_size / chunk_size))` (handles 0-byte files with 1 empty final chunk).
- **Chunk Nonce (12 bytes):**
  - `nonce[0..8]` = `chunk_index` (`u64 LE`)
  - `nonce[8..12]` = `chunk_flags` (`u32 LE`) — `0x00000001` on final chunk (`chunk_index == total_chunks - 1`), `0x00000000` otherwise.
- **Chunk AAD (76 bytes):**
  - `aad = header_bytes[0..64] || chunk_index (u64 LE) || chunk_flags (u32 LE)`
- **On-disk chunk:** `[ciphertext_len bytes] || [16-byte AEAD tag]`
- **O(1) Seek Arithmetic:**
  - `chunk_index = byte_offset / chunk_size`
  - `offset_in_chunk = byte_offset % chunk_size`
  - `disk_stride = chunk_size + 16`
  - `disk_offset = 64 + chunk_index * disk_stride`

---

## 3. Immutable Encrypted Vault Index (`index_rev_XXXXXX_<devId>.enc`)

- **Binary envelope:** `[4B magic "VLTI"] || [2B version=1] || [2B cipher_id] || [12B random nonce] || [AEAD ciphertext + 16B tag]`
- **Key:** `index_key = HKDF-SHA256(ikm = vault_key, salt = vault_id_bytes, info = b"vlt-index-key-v1")`
- **AAD:** `magic || version || cipher_id || nonce || utf8(filename)` (prevents rollback/rename attacks).
- **Atomic writes:** Write to `.tmp`, `fsync(fd)`, `rename()` into place. Keep previous 2 local revisions as rollback safety.

### 3.1 Decrypted JSON Schema
```json
{
  "schema_version": 1,
  "vault_id": "a1b2c3d4e5f60718",
  "master_key_b64": "<32-byte CSPRNG key>",
  "revision": 42,
  "device_id": "d8f1a09c",
  "updated_at_ms": 1797500000000,
  "albums": {
    "alb_01": { "name": "Documents", "updated_at_ms": 1797490000000 }
  },
  "items": {
    "itm_9f3a": {
      "blob": "9f3ae12b.vlte",
      "thumb_blob": "9f3ae12b_th.vlte",
      "sprite_blob": "9f3ae12b_sp.vlte",
      "orig_name": "VID_20261217.mp4",
      "mime_type": "video/mp4",
      "size_bytes": 412876540,
      "duration_ms": 124500,
      "width": 3840,
      "height": 2160,
      "partial_hash": "sha256_first64k_last64k_size",
      "album_ids": ["alb_01"],
      "created_at_ms": 1797495000000,
      "updated_at_ms": 1797495000000
    }
  },
  "tombstones": {
    "itm_old1": { "deleted_at_ms": 1797499000000, "blobs": ["1122.vlte", "1122_th.vlte"] }
  }
}
```

---

## 4. Offline Encrypted Share Bundle (`.vlts`, Pro)

- **Header:** `magic = "VLTS"`, `version = 1`, `kdf_params` (Argon2id `m=65536, t=3, p=4`), `salt` (32B), `cipher_id`, `chunk_size = 262144`.
- **Payload:** `[4B manifest_json_len] || [manifest_json] || [raw_file_bytes]` encrypted with the same chunked AEAD engine using a one-time share passphrase.

---

## 5. Remote Backup Folder Layout

Identical across Google Drive (`drive.file`) and Local Folder (SAF):

```text
<AppName>Backups/
├── format.json
└── vaults/
    └── <vault_id>/
        ├── recovery.env
        ├── index_rev_000042_d8f1a09c.enc
        └── blobs/
            ├── 9f3ae12b.vlte
            ├── 9f3ae12b_th.vlte
            └── 9f3ae12b_sp.vlte
```
