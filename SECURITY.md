# Security Policy & Threat Model

## 1. Threat Model

### What Velka Protects Against
- **Physical device seizure / forensic filesystem extraction (`adb pull`, backups):** All vault media, thumbnails, and indexes are encrypted inside `noBackupFilesDir/vaults/` (`allowBackup="false"`, `fullBackupContent="false"`) using the v1 Rust/JNI engine (`vault-core` / `VaultEngine`, `VLTV` format: AES-256-GCM or ChaCha20-Poly1305 + Argon2id + 12-word BIP-39 recovery). No plaintext media or metadata is written to disk.
- **Offline brute-force on stolen backups:** The local pattern-derived key is bound to a 32-byte `device_salt` wrapped by a non-exportable Android Keystore AES-256-GCM key (`vlt_device_kek` with StrongBox/TEE fallback and `setUnlockedDeviceRequired(true)` in `DeviceSaltManager`). Copying the vault folder off the phone does not allow offline pattern guessing.
- **Coerced unlock:** Multi-vault support and Duress Mode (`DuressManager`: **Decoy Vault** / `soft_decoy` and **Emergency Wipe** / `nuclear_wipe`) protect against forced pattern disclosure.
- **Network surveillance / silent telemetry:** Zero third-party analytics, crash reporters, or ad SDKs. The **Direct (Zero-GMS)** edition (internal `foss` flavor) declares no `INTERNET` or `ACCESS_NETWORK_STATE` permissions; in `core-sync`, `OptInNetworkGateInterceptor` enforces `0 B` transmitted until cloud sync is explicitly enabled and the host is allowlisted.
- **Chunk tampering / truncation / reordering:** Every chunk binds file/vault identifiers and chunk index into AEAD AAD; tampered or truncated chunks fail closed.

### What Velka Does Not Protect Against
- **Compromised OS / root / active malware with memory-dump privileges** while the vault is unlocked (keys and decoded media frames exist in RAM during active use).
- **Weak user patterns if the device secret is on the same unlocked device** (mitigated by Keystore hardware binding and Argon2id).
- **Loss of the recovery phrase** if the device is lost or Keystore is invalidated (there is no server-side password reset).

---

## 2. Network Inventory

| Flavor | Network Usage | Condition |
| --- | --- | --- |
| `foss` (Direct Zero-GMS APK) | `0 B` | Offline-only; `INTERNET` and `ACCESS_NETWORK_STATE` permissions are not declared. |
| `play` (Google Play) | `0 B` on fresh install | Declares `INTERNET` / `ACCESS_NETWORK_STATE` for Play Billing (`pro_lifetime`). Cloud sync modules (`:sync-gdrive`) exist in the private Android repo but are not user-facing; only local SAF backup is exposed. |

In `:core-sync`, all `OkHttpClient` traffic passes through `OptInNetworkGateInterceptor`, which throws `NetworkDisabledException` if cloud sync is disabled or the host is not allowlisted.

---

## 3. Security Invariants
- Zero plaintext media files written to `cacheDir`, `filesDir`, `ExternalStorage`, or temp files during import or playback.
- Zero persistence of unlock or duress patterns on disk.
- `FLAG_SECURE` and `setRecentsScreenshotEnabled(false)` applied in `MainActivity` for non-debug builds.
- In-process Media3 `DataSource` only (`NativeVaultDataSource` backed by `VaultVideoSession`) — never an HTTP loopback server on `127.0.0.1`.
- Session key zeroization on vault lock / timeout (`VaultSessionV1.zero()` in Kotlin; `zeroize()` + `madvise(MADV_DONTNEED)` in `rust/vault-core/src/video_session.rs` for `VaultVideoSession`).

---

## 4. Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report security issues privately to the maintainers via GitHub Security Advisories (or the contact address listed in the repository profile) with:
- Affected version / commit hash and build flavor (`play` or `foss`)
- Reproduction steps or proof of concept
- Impact assessment
