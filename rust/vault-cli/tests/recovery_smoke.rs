//! Run the actual built desktop CLI against synthetic backup and share bundles.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};
use vault_core::{
    aead::CipherId,
    index::{ItemEntry, VaultIndex, encode_index},
    kdf::{KdfParams, generate_recovery_phrase},
    recovery::create_recovery_envelope,
    vlte::{DEFAULT_CHUNK_SIZE, VLFE_VERSION, VlfeHeader, encrypt_bytes},
    vlts::{VltsManifest, encode_vlts},
};
#[path = "support/zip_fixture.rs"]
mod zip_fixture;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("velka-release-smoke-{}-{now}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vault-cli"))
        .args(args)
        .output()
        .unwrap()
}
fn success(args: &[&Path]) {
    let output = run(args);
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn failure(args: &[&Path]) {
    assert!(!run(args).status.success(), "invalid input accepted");
}

#[test]
fn actual_release_cli_recovers_original_android_txt_and_rejects_tamper() {
    let tmp = Scratch::new();
    let root = &tmp.0;
    let id = [0x42u8; 16];
    let idhex = hex::encode(id);
    let vkey = [0x53u8; 32];
    let master = [0x64u8; 32];
    let vault = root.join(&idhex);
    fs::create_dir_all(vault.join("blobs")).unwrap();
    let phrase = generate_recovery_phrase(&[0x11; 16]).unwrap();
    let wrong = generate_recovery_phrase(&[0x12; 16]).unwrap();
    let phrase_path = root.join("velka-recovery-words.txt");
    let mut export = String::from(
        "VELKA RECOVERY WORDS\n\nThis file is not encrypted. Keep it private and off this phone,\nseparate from your encrypted backup. Verify your off-phone copy\nbefore deleting any copy left on this phone.\n\nYou need the encrypted backup and these 12 words, in order, to restore.\n\n",
    );
    for (i, word) in phrase.split_whitespace().enumerate() {
        export.push_str(&format!("{:02}  {word}\n", i + 1));
    }
    export.push_str(&format!("\nSingle-line phrase:\n{}\n", phrase.as_str()));
    fs::write(&phrase_path, export).unwrap();
    let plain_path = root.join("words-only.txt");
    fs::write(&plain_path, phrase.as_bytes()).unwrap();
    let wrong_path = root.join("wrong.txt");
    fs::write(&wrong_path, wrong.as_bytes()).unwrap();
    let params = KdfParams::TIER_1;
    let env =
        create_recovery_envelope(&phrase, &vkey, &id, &[0x75; 32], &[0x86; 12], params).unwrap();
    let env_json = serde_json::to_vec(&env).unwrap();
    fs::write(vault.join("recovery.env"), &env_json).unwrap();
    let files = [
        (
            "notes.txt",
            b"synthetic recovery fixture".to_vec(),
            CipherId::Aes256Gcm,
        ),
        (
            "large.bin",
            (0..700_001).map(|i| (i % 251) as u8).collect(),
            CipherId::ChaCha20Poly1305,
        ),
        ("empty.txt", Vec::new(), CipherId::Aes256Gcm),
    ];
    let mut items = BTreeMap::new();
    let mut blobs = Vec::new();
    for (i, (name, raw, cipher)) in files.iter().enumerate() {
        let blob = format!("{:016x}.vlte", i + 1);
        let h = VlfeHeader {
            version: VLFE_VERSION,
            cipher_id: *cipher,
            plaintext_size: raw.len() as u64,
            chunk_size: DEFAULT_CHUNK_SIZE,
            flags: 0,
            hkdf_salt: [i as u8 + 1; 32],
            file_id: (i as u64 + 1).to_le_bytes(),
        };
        let encrypted = encrypt_bytes(&master, &h, raw).unwrap();
        fs::write(vault.join("blobs").join(&blob), &encrypted).unwrap();
        blobs.push((
            format!("VelkaBackups/vaults/{idhex}/blobs/{blob}"),
            encrypted,
        ));
        items.insert(
            format!("{:016x}", i + 1),
            ItemEntry {
                blob,
                thumb_blob: None,
                sprite_blob: None,
                orig_name: (*name).into(),
                mime_type: "application/octet-stream".into(),
                size_bytes: raw.len() as u64,
                duration_ms: 0,
                width: 0,
                height: 0,
                partial_hash: String::new(),
                album_ids: Vec::new(),
                created_at_ms: 1,
                updated_at_ms: 1,
                deleted_at_ms: None,
            },
        );
    }
    let idx = VaultIndex {
        schema_version: 1,
        vault_id: idhex.clone(),
        master_key_b64: B64.encode(master),
        revision: 1,
        device_id: "synthetic-release-test".into(),
        updated_at_ms: 1,
        albums: BTreeMap::new(),
        items,
        trash: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    let idx_name = "index_rev_0001_abcdef.enc";
    let enc = encode_index(&vkey, &id, idx_name, &idx, CipherId::Aes256Gcm).unwrap();
    fs::write(vault.join(idx_name), &enc).unwrap();
    blobs.push((
        format!("VelkaBackups/vaults/{idhex}/recovery.env"),
        env_json,
    ));
    blobs.push((format!("VelkaBackups/vaults/{idhex}/{idx_name}"), enc));
    let entries: Vec<_> = blobs
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let archive = root.join("backup.vlk");
    fs::write(&archive, zip_fixture::build_stored_zip(&entries)).unwrap();
    for (source, words, output) in [
        (&archive, &phrase_path, root.join("archive-out")),
        (&vault, &plain_path, root.join("folder-out")),
    ] {
        success(&[Path::new("verify-vault"), source]);
        success(&[
            Path::new("recover"),
            source,
            &output,
            Path::new("--phrase-file"),
            words,
        ]);
        for (name, raw, _) in &files {
            assert_eq!(fs::read(output.join(name)).unwrap(), *raw);
        }
    }
    let bad_out = root.join("bad-out");
    failure(&[
        Path::new("recover"),
        &archive,
        &bad_out,
        Path::new("--phrase-file"),
        &wrong_path,
    ]);
    assert!(!bad_out.exists());
    // Tamper a later blob: earlier authenticated files may exist but no damaged plaintext.
    let bad_blob = vault.join("blobs").join("0000000000000002.vlte");
    let mut corrupt = fs::read(&bad_blob).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(bad_blob, corrupt).unwrap();
    let partial_out = root.join("partial-out");
    failure(&[
        Path::new("recover"),
        &vault,
        &partial_out,
        Path::new("--phrase-file"),
        &plain_path,
    ]);
    assert_eq!(fs::read(partial_out.join("notes.txt")).unwrap(), files[0].1);
    assert!(!partial_out.join("large.bin").exists());

    let passphrase = "synthetic share passphrase";
    let pass_path = root.join("share-secret.txt");
    fs::write(&pass_path, passphrase).unwrap();
    for (i, cipher) in [CipherId::Aes256Gcm, CipherId::ChaCha20Poly1305]
        .into_iter()
        .enumerate()
    {
        let raw = &files[1].1;
        let manifest = VltsManifest {
            orig_name: "shared.bin".into(),
            mime_type: "application/octet-stream".into(),
            size_bytes: raw.len() as u64,
        };
        let blob = encode_vlts(
            passphrase,
            &[i as u8 + 20; 32],
            cipher,
            params,
            &manifest,
            raw,
        )
        .unwrap();
        let path = root.join(format!("{i}.vlts"));
        fs::write(&path, blob).unwrap();
        let out = root.join(format!("share-{i}"));
        success(&[
            Path::new("share-decrypt"),
            &path,
            &out,
            Path::new("--passphrase-file"),
            &pass_path,
        ]);
        assert_eq!(fs::read(out.join("shared.bin")).unwrap(), *raw);
        let wrong_out = root.join(format!("wrong-share-{i}"));
        failure(&[
            Path::new("share-decrypt"),
            &path,
            &wrong_out,
            Path::new("--passphrase-file"),
            &wrong_path,
        ]);
        assert!(!wrong_out.exists());
    }
}
