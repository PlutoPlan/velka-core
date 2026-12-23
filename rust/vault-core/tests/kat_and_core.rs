use std::collections::BTreeMap;
use std::io::Cursor;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use vault_core::aead::{CipherId, TAG_LEN};
use vault_core::error::VaultError;
use vault_core::index::{AlbumEntry, ItemEntry, VaultIndex, decode_index, encode_index_with_nonce};
use vault_core::kdf::{
    KdfParams, canonicalize_pattern, compute_duress_id, compute_vault_id, derive_vault_key,
    generate_recovery_phrase,
};
use vault_core::license::verify_license_key_with_pubkey;
use vault_core::mp4_faststart::{FaststartOutcome, faststart};
use vault_core::recovery::{
    DuressMarker, DuressMode, create_recovery_envelope, decode_duress_marker,
    encode_duress_marker, unwrap_recovery_envelope,
};
use vault_core::video_session::{SlabTier, VaultVideoSession};
use vault_core::vlte::{
    DEFAULT_CHUNK_SIZE, VLFE_HEADER_SIZE, VlfeHeader, decrypt_bytes, encrypt_bytes,
};
use vault_core::vlts::{VltsManifest, decode_vlts, encode_vlts};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct KatVector {
    version: u32,
    pattern_nodes: Vec<u8>,
    device_salt_hex: String,
    vault_key_hex: String,
    vault_id_hex: String,
    duress_id_hex: String,
    master_key_hex: String,
    hkdf_salt_hex: String,
    file_id_hex: String,
    plaintext_hex: String,
    vlte_aes_gcm_hex: String,
    vlte_chacha20_hex: String,
}

#[test]
fn pattern_and_kdf_rules() {
    assert!(matches!(
        canonicalize_pattern(&[0, 1, 2, 3, 4]),
        Err(VaultError::InvalidPattern(_))
    ));
    assert!(matches!(
        canonicalize_pattern(&[0, 1, 2, 3, 4, 25]),
        Err(VaultError::InvalidPattern(_))
    ));
    let pat = canonicalize_pattern(&[0, 1, 6, 11, 16, 21]).unwrap();
    assert_eq!(pat.as_slice(), b"vlt-pattern-v1:0-1-6-11-16-21");

    let salt = [0x11u8; 32];
    let k1 = derive_vault_key(&pat, &salt, KdfParams::TIER_2).unwrap();
    let k2 = derive_vault_key(&pat, &salt, KdfParams::TIER_2).unwrap();
    assert_eq!(*k1, *k2);
    assert_ne!(compute_vault_id(&k1), compute_duress_id(&k1));
}

#[test]
fn vlte_roundtrip_cross_cipher_and_tamper_cases() {
    let master_key = [0x42u8; 32];
    let hkdf_salt = [0x24u8; 32];
    let file_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

    // 1. 0-byte edge case
    for cipher in [CipherId::Aes256Gcm, CipherId::ChaCha20Poly1305] {
        let hdr = VlfeHeader {
            version: 1,
            cipher_id: cipher,
            plaintext_size: 0,
            chunk_size: DEFAULT_CHUNK_SIZE,
            flags: 0,
            hkdf_salt,
            file_id,
        };
        let ct = encrypt_bytes(&master_key, &hdr, &[]).unwrap();
        let (dec_hdr, dec_pt) = decrypt_bytes(&master_key, &ct).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert!(dec_pt.is_empty());
    }

    // 2. Multi-chunk (chunk_size = 64 KiB, payload = 150 KiB -> 3 chunks)
    let pt: Vec<u8> = (0..150 * 1024).map(|i| (i % 251) as u8).collect();
    for cipher in [CipherId::Aes256Gcm, CipherId::ChaCha20Poly1305] {
        let hdr = VlfeHeader {
            version: 1,
            cipher_id: cipher,
            plaintext_size: pt.len() as u64,
            chunk_size: 65_536,
            flags: 1,
            hkdf_salt,
            file_id,
        };
        let ct = encrypt_bytes(&master_key, &hdr, &pt).unwrap();
        let (_, dec) = decrypt_bytes(&master_key, &ct).unwrap();
        assert_eq!(dec, pt);

        // Tampered tag -> AuthFailed
        let mut tampered_tag = ct.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0xFF;
        assert!(matches!(
            decrypt_bytes(&master_key, &tampered_tag),
            Err(VaultError::AuthFailed)
        ));

        // Reordered chunk (swap chunk 0 and chunk 1) -> AuthFailed
        let stride = 65_536 + TAG_LEN;
        let mut reordered = ct.clone();
        let (c0, rest) = reordered[VLFE_HEADER_SIZE..].split_at_mut(stride);
        c0.swap_with_slice(&mut rest[..stride]);
        assert!(matches!(
            decrypt_bytes(&master_key, &reordered),
            Err(VaultError::AuthFailed)
        ));

        // Truncated final chunk -> InvalidFormat
        let truncated = ct[..ct.len() - 5].to_vec();
        assert!(matches!(
            decrypt_bytes(&master_key, &truncated),
            Err(VaultError::InvalidFormat(_))
        ));
    }
}

#[test]
fn index_and_recovery_and_duress() {
    let entropy = [0x99u8; 16];
    let phrase = generate_recovery_phrase(&entropy).unwrap();
    let vault_key = [0x77u8; 32];
    let vault_id = compute_vault_id(&vault_key);
    let salt = [0x33u8; 32];
    let nonce = [0x55u8; 12];

    let env = create_recovery_envelope(
        &phrase,
        &vault_key,
        &vault_id,
        &salt,
        &nonce,
        KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();

    // Normalized input (mixed case + extra spaces) must unwrap cleanly
    let messy_phrase = format!("  {}  ", phrase.to_uppercase().replace(' ', "   "));
    let (unwrapped_vk, unwrapped_vid) = unwrap_recovery_envelope(&messy_phrase, &env).unwrap();
    assert_eq!(*unwrapped_vk, vault_key);
    assert_eq!(unwrapped_vid, vault_id);

    let mut bad_salt_env = env.clone();
    bad_salt_env.salt_b64 = B64.encode([0u8; 16]);
    assert!(matches!(
        unwrap_recovery_envelope(&phrase, &bad_salt_env),
        Err(VaultError::InvalidFormat(_))
    ));

    // Index encode + decode + rename rollback rejection
    let mut albums = BTreeMap::new();
    albums.insert(
        "alb_01".into(),
        AlbumEntry {
            name: "Documents".into(),
            updated_at_ms: 1797490000000,
        },
    );
    let mut items = BTreeMap::new();
    items.insert(
        "itm_1".into(),
        ItemEntry {
            blob: "abc.vlte".into(),
            thumb_blob: Some("abc_th.vlte".into()),
            sprite_blob: None,
            orig_name: "test.jpg".into(),
            mime_type: "image/jpeg".into(),
            size_bytes: 1234,
            duration_ms: 0,
            width: 100,
            height: 100,
            partial_hash: "deadbeef".into(),
            album_ids: vec!["alb_01".into()],
            created_at_ms: 1797495000000,
            updated_at_ms: 1797495000000,
            deleted_at_ms: None,
        },
    );
    let mut trash = BTreeMap::new();
    trash.insert(
        "itm_trash".into(),
        ItemEntry {
            blob: "old.vlte".into(),
            thumb_blob: None,
            sprite_blob: None,
            orig_name: "deleted.png".into(),
            mime_type: "image/png".into(),
            size_bytes: 512,
            duration_ms: 0,
            width: 50,
            height: 50,
            partial_hash: "".into(),
            album_ids: vec![],
            created_at_ms: 1797490000000,
            updated_at_ms: 1797490000000,
            deleted_at_ms: Some(1797499000000),
        },
    );
    let idx = VaultIndex {
        schema_version: 1,
        vault_id: hex::encode(vault_id),
        master_key_b64: B64.encode([0x12u8; 32]),
        revision: 1,
        device_id: "dev1".into(),
        updated_at_ms: 1797500000000,
        albums,
        items,
        trash,
        tombstones: BTreeMap::new(),
    };
    let fname = "index_rev_000001_dev1.enc";
    let blob = encode_index_with_nonce(
        &vault_key,
        &vault_id,
        fname,
        &idx,
        CipherId::Aes256Gcm,
        &[0x09u8; 12],
    )
    .unwrap();
    let decoded = decode_index(&vault_key, &vault_id, fname, &blob).unwrap();
    assert_eq!(decoded, idx);
    assert!(matches!(
        decode_index(&vault_key, &vault_id, "index_rev_000099_dev1.enc", &blob),
        Err(VaultError::AuthFailed)
    ));

    // Duress marker roundtrip
    let marker = DuressMarker {
        mode: DuressMode::NuclearWipe,
        decoy_vault_id: Some("00112233".into()),
    };
    let m_blob = encode_duress_marker(&vault_key, &marker).unwrap();
    let m_dec = decode_duress_marker(&vault_key, &m_blob).unwrap();
    assert_eq!(m_dec, marker);
}

#[test]
fn vlts_and_ed25519_license() {
    let manifest = VltsManifest {
        orig_name: "secret.txt".into(),
        mime_type: "text/plain".into(),
        size_bytes: 11,
    };
    let blob = encode_vlts(
        "correct-horse-battery",
        &[0x88u8; 32],
        CipherId::ChaCha20Poly1305,
        KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        },
        &manifest,
        b"hello world",
    )
    .unwrap();
    let (dec_m, dec_raw) = decode_vlts("correct-horse-battery", &blob).unwrap();
    assert_eq!(dec_m, manifest);
    assert_eq!(dec_raw, b"hello world");
    assert!(matches!(
        decode_vlts("wrong-passphrase", &blob),
        Err(VaultError::AuthFailed)
    ));

    // A manifest whose declared size mismatches the payload must be rejected.
    let mut bad_manifest = manifest.clone();
    bad_manifest.size_bytes = 12;
    assert!(matches!(
        encode_vlts(
            "correct-horse-battery",
            &[0x88u8; 32],
            CipherId::ChaCha20Poly1305,
            KdfParams {
                m_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
            &bad_manifest,
            b"hello world",
        ),
        Err(VaultError::InvalidFormat(_))
    ));

    // Ed25519 license
    let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let payload = b"pro_lifetime:user@example.com";
    let sig = signing_key.sign(payload);
    let key_str = format!(
        "VLT1-{}-{}",
        BASE32_NOPAD.encode(payload),
        BASE32_NOPAD.encode(&sig.to_bytes())
    );
    let out = verify_license_key_with_pubkey(&key_str, verifying_key.as_bytes()).unwrap();
    assert_eq!(out, payload);
    assert!(matches!(
        verify_license_key_with_pubkey(&key_str.replace('A', "B"), verifying_key.as_bytes()),
        Err(VaultError::InvalidLicense)
    ));
}

#[test]
fn mp4_faststart_relocates_moov_and_shifts_stco() {
    fn mk_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    let ftyp = mk_box(b"ftyp", b"isom\x00\x00\x02\x00isom");
    let mdat = mk_box(b"mdat", &[0xAAu8; 64]);

    // stco: version/flags(4B=0) + count(4B=1) + offset(4B = ftyp.len() + 8)
    let orig_sample_offset = (ftyp.len() + 8) as u32;
    let mut stco_body = Vec::new();
    stco_body.extend_from_slice(&[0u8; 4]);
    stco_body.extend_from_slice(&1u32.to_be_bytes());
    stco_body.extend_from_slice(&orig_sample_offset.to_be_bytes());
    let stco = mk_box(b"stco", &stco_body);
    let stbl = mk_box(b"stbl", &stco);
    let minf = mk_box(b"minf", &stbl);
    let mdia = mk_box(b"mdia", &minf);
    let trak = mk_box(b"trak", &mdia);
    let moov = mk_box(b"moov", &trak);

    let mut input = Vec::new();
    input.extend_from_slice(&ftyp);
    input.extend_from_slice(&mdat);
    input.extend_from_slice(&moov);

    let mut output = Vec::new();
    let outcome = faststart(&mut Cursor::new(&input), &mut output).unwrap();
    assert_eq!(outcome, FaststartOutcome::Relocated);
    assert_eq!(&output[ftyp.len() + 4..ftyp.len() + 8], b"moov");

    // Verify stco offset shifted by +moov.len()
    let expected_offset = orig_sample_offset + moov.len() as u32;
    let shifted_pos = output.len() - mdat.len() - 4;
    let actual_offset = u32::from_be_bytes(output[shifted_pos..shifted_pos + 4].try_into().unwrap());
    assert_eq!(actual_offset, expected_offset);
}

#[test]
fn video_session_slab_pool_reads_and_seeks() {
    let dir = std::env::temp_dir().join("velka_test_video_session");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("sample.vlte");

    let master_key = [0xABu8; 32];
    let pt: Vec<u8> = (0..200_000).map(|i| (i % 199) as u8).collect();
    let hdr = VlfeHeader {
        version: 1,
        cipher_id: CipherId::Aes256Gcm,
        plaintext_size: pt.len() as u64,
        chunk_size: 65_536,
        flags: 1,
        hkdf_salt: [0xCDu8; 32],
        file_id: [0x11u8; 8],
    };
    let ct = encrypt_bytes(&master_key, &hdr, &pt).unwrap();
    std::fs::write(&path, &ct).unwrap();

    let session = VaultVideoSession::open(&path, &master_key, SlabTier::Tier3LowRam).unwrap();
    assert_eq!(session.plaintext_size(), pt.len() as u64);

    // Chunk 0 is pinned -> should hit slab cache directly
    let mut buf = vec![0u8; 4096];
    let n = session.read_at(0, &mut buf).unwrap();
    assert_eq!(n, 4096);
    assert_eq!(&buf[..], &pt[..4096]);

    // Seek to chunk 2 + cross-boundary read
    session.set_scrubbing(true);
    let mut seek_buf = vec![0u8; 8192];
    let n2 = session.read_at(130_000, &mut seek_buf).unwrap();
    assert_eq!(n2, 8192);
    assert_eq!(&seek_buf[..], &pt[130_000..138_192]);

    let (hits, _misses) = session.stats();
    assert!(hits >= 1);
    drop(session);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kat_v1_deterministic_vectors() {
    let nodes = vec![0u8, 1, 6, 11, 16, 21];
    let pat = canonicalize_pattern(&nodes).unwrap();
    let device_salt = [0x10u8; 32];
    let vault_key = derive_vault_key(
        &pat,
        &device_salt,
        KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let vault_id = compute_vault_id(&vault_key);
    let duress_id = compute_duress_id(&vault_key);

    let master_key = [0x22u8; 32];
    let hkdf_salt = [0x33u8; 32];
    let file_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let pt = b"Velka deterministic KAT payload v1";

    let hdr_aes = VlfeHeader {
        version: 1,
        cipher_id: CipherId::Aes256Gcm,
        plaintext_size: pt.len() as u64,
        chunk_size: DEFAULT_CHUNK_SIZE,
        flags: 0,
        hkdf_salt,
        file_id,
    };
    let ct_aes = encrypt_bytes(&master_key, &hdr_aes, pt).unwrap();

    let hdr_cha = VlfeHeader {
        cipher_id: CipherId::ChaCha20Poly1305,
        ..hdr_aes.clone()
    };
    let ct_cha = encrypt_bytes(&master_key, &hdr_cha, pt).unwrap();

    let kat = KatVector {
        version: 1,
        pattern_nodes: nodes,
        device_salt_hex: hex::encode(device_salt),
        vault_key_hex: hex::encode(*vault_key),
        vault_id_hex: hex::encode(vault_id),
        duress_id_hex: hex::encode(duress_id),
        master_key_hex: hex::encode(master_key),
        hkdf_salt_hex: hex::encode(hkdf_salt),
        file_id_hex: hex::encode(file_id),
        plaintext_hex: hex::encode(pt),
        vlte_aes_gcm_hex: hex::encode(&ct_aes),
        vlte_chacha20_hex: hex::encode(&ct_cha),
    };

    let kat_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/test-vectors/kat_v1.json");
    let stored = std::fs::read_to_string(&kat_path)
        .unwrap_or_else(|e| panic!("failed to read checked-in KAT {}: {e}", kat_path.display()));
    let expected: KatVector =
        serde_json::from_str(&stored).expect("checked-in kat_v1.json must be valid JSON");
    assert_eq!(
        kat, expected,
        "checked-in docs/test-vectors/kat_v1.json no longer matches the implementation"
    );

    // Verify SHA-256 of decrypted KAT outputs match plaintext
    let (_, d1) = decrypt_bytes(&master_key, &hex::decode(&kat.vlte_aes_gcm_hex).unwrap()).unwrap();
    let (_, d2) = decrypt_bytes(&master_key, &hex::decode(&kat.vlte_chacha20_hex).unwrap()).unwrap();
    assert_eq!(Sha256::digest(&d1), Sha256::digest(pt));
    assert_eq!(Sha256::digest(&d2), Sha256::digest(pt));
}

#[test]
fn mp4_faststart_rejects_overflow_and_deep_nesting() {
    // 64-bit box declaring u64::MAX must fail cleanly without wrapping
    let mut bad_size = Vec::new();
    bad_size.extend_from_slice(&1u32.to_be_bytes());
    bad_size.extend_from_slice(b"ftyp");
    bad_size.extend_from_slice(&u64::MAX.to_be_bytes());
    let mut out = Vec::new();
    assert!(faststart(&mut std::io::Cursor::new(&bad_size), &mut out).is_err());

    // Deeply nested trak boxes inside moov after mdat must fail cleanly (depth cap)
    let mut nested = Vec::new();
    for _ in 0..40 {
        let prev = nested.clone();
        nested.clear();
        nested.extend_from_slice(&((8 + prev.len()) as u32).to_be_bytes());
        nested.extend_from_slice(b"trak");
        nested.extend_from_slice(&prev);
    }
    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"ftyp");
    mp4.extend_from_slice(&[0u8; 8]);
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"mdat");
    mp4.extend_from_slice(&[0u8; 8]);
    mp4.extend_from_slice(&((8 + nested.len()) as u32).to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&nested);

    out.clear();
    assert!(faststart(&mut std::io::Cursor::new(&mp4), &mut out).is_err());
}
