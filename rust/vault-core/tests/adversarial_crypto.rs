use std::io::Cursor;
use std::sync::Arc;
use std::thread;

use vault_core::aead::CipherId;
use vault_core::error::VaultError;
use vault_core::mp4_faststart::{FaststartOutcome, faststart};
use vault_core::video_session::{SlabTier, VaultVideoSession};
use vault_core::vlte::{VlfeHeader, decrypt_bytes, encrypt_bytes};
use vault_core::vlts::{VltsManifest, decode_vlts, encode_vlts};
use vault_core::kdf::KdfParams;

#[test]
fn vlfe_header_every_byte_tamper_fails_closed() {
    let master_key = [0x11u8; 32];
    let pt = b"header tamper test payload across bytes";
    let hdr = VlfeHeader {
        version: 1,
        cipher_id: CipherId::Aes256Gcm,
        plaintext_size: pt.len() as u64,
        chunk_size: 65_536,
        flags: 0,
        hkdf_salt: [0x22u8; 32],
        file_id: [0x33u8; 8],
    };
    let ct = encrypt_bytes(&master_key, &hdr, pt).unwrap();

    for byte_idx in 0..64 {
        let mut tampered = ct.clone();
        tampered[byte_idx] ^= 0x01;
        assert!(
            decrypt_bytes(&master_key, &tampered).is_err(),
            "tampering header byte {byte_idx} unexpectedly succeeded"
        );
    }
}

#[test]
fn vlts_header_every_byte_tamper_fails_closed() {
    let manifest = VltsManifest {
        orig_name: "doc.pdf".into(),
        mime_type: "application/pdf".into(),
        size_bytes: 5,
    };
    let blob = encode_vlts(
        "passphrase",
        &[0x44u8; 32],
        CipherId::ChaCha20Poly1305,
        KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        },
        &manifest,
        b"12345",
    )
    .unwrap();

    for byte_idx in 0..56 {
        let mut tampered = blob.clone();
        tampered[byte_idx] ^= 0x01;
        assert!(
            decode_vlts("passphrase", &tampered).is_err(),
            "tampering vlts header byte {byte_idx} unexpectedly succeeded"
        );
    }
}

#[test]
fn chunk_boundary_sizes_and_cross_vault_graft_rejection() {
    let master_a = [0xAAu8; 32];
    let master_b = [0xBBu8; 32];
    let chunk_size = 65_536usize;

    for len in [chunk_size - 1, chunk_size, chunk_size + 1, 2 * chunk_size] {
        let pt: Vec<u8> = (0..len).map(|i| (i % 241) as u8).collect();
        for cipher in [CipherId::Aes256Gcm, CipherId::ChaCha20Poly1305] {
            let hdr = VlfeHeader {
                version: 1,
                cipher_id: cipher,
                plaintext_size: len as u64,
                chunk_size: chunk_size as u32,
                flags: 0,
                hkdf_salt: [0x55u8; 32],
                file_id: [0x66u8; 8],
            };
            let ct = encrypt_bytes(&master_a, &hdr, &pt).unwrap();
            let (_, dec) = decrypt_bytes(&master_a, &ct).unwrap();
            assert_eq!(dec, pt);

            // Cross-vault graft must fail authentication
            assert!(matches!(
                decrypt_bytes(&master_b, &ct),
                Err(VaultError::AuthFailed)
            ));
        }
    }
}

#[test]
fn mp4_faststart_co64_and_edge_cases() {
    fn mk_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    let ftyp = mk_box(b"ftyp", b"isom\x00\x00\x02\x00isom");
    let mdat = mk_box(b"mdat", &[0x11u8; 32]);

    let orig_off = (ftyp.len() + 8) as u64;
    let mut co64_body = Vec::new();
    co64_body.extend_from_slice(&[0u8; 4]);
    co64_body.extend_from_slice(&1u32.to_be_bytes());
    co64_body.extend_from_slice(&orig_off.to_be_bytes());
    let co64 = mk_box(b"co64", &co64_body);
    let stbl = mk_box(b"stbl", &co64);
    let minf = mk_box(b"minf", &stbl);
    let mdia = mk_box(b"mdia", &minf);
    let trak = mk_box(b"trak", &mdia);
    let moov = mk_box(b"moov", &trak);

    let mut input = Vec::new();
    input.extend_from_slice(&ftyp);
    input.extend_from_slice(&mdat);
    input.extend_from_slice(&moov);

    let mut out = Vec::new();
    assert_eq!(
        faststart(&mut Cursor::new(&input), &mut out).unwrap(),
        FaststartOutcome::Relocated
    );
    let shifted_pos = out.len() - mdat.len() - 8;
    let actual_off = u64::from_be_bytes(out[shifted_pos..shifted_pos + 8].try_into().unwrap());
    assert_eq!(actual_off, orig_off + moov.len() as u64);

    // Running faststart on the already-relocated output returns AlreadyFaststart
    let mut out2 = Vec::new();
    assert_eq!(
        faststart(&mut Cursor::new(&out), &mut out2).unwrap(),
        FaststartOutcome::AlreadyFaststart
    );

    // Non-MP4 payload
    let mut non_mp4 = Vec::new();
    assert_eq!(
        faststart(&mut Cursor::new(b"hi"), &mut non_mp4).unwrap(),
        FaststartOutcome::NotMp4
    );
}

#[test]
fn mp4_faststart_relocates_moov_before_mdat_even_if_ftyp_follows_mdat() {
    fn mk_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    let ftyp = mk_box(b"ftyp", b"isom\x00\x00\x02\x00isom");
    let mdat = mk_box(b"mdat", &[0x22u8; 32]);

    // mdat comes first; stco points to 8 bytes into the mdat box body.
    let orig_sample_offset = 8u32;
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
    input.extend_from_slice(&mdat);
    input.extend_from_slice(&ftyp);
    input.extend_from_slice(&moov);

    let mut output = Vec::new();
    assert_eq!(
        faststart(&mut Cursor::new(&input), &mut output).unwrap(),
        FaststartOutcome::Relocated
    );
    let moov_pos = output
        .windows(4)
        .position(|w| w == b"moov")
        .expect("relocated moov");
    let mdat_pos = output
        .windows(4)
        .position(|w| w == b"mdat")
        .expect("mdat");
    assert!(moov_pos < mdat_pos, "moov must be relocated before mdat");

    let stco_pos = output
        .windows(4)
        .position(|w| w == b"stco")
        .expect("stco");
    let shifted = u32::from_be_bytes(output[stco_pos + 12..stco_pos + 16].try_into().unwrap());
    assert_eq!(shifted, orig_sample_offset + moov.len() as u32);

    // Trailing non-box bytes must fail closed rather than being silently dropped.
    let mut with_trailing = input.clone();
    with_trailing.extend_from_slice(b"junk");
    let mut out2 = Vec::new();
    assert!(faststart(&mut Cursor::new(&with_trailing), &mut out2).is_err());

    // Truncated stco entry table must fail closed rather than leaving stale offsets.
    let mut bad_stco_body = Vec::new();
    bad_stco_body.extend_from_slice(&[0u8; 4]);
    bad_stco_body.extend_from_slice(&2u32.to_be_bytes());
    bad_stco_body.extend_from_slice(&orig_sample_offset.to_be_bytes());
    let bad_stco = mk_box(b"stco", &bad_stco_body);
    let bad_stbl = mk_box(b"stbl", &bad_stco);
    let bad_minf = mk_box(b"minf", &bad_stbl);
    let bad_mdia = mk_box(b"mdia", &bad_minf);
    let bad_trak = mk_box(b"trak", &bad_mdia);
    let bad_moov = mk_box(b"moov", &bad_trak);
    let mut bad_input = Vec::new();
    bad_input.extend_from_slice(&ftyp);
    bad_input.extend_from_slice(&mdat);
    bad_input.extend_from_slice(&bad_moov);
    let mut bad_out = Vec::new();
    assert!(faststart(&mut Cursor::new(&bad_input), &mut bad_out).is_err());
}

#[test]
fn video_session_concurrent_reads_and_tamper_rejection() {
    let dir = std::env::temp_dir().join("velka_adv_video_session");
    let _ = std::fs::create_dir_all(&dir);
    let good_path = dir.join("good.vlte");
    let bad_path = dir.join("bad.vlte");

    let master_key = [0xCDu8; 32];
    let pt: Vec<u8> = (0..250_000).map(|i| (i % 233) as u8).collect();
    let hdr = VlfeHeader {
        version: 1,
        cipher_id: CipherId::ChaCha20Poly1305,
        plaintext_size: pt.len() as u64,
        chunk_size: 65_536,
        flags: 1,
        hkdf_salt: [0xEFu8; 32],
        file_id: [0x77u8; 8],
    };
    let ct = encrypt_bytes(&master_key, &hdr, &pt).unwrap();
    std::fs::write(&good_path, &ct).unwrap();

    // Concurrent reads across 4 threads
    let session = Arc::new(VaultVideoSession::open(&good_path, &master_key, SlabTier::Tier2MidRam).unwrap());
    let pt_arc = Arc::new(pt);
    let mut handles = Vec::new();
    for t in 0..4usize {
        let s = Arc::clone(&session);
        let p = Arc::clone(&pt_arc);
        handles.push(thread::spawn(move || {
            for step in 0..10 {
                let off = ((t * 37_000 + step * 5_123) % (p.len() - 4096)) as u64;
                let mut buf = vec![0u8; 4096];
                let n = s.read_at(off, &mut buf).unwrap();
                assert_eq!(n, 4096);
                assert_eq!(&buf[..], &p[off as usize..off as usize + 4096]);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    drop(session);

    // Tamper chunk 2 (near offset 140_000) -> read_at must fail with AuthFailed
    let mut bad_ct = ct;
    bad_ct[64 + 2 * (65_536 + 16) + 100] ^= 0xFF;
    std::fs::write(&bad_path, &bad_ct).unwrap();
    let bad_session = VaultVideoSession::open(&bad_path, &master_key, SlabTier::Tier3LowRam).unwrap();
    let mut buf = vec![0u8; 1024];
    assert!(bad_session.read_at(135_000, &mut buf).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
