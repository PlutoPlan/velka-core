use std::io::Cursor;

use proptest::prelude::*;
use vault_core::aead::CipherId;
use vault_core::index::decode_index;
use vault_core::kdf::canonicalize_pattern;
use vault_core::mp4_faststart::faststart;
use vault_core::recovery::{RecoveryEnvelope, decode_duress_marker, unwrap_recovery_envelope};
use vault_core::vlte::{VlfeHeader, decrypt_bytes, encrypt_bytes};
use vault_core::vlts::decode_vlts;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn canonicalize_pattern_never_panics_and_enforces_invariants(nodes in prop::collection::vec(any::<u8>(), 0..40)) {
        let mut seen = [false; 25];
        let mut unique = 0usize;
        let mut out_of_range = false;
        for &n in &nodes {
            if n >= 25 {
                out_of_range = true;
            } else if !seen[n as usize] {
                seen[n as usize] = true;
                unique += 1;
            }
        }
        let res = canonicalize_pattern(&nodes);
        if out_of_range || unique < 6 {
            prop_assert!(res.is_err());
        } else {
            let bytes = res.unwrap();
            let s = std::str::from_utf8(bytes.as_slice()).unwrap();
            prop_assert!(s.starts_with("vlt-pattern-v1:"));
            let parsed: Vec<u8> = s["vlt-pattern-v1:".len()..]
                .split('-')
                .map(|p| p.parse::<u8>().unwrap())
                .collect();
            prop_assert_eq!(parsed, nodes);
        }
    }

    #[test]
    fn mp4_faststart_never_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        let mut out = Vec::new();
        let _ = faststart(&mut Cursor::new(&data), &mut out);
    }

    #[test]
    fn vlte_decrypt_never_panics_and_fails_closed(
        key in any::<[u8; 32]>(),
        data in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        prop_assert!(decrypt_bytes(&key, &data).is_err());
    }

    #[test]
    fn vlts_decode_never_panics_and_fails_closed(
        passphrase in ".*",
        data in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        prop_assert!(decode_vlts(&passphrase, &data).is_err());
    }

    #[test]
    fn index_decode_never_panics_and_fails_closed(
        key in any::<[u8; 32]>(),
        vault_id in any::<[u8; 16]>(),
        filename in "[a-zA-Z0-9._-]{0,40}",
        data in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        prop_assert!(decode_index(&key, &vault_id, &filename, &data).is_err());
    }

    #[test]
    fn recovery_and_duress_never_panic_on_arbitrary_inputs(
        key in any::<[u8; 32]>(),
        phrase in ".*",
        json in ".*",
        data in prop::collection::vec(any::<u8>(), 0..1024),
    ) {
        if let Ok(env) = serde_json::from_str::<RecoveryEnvelope>(&json) {
            prop_assert!(unwrap_recovery_envelope(&phrase, &env).is_err());
        }
        prop_assert!(decode_duress_marker(&key, &data).is_err());
    }

    #[test]
    fn vlte_roundtrip_arbitrary_sizes_and_single_byte_tamper(
        master_key in any::<[u8; 32]>(),
        hkdf_salt in any::<[u8; 32]>(),
        file_id in any::<[u8; 8]>(),
        cipher_idx in 0u8..2,
        chunk_exp in 10u32..14,
        pt in prop::collection::vec(any::<u8>(), 0..20000),
        flip_pos in any::<usize>(),
        flip_val in 1u8..=255,
    ) {
        let cipher_id = if cipher_idx == 0 {
            CipherId::Aes256Gcm
        } else {
            CipherId::ChaCha20Poly1305
        };
        let chunk_size = 1u32 << chunk_exp;
        let hdr = VlfeHeader {
            version: 1,
            cipher_id,
            plaintext_size: pt.len() as u64,
            chunk_size,
            flags: 0,
            hkdf_salt,
            file_id,
        };
        let mut ct = encrypt_bytes(&master_key, &hdr, &pt).unwrap();
        let (dec_hdr, dec_pt) = decrypt_bytes(&master_key, &ct).unwrap();
        prop_assert_eq!(dec_hdr, hdr);
        prop_assert_eq!(dec_pt.as_slice(), pt.as_slice());

        // Flipping any single byte in the ciphertext/header must fail closed.
        let idx = flip_pos % ct.len();
        ct[idx] ^= flip_val;
        prop_assert!(decrypt_bytes(&master_key, &ct).is_err());
    }
}
