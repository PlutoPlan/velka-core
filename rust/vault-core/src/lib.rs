//! Velka cryptographic & media core (`vault-core`).

pub mod aead;
pub mod error;
pub mod index;
pub mod kdf;
pub mod license;
pub mod mp4_faststart;
pub mod recovery;
pub mod video_session;
pub mod vlte;
pub mod vlts;

pub const FORMAT_VERSION: u16 = 1;
pub const VLFE_MAGIC: [u8; 4] = vlte::VLFE_MAGIC;
pub const VLTI_MAGIC: [u8; 4] = index::VLTI_MAGIC;
pub const VLTS_MAGIC: [u8; 4] = vlts::VLTS_MAGIC;
