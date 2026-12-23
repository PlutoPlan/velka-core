//! Standalone desktop recovery & `.vlts` decryptor CLI (`vault-cli`).

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use vault_core::index::decode_index;
use vault_core::kdf::validate_recovery_phrase;
use vault_core::recovery::{RecoveryEnvelope, unwrap_recovery_envelope};
use vault_core::vlte::decrypt_stream;
use vault_core::vlts::decode_vlts;

#[derive(Parser)]
#[command(
    name = "vault-cli",
    version,
    about = "Velka standalone vault recovery & decryptor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Recover an entire backed-up vault folder using the 12-word BIP-39 phrase
    Recover {
        /// .vlk backup archive or vault folder containing recovery.env, index_rev_*.enc, and blobs/
        vault_dir: PathBuf,
        /// Output directory where decrypted files will be written
        out_dir: PathBuf,
        /// 12-word recovery phrase (prefer --phrase-file to keep it out of command history)
        #[arg(
            long,
            conflicts_with = "phrase_file",
            required_unless_present = "phrase_file"
        )]
        phrase: Option<String>,
        /// Velka exported recovery TXT or a plain 12-word phrase file
        #[arg(long, conflicts_with = "phrase", required_unless_present = "phrase")]
        phrase_file: Option<PathBuf>,
    },
    /// Decrypt a single .vlte file given a hex-encoded 32-byte master_key
    DecryptFile {
        input_vlte: PathBuf,
        output_file: PathBuf,
        #[arg(long)]
        master_key_hex: String,
    },
    /// Check backup structure (does not authenticate or verify all encrypted contents)
    VerifyVault { vault_dir: PathBuf },
    /// Decrypt a .vlts offline encrypted share bundle
    ShareDecrypt {
        input_vlts: PathBuf,
        out_dir: PathBuf,
        /// Share passphrase (prefer --passphrase-file to keep it out of command history)
        #[arg(
            long,
            conflicts_with = "passphrase_file",
            required_unless_present = "passphrase_file"
        )]
        passphrase: Option<String>,
        /// UTF-8 file containing exactly the share passphrase, without an added newline
        #[arg(
            long,
            conflicts_with = "passphrase",
            required_unless_present = "passphrase"
        )]
        passphrase_file: Option<PathBuf>,
    },
}

/// Accept a plain BIP-39 phrase or Velka's own exported text document.
fn parse_recovery_text(text: &str) -> Result<Zeroizing<String>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Ok(phrase) = validate_recovery_phrase(text) {
        return Ok(phrase);
    }
    let invalid = || {
        "invalid or ambiguous recovery TXT; use the original Velka export or a file containing only the 12 words".to_string()
    };
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if lines.first() != Some(&"VELKA RECOVERY WORDS") {
        return Err(invalid());
    }
    let mut markers = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == "Single-line phrase:");
    let (marker, _) = markers.next().ok_or_else(invalid)?;
    if markers.next().is_some() || marker + 2 != lines.len() || marker < 13 {
        return Err(invalid());
    }
    let phrase = validate_recovery_phrase(lines[marker + 1]).map_err(|_| invalid())?;
    let mut numbered = Zeroizing::new(String::new());
    for (i, line) in lines[marker - 12..marker].iter().enumerate() {
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.len() != 2 || parts[0] != format!("{:02}", i + 1) {
            return Err(invalid());
        }
        if i > 0 {
            numbered.push(' ');
        }
        numbered.push_str(parts[1]);
    }
    // Extra numbered rows outside the expected block are ambiguous.
    if lines[1..marker - 12].iter().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|first| first.chars().all(|c| c.is_ascii_digit()))
    }) {
        return Err(invalid());
    }
    if validate_recovery_phrase(&numbered)
        .map_err(|_| invalid())?
        .as_str()
        != phrase.as_str()
    {
        return Err(invalid());
    }
    Ok(phrase)
}

fn read_phrase(
    phrase: Option<String>,
    phrase_file: Option<PathBuf>,
) -> Result<Zeroizing<String>, String> {
    let text = if let Some(p) = phrase {
        Zeroizing::new(p)
    } else if let Some(path) = phrase_file {
        Zeroizing::new(
            fs::read_to_string(path).map_err(|e| format!("failed to read phrase file: {e}"))?,
        )
    } else {
        return Err("provide --phrase or --phrase-file".to_string());
    };
    parse_recovery_text(&text)
}

fn read_share_passphrase(
    passphrase: Option<String>,
    passphrase_file: Option<PathBuf>,
) -> Result<Zeroizing<String>, String> {
    if let Some(passphrase) = passphrase {
        return Ok(Zeroizing::new(passphrase));
    }
    if let Some(path) = passphrase_file {
        return Ok(Zeroizing::new(
            fs::read_to_string(path).map_err(|e| format!("failed to read passphrase file: {e}"))?,
        ));
    }
    Err("provide --passphrase or --passphrase-file".to_string())
}

fn find_latest_index(vault_dir: &Path) -> Result<(String, PathBuf), String> {
    let mut best: Option<(u64, String, PathBuf)> = None;
    let entries = fs::read_dir(vault_dir).map_err(|e| format!("read_dir failed: {e}"))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("index_rev_") && name.ends_with(".enc") {
            let parts: Vec<&str> = name.split('_').collect();
            if parts.len() >= 4
                && let Ok(rev) = parts[2].parse::<u64>()
                && best.as_ref().is_none_or(|(b, _, _)| rev > *b)
            {
                best = Some((rev, name, entry.path()));
            }
        }
    }
    best.map(|(_, name, path)| (name, path))
        .ok_or_else(|| "no index_rev_*.enc found in vault directory".to_string())
}

fn unique_safe_output_path(out_dir: &Path, orig_name: &str, fallback_id: &str) -> PathBuf {
    let cleaned = orig_name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let base = if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback_id
    } else {
        cleaned
    };
    let candidate = out_dir.join(base);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(base);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(base);
    let ext = path.extension().and_then(|s| s.to_str());
    for n in 2..=10_000 {
        let name = match ext {
            Some(e) if !e.is_empty() => format!("{stem}_{n}.{e}"),
            _ => format!("{stem}_{n}"),
        };
        let next = out_dir.join(name);
        if !next.exists() {
            return next;
        }
    }
    out_dir.join(format!("{fallback_id}_{stem}"))
}

/// Writes output to a sibling temp file and renames it into place only after
/// the writer succeeds, so failed authentication never leaves partial plaintext.
fn write_output_atomically<F>(out_path: &Path, write_fn: F) -> Result<(), String>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), String>,
{
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output path: {}", out_path.display()))?;

    let mut temp: Option<(PathBuf, File)> = None;
    for attempt in 0..1000u32 {
        let candidate = parent.join(format!(".{file_name}.{}.{attempt}.tmp", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                temp = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("create temp output failed: {err}")),
        }
    }
    let (tmp_path, tmp_file) =
        temp.ok_or_else(|| "failed to allocate temp output file".to_string())?;

    let mut writer = BufWriter::new(tmp_file);
    let write_res = write_fn(&mut writer)
        .and_then(|()| writer.flush().map_err(|e| format!("flush failed: {e}")))
        .and_then(|()| {
            writer
                .get_ref()
                .sync_all()
                .map_err(|e| format!("sync failed: {e}"))
        });
    drop(writer);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, out_path) {
        // Windows does not replace an existing destination with rename().
        if out_path.exists() {
            if let Err(err2) =
                fs::remove_file(out_path).and_then(|()| fs::rename(&tmp_path, out_path))
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "replace output failed: {err2} (initial rename error: {err})"
                ));
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename temp output failed: {err}"));
        }
    }
    Ok(())
}

struct TempVaultDir {
    root: PathBuf,
    vault_dir: PathBuf,
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn validate_archive_entry(raw: &str) -> Result<(String, String), String> {
    if raw.contains("..") || raw.contains('\\') || raw.starts_with('/') {
        return Err(format!("invalid path in backup archive: {raw}"));
    }
    let trimmed = raw.strip_prefix("VelkaBackups/vaults/").unwrap_or(raw);
    let mut parts = trimmed.splitn(2, '/');
    let vault_id = parts
        .next()
        .ok_or_else(|| format!("unexpected archive entry: {raw}"))?;
    let rel = parts
        .next()
        .ok_or_else(|| format!("unexpected archive entry: {raw}"))?;
    let valid_id = (16..=64).contains(&vault_id.len())
        && vault_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid_id {
        return Err(format!("invalid vault id in archive: {raw}"));
    }
    let valid_rel = rel == "recovery.env"
        || (rel.starts_with("index_rev_") && rel.ends_with(".enc") && !rel.contains('/'))
        || rel
            .strip_prefix("blobs/")
            .is_some_and(|b| b.ends_with(".vlte") && !b.contains('/'));
    if !valid_rel {
        return Err(format!("unexpected file in backup archive: {raw}"));
    }
    Ok((vault_id.to_string(), rel.to_string()))
}

/// Extracts a standard uncompressed (`STORED`) `.vlk` / `.zip` backup archive
/// into a temporary directory that is automatically deleted on drop.
fn extract_vlk_archive_to_temp(archive_path: &Path) -> Result<TempVaultDir, String> {
    let mut file = File::open(archive_path)
        .map_err(|e| format!("failed to open archive {}: {e}", archive_path.display()))?;
    let total_len = file
        .metadata()
        .map_err(|e| format!("failed to stat archive: {e}"))?
        .len();
    if total_len < 22 {
        return Err("backup archive is too small".to_string());
    }

    // Locate End of Central Directory (EOCD) record in the last 64 KiB + 22 bytes.
    let search_len = total_len.min(65557) as usize;
    file.seek(SeekFrom::Start(total_len - search_len as u64))
        .map_err(|e| format!("seek EOCD failed: {e}"))?;
    let mut tail = vec![0u8; search_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read EOCD failed: {e}"))?;
    let eocd_pos = (0..=tail.len().saturating_sub(22))
        .rev()
        .find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| "invalid .vlk backup archive (missing ZIP EOCD)".to_string())?;
    let entry_count = u16::from_le_bytes([tail[eocd_pos + 10], tail[eocd_pos + 11]]) as usize;
    let cd_size = u32::from_le_bytes(tail[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as u64;
    let cd_offset =
        u32::from_le_bytes(tail[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as u64;
    if cd_offset
        .checked_add(cd_size)
        .is_none_or(|end| end > total_len)
    {
        return Err("corrupt .vlk archive central directory bounds".to_string());
    }

    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|e| format!("seek central directory failed: {e}"))?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)
        .map_err(|e| format!("read central directory failed: {e}"))?;

    let unique = format!(
        "velka-cli-vlk-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let root = std::env::temp_dir().join(unique);
    fs::create_dir_all(&root).map_err(|e| format!("create temp dir failed: {e}"))?;
    let result = (|| -> Result<PathBuf, String> {
        let mut cursor = 0usize;
        let mut resolved_vault_id: Option<String> = None;
        let mut seen = std::collections::HashSet::new();
        let mut has_env = false;
        let mut has_idx = false;
        let mut buf = vec![0u8; 256 * 1024];

        for _ in 0..entry_count {
            if cursor + 46 > cd.len() || cd[cursor..cursor + 4] != [0x50, 0x4b, 0x01, 0x02] {
                return Err("corrupt central directory header".to_string());
            }
            let method = u16::from_le_bytes([cd[cursor + 10], cd[cursor + 11]]);
            let uncomp_size =
                u32::from_le_bytes(cd[cursor + 24..cursor + 28].try_into().unwrap()) as u64;
            let name_len = u16::from_le_bytes([cd[cursor + 28], cd[cursor + 29]]) as usize;
            let extra_len = u16::from_le_bytes([cd[cursor + 30], cd[cursor + 31]]) as usize;
            let comment_len = u16::from_le_bytes([cd[cursor + 32], cd[cursor + 33]]) as usize;
            let local_off =
                u32::from_le_bytes(cd[cursor + 42..cursor + 46].try_into().unwrap()) as u64;
            let name_start = cursor + 46;
            let name_end = name_start + name_len;
            if name_end + extra_len + comment_len > cd.len() {
                return Err("truncated central directory entry".to_string());
            }
            let raw_name = std::str::from_utf8(&cd[name_start..name_end])
                .map_err(|_| "non-UTF8 filename in archive".to_string())?;
            cursor = name_end + extra_len + comment_len;
            if raw_name.ends_with('/') {
                continue;
            }
            if method != 0 {
                return Err(format!(
                    "unsupported compression method ({method}) for {raw_name}; expected STORED .vlk archive"
                ));
            }
            let (vid, rel) = validate_archive_entry(raw_name)?;
            match &resolved_vault_id {
                None => resolved_vault_id = Some(vid.clone()),
                Some(existing) if existing != &vid => {
                    return Err("backup archive contains multiple vaults".to_string());
                }
                _ => {}
            }
            if !seen.insert(rel.clone()) {
                return Err(format!("duplicate entry in archive: {rel}"));
            }

            // Read local file header to find exact data offset.
            file.seek(SeekFrom::Start(local_off))
                .map_err(|e| format!("seek local header failed: {e}"))?;
            let mut lh = [0u8; 30];
            file.read_exact(&mut lh)
                .map_err(|e| format!("read local header failed: {e}"))?;
            if lh[0..4] != [0x50, 0x4b, 0x03, 0x04] {
                return Err("corrupt local ZIP file header".to_string());
            }
            let lh_name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
            let lh_extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
            let data_start = local_off
                .checked_add(30)
                .and_then(|v| v.checked_add(lh_name_len))
                .and_then(|v| v.checked_add(lh_extra_len))
                .ok_or_else(|| "overflow in local header offset".to_string())?;
            if data_start
                .checked_add(uncomp_size)
                .is_none_or(|end| end > total_len)
            {
                return Err(format!("truncated archive entry: {raw_name}"));
            }

            let target = root.join(&vid).join(&rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create staging dir failed: {e}"))?;
            }
            file.seek(SeekFrom::Start(data_start))
                .map_err(|e| format!("seek entry data failed: {e}"))?;
            let mut out =
                File::create(&target).map_err(|e| format!("create extracted file failed: {e}"))?;
            let mut remaining = uncomp_size;
            while remaining > 0 {
                let to_read = remaining.min(buf.len() as u64) as usize;
                file.read_exact(&mut buf[..to_read])
                    .map_err(|e| format!("read entry data failed: {e}"))?;
                out.write_all(&buf[..to_read])
                    .map_err(|e| format!("write extracted file failed: {e}"))?;
                remaining -= to_read as u64;
            }
            if rel == "recovery.env" {
                has_env = true;
            } else if rel.starts_with("index_rev_") {
                has_idx = true;
            }
        }
        let vid = resolved_vault_id.ok_or_else(|| "backup archive is empty".to_string())?;
        if !has_env || !has_idx {
            return Err("backup archive is incomplete (missing recovery.env or index)".to_string());
        }
        Ok(root.join(vid))
    })();

    match result {
        Ok(vault_dir) => Ok(TempVaultDir { root, vault_dir }),
        Err(err) => {
            let _ = fs::remove_dir_all(&root);
            Err(err)
        }
    }
}

fn resolve_vault_dir(input: &Path) -> Result<(PathBuf, Option<TempVaultDir>), String> {
    if input.is_file() {
        let temp = extract_vlk_archive_to_temp(input)?;
        let dir = temp.vault_dir.clone();
        Ok((dir, Some(temp)))
    } else {
        Ok((input.to_path_buf(), None))
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Recover {
            vault_dir,
            out_dir,
            phrase,
            phrase_file,
        } => {
            let (vault_dir, _temp_guard) = resolve_vault_dir(&vault_dir)?;
            let phrase_str = read_phrase(phrase, phrase_file)?;
            let env_path = vault_dir.join("recovery.env");
            let env_json = fs::read_to_string(&env_path)
                .map_err(|e| format!("failed to read {}: {e}", env_path.display()))?;
            let env: RecoveryEnvelope = serde_json::from_str(&env_json)
                .map_err(|e| format!("invalid recovery.env: {e}"))?;

            let (vault_key, vault_id) = unwrap_recovery_envelope(&phrase_str, &env)
                .map_err(|e| format!("recovery unwrap failed: {e}"))?;
            let (idx_name, idx_path) = find_latest_index(&vault_dir)?;
            let idx_blob = fs::read(&idx_path).map_err(|e| format!("read index failed: {e}"))?;
            let index = decode_index(&vault_key, &vault_id, &idx_name, &idx_blob)
                .map_err(|e| format!("index decrypt failed: {e}"))?;

            let mk_vec = Zeroizing::new(
                B64.decode(&index.master_key_b64)
                    .map_err(|e| format!("invalid master_key_b64: {e}"))?,
            );
            let master_key_arr: [u8; 32] = mk_vec
                .as_slice()
                .try_into()
                .map_err(|_| "master_key must be 32 bytes".to_string())?;
            let master_key = Zeroizing::new(master_key_arr);

            fs::create_dir_all(&out_dir).map_err(|e| format!("create out_dir failed: {e}"))?;
            let blobs_dir = vault_dir.join("blobs");
            let mut count = 0usize;
            for (item_id, item) in &index.items {
                let blob_path = blobs_dir.join(&item.blob);
                let mut reader = BufReader::new(File::open(&blob_path).map_err(|e| {
                    format!("missing blob {} ({item_id}): {e}", blob_path.display())
                })?);
                let out_path = unique_safe_output_path(&out_dir, &item.orig_name, item_id);
                write_output_atomically(&out_path, |writer| {
                    decrypt_stream(&master_key, &mut reader, writer)
                        .map(|_| ())
                        .map_err(|e| format!("decrypt {} failed: {e}", item.blob))
                })?;
                count += 1;
            }
            let mut trash_count = 0usize;
            if !index.trash.is_empty() {
                let trash_dir = out_dir.join("_recently_deleted");
                for (item_id, item) in &index.trash {
                    let blob_path = blobs_dir.join(&item.blob);
                    let Ok(file) = File::open(&blob_path) else {
                        continue;
                    };
                    fs::create_dir_all(&trash_dir)
                        .map_err(|e| format!("create _recently_deleted failed: {e}"))?;
                    let mut reader = BufReader::new(file);
                    let out_path = unique_safe_output_path(&trash_dir, &item.orig_name, item_id);
                    write_output_atomically(&out_path, |writer| {
                        decrypt_stream(&master_key, &mut reader, writer)
                            .map(|_| ())
                            .map_err(|e| format!("decrypt trashed {} failed: {e}", item.blob))
                    })?;
                    trash_count += 1;
                }
            }
            if trash_count > 0 {
                println!(
                    "Recovered {count} item(s) and {trash_count} recently deleted item(s) to {}",
                    out_dir.display()
                );
            } else {
                println!("Recovered {count} item(s) to {}", out_dir.display());
            }
        }
        Commands::DecryptFile {
            input_vlte,
            output_file,
            master_key_hex,
        } => {
            let mk_vec = Zeroizing::new(
                hex::decode(master_key_hex.trim()).map_err(|e| format!("bad hex: {e}"))?,
            );
            let master_key_arr: [u8; 32] = mk_vec
                .as_slice()
                .try_into()
                .map_err(|_| "master_key must be 32 bytes (64 hex chars)".to_string())?;
            let master_key = Zeroizing::new(master_key_arr);
            let mut reader = BufReader::new(
                File::open(&input_vlte).map_err(|e| format!("open input failed: {e}"))?,
            );
            write_output_atomically(&output_file, |writer| {
                decrypt_stream(&master_key, &mut reader, writer)
                    .map(|_| ())
                    .map_err(|e| format!("decrypt failed: {e}"))
            })?;
            println!("Decrypted {}", output_file.display());
        }
        Commands::VerifyVault { vault_dir } => {
            let (vault_dir, _temp_guard) = resolve_vault_dir(&vault_dir)?;
            let env_path = vault_dir.join("recovery.env");
            let env_json =
                fs::read_to_string(&env_path).map_err(|e| format!("missing recovery.env: {e}"))?;
            let _env: RecoveryEnvelope = serde_json::from_str(&env_json)
                .map_err(|e| format!("invalid recovery.env: {e}"))?;
            let (idx_name, _) = find_latest_index(&vault_dir)?;
            let blob_count = fs::read_dir(vault_dir.join("blobs"))
                .map(|d| d.flatten().count())
                .unwrap_or(0);
            println!("Verified vault structure: index={idx_name}, blobs={blob_count}");
        }
        Commands::ShareDecrypt {
            input_vlts,
            out_dir,
            passphrase,
            passphrase_file,
        } => {
            let passphrase = read_share_passphrase(passphrase, passphrase_file)?;
            let blob = fs::read(&input_vlts).map_err(|e| format!("read .vlts failed: {e}"))?;
            let (manifest, raw) = decode_vlts(&passphrase, &blob)
                .map_err(|e| format!("share-decrypt failed: {e}"))?;
            fs::create_dir_all(&out_dir).map_err(|e| format!("create out_dir failed: {e}"))?;
            let out_path = unique_safe_output_path(&out_dir, &manifest.orig_name, "shared_file");
            write_output_atomically(&out_path, |writer| {
                writer
                    .write_all(&raw)
                    .map_err(|e| format!("write failed: {e}"))
            })?;
            println!("Decrypted {} ({} bytes)", out_path.display(), raw.len());
        }
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[path = "../tests/support/zip_fixture.rs"]
mod zip_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    const SYNTHETIC_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn export_text(phrase: &str) -> String {
        let mut text = String::from(
            "VELKA RECOVERY WORDS\n\nThis file is not encrypted. Keep it private and off this phone,\nseparate from your encrypted backup. Verify your off-phone copy\nbefore deleting any copy left on this phone.\n\nYou need the encrypted backup and these 12 words, in order, to restore.\n\n",
        );
        for (i, word) in phrase.split_whitespace().enumerate() {
            text.push_str(&format!("{:02}  {word}\n", i + 1));
        }
        text.push_str(&format!("\nSingle-line phrase:\n{phrase}\n"));
        text
    }

    #[test]
    fn recovery_txt_and_plain_phrase_are_supported() {
        let text = export_text(SYNTHETIC_PHRASE);
        for input in [
            SYNTHETIC_PHRASE.to_string(),
            text.clone(),
            format!("\u{feff}{}", text.replace('\n', "\r\n")),
            SYNTHETIC_PHRASE.replace(' ', "  ").to_uppercase(),
        ] {
            assert_eq!(
                parse_recovery_text(&input).unwrap().as_str(),
                SYNTHETIC_PHRASE
            );
        }
    }

    #[test]
    fn malformed_or_ambiguous_recovery_txt_is_rejected() {
        let text = export_text(SYNTHETIC_PHRASE);
        let other = vault_core::kdf::generate_recovery_phrase(&[42; 16]).unwrap();
        for input in [
            text.replace("01  abandon", "01  ability"),
            text.replace("01  abandon", "02  abandon"),
            text.replace("12  about", "99  extra\n12  about"),
            text.replace("Single-line phrase:", "Single-line phrase:\nSingle-line phrase:"),
            text.replace(SYNTHETIC_PHRASE, &other),
            format!("{text}additional material"),
            text.replace("VELKA RECOVERY WORDS", "OTHER"),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon".into(),
        ] {
            assert!(parse_recovery_text(&input).is_err());
        }
    }

    #[test]
    fn cli_secret_options_are_mutually_exclusive_and_require_input() {
        assert!(
            Cli::try_parse_from([
                "vault-cli",
                "recover",
                "backup.vlk",
                "out",
                "--phrase-file",
                "words.txt"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["vault-cli", "recover", "backup.vlk", "out"]).is_err());
        assert!(
            Cli::try_parse_from([
                "vault-cli",
                "recover",
                "backup.vlk",
                "out",
                "--phrase-file",
                "words.txt",
                "--phrase",
                "synthetic"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "vault-cli",
                "share-decrypt",
                "share.vlts",
                "out",
                "--passphrase-file",
                "secret.txt"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["vault-cli", "share-decrypt", "share.vlts", "out"]).is_err());
        assert!(
            Cli::try_parse_from([
                "vault-cli",
                "share-decrypt",
                "share.vlts",
                "out",
                "--passphrase-file",
                "secret.txt",
                "--passphrase",
                "synthetic"
            ])
            .is_err()
        );
    }

    use super::zip_fixture::build_stored_zip;

    #[test]
    fn extracts_valid_vlk_and_rejects_traversal() {
        let valid = build_stored_zip(&[
            (
                "VelkaBackups/vaults/0123456789abcdef/recovery.env",
                br#"{"version":1}"#,
            ),
            (
                "VelkaBackups/vaults/0123456789abcdef/index_rev_0001_a.enc",
                b"idx",
            ),
            (
                "VelkaBackups/vaults/0123456789abcdef/blobs/aaaaaaaaaaaaaaaa.vlte",
                b"blob",
            ),
        ]);
        let path = std::env::temp_dir().join(format!("test-valid-{}.vlk", std::process::id()));
        fs::write(&path, &valid).unwrap();
        let extracted = extract_vlk_archive_to_temp(&path).unwrap();
        assert!(extracted.vault_dir.join("recovery.env").is_file());
        assert!(
            extracted
                .vault_dir
                .join("blobs/aaaaaaaaaaaaaaaa.vlte")
                .is_file()
        );
        let root_copy = extracted.root.clone();
        drop(extracted);
        assert!(!root_copy.exists());
        let _ = fs::remove_file(&path);

        assert!(validate_archive_entry("../../etc/passwd").is_err());
        assert!(validate_archive_entry("VelkaBackups/vaults/0123456789abcdef/other.txt").is_err());
    }
}
