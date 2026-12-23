use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaststartOutcome {
    AlreadyFaststart,
    NotMp4,
    Relocated,
}

const MAX_BOX_DEPTH: usize = 32;

#[derive(Debug, Clone)]
struct BoxInfo {
    kind: [u8; 4],
    offset: u64,
    size: u64,
}

fn read_top_level_boxes<R: Read + Seek>(reader: &mut R, total_len: u64) -> Result<Vec<BoxInfo>, VaultError> {
    let mut boxes = Vec::new();
    let mut pos = 0u64;
    let mut hdr = [0u8; 16];

    while pos + 8 <= total_len {
        reader.seek(SeekFrom::Start(pos))?;
        reader.read_exact(&mut hdr[..8])?;
        let size32 = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) as u64;
        let kind: [u8; 4] = hdr[4..8].try_into().unwrap();

        let (size, header_size) = if size32 == 1 {
            if pos + 16 > total_len {
                return Err(VaultError::InvalidFormat("truncated 64-bit mp4 box"));
            }
            reader.read_exact(&mut hdr[8..16])?;
            (u64::from_be_bytes(hdr[8..16].try_into().unwrap()), 16u64)
        } else if size32 == 0 {
            (total_len - pos, 8u64)
        } else {
            (size32, 8u64)
        };

        if size < header_size || pos.checked_add(size).is_none_or(|end| end > total_len) {
            return Err(VaultError::InvalidFormat("corrupt mp4 box size"));
        }

        boxes.push(BoxInfo {
            kind,
            offset: pos,
            size,
        });
        pos += size;
    }
    if pos != total_len {
        return Err(VaultError::InvalidFormat("truncated mp4 trailing data"));
    }

    Ok(boxes)
}

fn shift_moov_offsets(moov: &mut [u8], delta: i64) -> Result<(), VaultError> {
    if moov.len() < 8 {
        return Ok(());
    }
    let size32 = u32::from_be_bytes(moov[0..4].try_into().unwrap());
    let hdr_len = if size32 == 1 { 16 } else { 8 };
    if moov.len() < hdr_len {
        return Err(VaultError::InvalidFormat("truncated 64-bit moov header"));
    }
    shift_children(&mut moov[hdr_len..], delta, 0)
}

fn shift_children(buf: &mut [u8], delta: i64, depth: usize) -> Result<(), VaultError> {
    if depth > MAX_BOX_DEPTH {
        return Err(VaultError::InvalidFormat("mp4 box nesting too deep"));
    }
    let mut pos = 0usize;
    while pos + 8 <= buf.len() {
        let size32 = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        let kind: [u8; 4] = buf[pos + 4..pos + 8].try_into().unwrap();
        let (box_size, hdr_len) = if size32 == 1 {
            if pos + 16 > buf.len() {
                return Err(VaultError::InvalidFormat("truncated 64-bit sub-box"));
            }
            let s64 = usize::try_from(u64::from_be_bytes(buf[pos + 8..pos + 16].try_into().unwrap()))
                .map_err(|_| VaultError::InvalidFormat("mp4 sub-box size overflow"))?;
            (s64, 16)
        } else if size32 == 0 {
            (buf.len() - pos, 8)
        } else {
            (size32, 8)
        };

        if box_size < hdr_len || pos.checked_add(box_size).is_none_or(|end| end > buf.len()) {
            return Err(VaultError::InvalidFormat("corrupt mp4 sub-box"));
        }

        let body = &mut buf[pos + hdr_len..pos + box_size];
        match &kind {
            b"trak" | b"mdia" | b"minf" | b"stbl" | b"udta" => {
                shift_children(body, delta, depth + 1)?;
            }
            b"stco" => {
                // FullBox: 4B version/flags + 4B entry_count + N * 4B offsets
                if body.len() < 8 {
                    return Err(VaultError::InvalidFormat("truncated stco box"));
                }
                let count = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
                let table_len = count
                    .checked_mul(4)
                    .and_then(|v| v.checked_add(8))
                    .ok_or(VaultError::InvalidFormat("stco entry count overflow"))?;
                if table_len > body.len() {
                    return Err(VaultError::InvalidFormat("truncated stco entry table"));
                }
                for i in 0..count {
                    let off = 8 + i * 4;
                    let val = u32::from_be_bytes(body[off..off + 4].try_into().unwrap()) as i64;
                    let shifted = u32::try_from(val + delta)
                        .map_err(|_| VaultError::InvalidFormat("stco overflow; needs co64"))?;
                    body[off..off + 4].copy_from_slice(&shifted.to_be_bytes());
                }
            }
            b"co64" => {
                if body.len() < 8 {
                    return Err(VaultError::InvalidFormat("truncated co64 box"));
                }
                let count = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
                let table_len = count
                    .checked_mul(8)
                    .and_then(|v| v.checked_add(8))
                    .ok_or(VaultError::InvalidFormat("co64 entry count overflow"))?;
                if table_len > body.len() {
                    return Err(VaultError::InvalidFormat("truncated co64 entry table"));
                }
                for i in 0..count {
                    let off = 8 + i * 8;
                    let val = u64::from_be_bytes(body[off..off + 8].try_into().unwrap()) as i128;
                    let shifted = u64::try_from(val + delta as i128)
                        .map_err(|_| VaultError::InvalidFormat("co64 underflow/overflow"))?;
                    body[off..off + 8].copy_from_slice(&shifted.to_be_bytes());
                }
            }
            _ => {}
        }

        pos += box_size;
    }
    Ok(())
}

fn copy_range<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    offset: u64,
    len: u64,
) -> Result<(), VaultError> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut rem = len;
    while rem > 0 {
        let n = rem.min(buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..n])?;
        writer.write_all(&buf[..n])?;
        rem -= n as u64;
    }
    Ok(())
}

/// Checks an MP4/MOV stream; if `moov` appears after `mdat`, relocates `moov`
/// immediately after `ftyp` and shifts `stco`/`co64` offsets in streaming fashion.
pub fn faststart<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<FaststartOutcome, VaultError> {
    let total_len = reader.seek(SeekFrom::End(0))?;
    if total_len < 8 {
        return Ok(FaststartOutcome::NotMp4);
    }

    let boxes = read_top_level_boxes(reader, total_len)?;
    let ftyp_idx = boxes.iter().position(|b| &b.kind == b"ftyp");
    let moov_idx = boxes.iter().position(|b| &b.kind == b"moov");
    let mdat_idx = boxes.iter().position(|b| &b.kind == b"mdat");

    let (Some(moov_i), Some(mdat_i)) = (moov_idx, mdat_idx) else {
        return Ok(FaststartOutcome::NotMp4);
    };

    if moov_i < mdat_i {
        return Ok(FaststartOutcome::AlreadyFaststart);
    }

    let moov_box = &boxes[moov_i];
    if moov_box.size > 64 * 1024 * 1024 {
        return Err(VaultError::InvalidFormat("moov box exceeds 64 MiB limit"));
    }

    let mut moov_bytes = vec![0u8; moov_box.size as usize];
    reader.seek(SeekFrom::Start(moov_box.offset))?;
    reader.read_exact(&mut moov_bytes)?;
    shift_moov_offsets(&mut moov_bytes, moov_box.size as i64)?;

    // Only place `moov` after `ftyp` when `ftyp` precedes `mdat`; otherwise
    // put `moov` at the front so it is always relocated before `mdat`.
    let insert_after = ftyp_idx
        .filter(|&i| i < mdat_i)
        .map(|i| i + 1)
        .unwrap_or(0);
    for (idx, b) in boxes.iter().enumerate() {
        if idx == insert_after {
            writer.write_all(&moov_bytes)?;
        }
        if idx == moov_i {
            continue;
        }
        copy_range(reader, writer, b.offset, b.size)?;
    }
    if insert_after >= boxes.len() {
        writer.write_all(&moov_bytes)?;
    }

    Ok(FaststartOutcome::Relocated)
}
