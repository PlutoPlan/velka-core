use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::VecDeque;
use std::fs::File;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use zeroize::Zeroize;

use crate::aead::{AeadKey, TAG_LEN};
use crate::error::VaultError;
use crate::vlte::{VLFE_HEADER_SIZE, VlfeHeader, chunk_aad, chunk_nonce, derive_file_key};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabTier {
    Tier1HighRam, // 24 slots: 16 sequential + 8 hot LRU
    Tier2MidRam,  // 16 slots: 10 sequential + 6 hot LRU
    Tier3LowRam,  // 8 slots:  5 sequential + 3 hot LRU
}

impl SlabTier {
    fn counts(self) -> (usize, usize) {
        match self {
            Self::Tier1HighRam => (16, 8),
            Self::Tier2MidRam => (10, 6),
            Self::Tier3LowRam => (5, 3),
        }
    }
}

/// Page-aligned off-heap slab pool (`sysconf(_SC_PAGESIZE)` aligned).
/// Zeroized and returned to the OS via `madvise(MADV_DONTNEED)` on drop.
struct AlignedSlabPool {
    ptr: NonNull<u8>,
    total_bytes: usize,
    align: usize,
    slot_stride: usize,
    slot_count: usize,
}

fn page_alignment() -> usize {
    #[cfg(unix)]
    {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size >= 4096 {
            (page_size as usize).next_power_of_two()
        } else {
            4096
        }
    }
    #[cfg(not(unix))]
    {
        4096
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn read_exact_at(_file: &File, _buf: &mut [u8], _offset: u64) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "positioned reads are unsupported on this platform",
    ))
}

unsafe impl Send for AlignedSlabPool {}
unsafe impl Sync for AlignedSlabPool {}

impl AlignedSlabPool {
    fn new(slot_count: usize, slot_size: usize) -> Result<Self, VaultError> {
        if slot_count == 0 || slot_size == 0 {
            return Err(VaultError::InvalidFormat("empty slab pool"));
        }
        let align = page_alignment();
        let slot_stride = slot_size
            .div_ceil(align)
            .checked_mul(align)
            .ok_or(VaultError::InvalidFormat("slab slot size overflow"))?;
        let total_bytes = slot_count
            .checked_mul(slot_stride)
            .ok_or(VaultError::InvalidFormat("slab pool size overflow"))?;
        let layout = Layout::from_size_align(total_bytes, align)
            .map_err(|_| VaultError::InvalidFormat("invalid slab pool layout"))?;

        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or_else(|| {
            VaultError::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "failed to allocate slab pool",
            ))
        })?;
        Ok(Self {
            ptr,
            total_bytes,
            align,
            slot_stride,
            slot_count,
        })
    }

    fn slot_mut(&mut self, slot_idx: usize) -> &mut [u8] {
        debug_assert!(slot_idx < self.slot_count);
        let offset = slot_idx * self.slot_stride;
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr().add(offset), self.slot_stride) }
    }

    fn slot_ref(&self, slot_idx: usize) -> &[u8] {
        debug_assert!(slot_idx < self.slot_count);
        let offset = slot_idx * self.slot_stride;
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().add(offset), self.slot_stride) }
    }
}

impl Drop for AlignedSlabPool {
    fn drop(&mut self) {
        unsafe {
            let slice = std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.total_bytes);
            slice.zeroize();
            #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
            {
                libc::madvise(
                    self.ptr.as_ptr() as *mut libc::c_void,
                    self.total_bytes,
                    libc::MADV_DONTNEED,
                );
            }
            if let Ok(layout) = Layout::from_size_align(self.total_bytes, self.align) {
                dealloc(self.ptr.as_ptr(), layout);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct SlotMeta {
    chunk_index: Option<u64>,
    plain_len: usize,
    pinned: bool,
}

struct SlabCache {
    pool: AlignedSlabPool,
    slots: Vec<SlotMeta>,
    seq_count: usize,
    seq_cursor: usize,
    lru_order: VecDeque<usize>,
}

impl SlabCache {
    fn new(tier: SlabTier, chunk_size: usize) -> Result<Self, VaultError> {
        let (seq_count, lru_count) = tier.counts();
        let total = seq_count + lru_count;
        let pool = AlignedSlabPool::new(total, chunk_size)?;
        let slots = (0..total)
            .map(|_| SlotMeta {
                chunk_index: None,
                plain_len: 0,
                pinned: false,
            })
            .collect();
        let lru_order = (seq_count..total).collect();
        Ok(Self {
            pool,
            slots,
            seq_count,
            seq_cursor: 0,
            lru_order,
        })
    }

    fn get(&mut self, chunk_index: u64) -> Option<&[u8]> {
        for (i, meta) in self.slots.iter().enumerate() {
            if meta.chunk_index == Some(chunk_index) {
                let len = meta.plain_len;
                if i >= self.seq_count {
                    self.lru_order.retain(|&x| x != i);
                    self.lru_order.push_back(i);
                }
                return Some(&self.pool.slot_ref(i)[..len]);
            }
        }
        None
    }

    fn insert(&mut self, chunk_index: u64, data: &[u8], pin_hot: bool) {
        if let Some(pos) = self.slots.iter().position(|m| m.chunk_index == Some(chunk_index)) {
            self.pool.slot_mut(pos)[..data.len()].copy_from_slice(data);
            self.slots[pos].plain_len = data.len();
            if pin_hot {
                self.slots[pos].pinned = true;
            }
            return;
        }

        let target_slot = if pin_hot {
            // Prefer an unpinned LRU slot
            let candidate = self
                .lru_order
                .iter()
                .copied()
                .find(|&idx| !self.slots[idx].pinned)
                .unwrap_or(self.seq_count);
            self.lru_order.retain(|&x| x != candidate);
            self.lru_order.push_back(candidate);
            candidate
        } else {
            let s = self.seq_cursor;
            self.seq_cursor = (self.seq_cursor + 1) % self.seq_count;
            s
        };

        self.pool.slot_mut(target_slot)[..data.len()].copy_from_slice(data);
        self.slots[target_slot] = SlotMeta {
            chunk_index: Some(chunk_index),
            plain_len: data.len(),
            pinned: pin_hot,
        };
    }
}

struct SharedState {
    file: File,
    header: VlfeHeader,
    header_bytes: [u8; VLFE_HEADER_SIZE],
    aead: AeadKey,
    cache: Mutex<SlabCache>,
    prefetch_target: Mutex<Option<u64>>,
    prefetch_cv: Condvar,
    closed: AtomicBool,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl SharedState {
    fn set_fadvise(&self, sequential: bool) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        unsafe {
            let advice = if sequential {
                libc::POSIX_FADV_SEQUENTIAL
            } else {
                libc::POSIX_FADV_RANDOM
            };
            libc::posix_fadvise(self.file.as_raw_fd(), 0, 0, advice);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = sequential;
    }

    fn decrypt_chunk(&self, chunk_index: u64) -> Result<Vec<u8>, VaultError> {
        let total = self.header.total_chunks();
        if chunk_index >= total {
            return Err(VaultError::InvalidFormat("chunk index out of range"));
        }
        let chunk_size = self.header.chunk_size as u64;
        let plain_len = if self.header.plaintext_size == 0 {
            0
        } else if chunk_index == total - 1 {
            let rem = self.header.plaintext_size % chunk_size;
            if rem == 0 { chunk_size as usize } else { rem as usize }
        } else {
            chunk_size as usize
        };

        let disk_stride = chunk_size + TAG_LEN as u64;
        let disk_offset = VLFE_HEADER_SIZE as u64 + chunk_index * disk_stride;
        let mut buf = vec![0u8; plain_len + TAG_LEN];
        read_exact_at(&self.file, &mut buf, disk_offset)?;

        let is_final = chunk_index == total - 1;
        let nonce = chunk_nonce(chunk_index, is_final);
        let aad = chunk_aad(&self.header_bytes, chunk_index, is_final);
        let dec_len = self.aead.open_in_place_slice(&nonce, &aad, &mut buf)?;
        buf.truncate(dec_len);
        Ok(buf)
    }
}

/// Persistent native video session backed by POSIX `pread()` and a page-aligned
/// off-heap slab pool + single prefetch thread.
pub struct VaultVideoSession {
    shared: Arc<SharedState>,
    prefetch_thread: Option<JoinHandle<()>>,
}

impl VaultVideoSession {
    pub fn open(
        path: impl AsRef<Path>,
        master_key: &[u8; 32],
        tier: SlabTier,
    ) -> Result<Self, VaultError> {
        let file = File::open(path)?;
        let total_len = file.metadata()?.len();
        if total_len < (VLFE_HEADER_SIZE + TAG_LEN) as u64 {
            return Err(VaultError::InvalidFormat("video file too small"));
        }
        let mut header_bytes = [0u8; VLFE_HEADER_SIZE];
        read_exact_at(&file, &mut header_bytes, 0)?;
        let header = VlfeHeader::from_bytes(&header_bytes)?;
        if total_len != header.expected_disk_size()? {
            return Err(VaultError::InvalidFormat("unexpected .vlte disk size"));
        }

        let file_key = derive_file_key(master_key, &header)?;
        let aead = AeadKey::new(header.cipher_id, &file_key)?;
        let cache = SlabCache::new(tier, header.chunk_size as usize)?;

        let shared = Arc::new(SharedState {
            file,
            header,
            header_bytes,
            aead,
            cache: Mutex::new(cache),
            prefetch_target: Mutex::new(None),
            prefetch_cv: Condvar::new(),
            closed: AtomicBool::new(false),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        });

        // Pin Chunk 0 and Chunk 1 (ftyp + moov) in the hot LRU lane.
        let total_chunks = shared.header.total_chunks();
        for c in 0..total_chunks.min(2) {
            if let Ok(plain) = shared.decrypt_chunk(c) {
                let mut guard = shared.cache.lock().unwrap();
                guard.insert(c, &plain, true);
            }
        }

        let bg = Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            Self::prefetch_loop(bg);
        });

        Ok(Self {
            shared,
            prefetch_thread: Some(handle),
        })
    }

    fn prefetch_loop(shared: Arc<SharedState>) {
        loop {
            let target = {
                let mut guard = shared.prefetch_target.lock().unwrap();
                while guard.is_none() && !shared.closed.load(Ordering::Acquire) {
                    guard = shared.prefetch_cv.wait(guard).unwrap();
                }
                if shared.closed.load(Ordering::Acquire) {
                    return;
                }
                guard.take()
            };

            let Some(start_chunk) = target else { continue };
            let total_chunks = shared.header.total_chunks();
            for offset in 1..=4u64 {
                if shared.closed.load(Ordering::Acquire) {
                    return;
                }
                let next_chunk = start_chunk + offset;
                if next_chunk >= total_chunks {
                    break;
                }
                let already_cached = {
                    let mut guard = shared.cache.lock().unwrap();
                    guard.get(next_chunk).is_some()
                };
                if !already_cached
                    && let Ok(plain) = shared.decrypt_chunk(next_chunk)
                {
                    let mut guard = shared.cache.lock().unwrap();
                    guard.insert(next_chunk, &plain, false);
                }
            }
        }
    }

    pub fn plaintext_size(&self) -> u64 {
        self.shared.header.plaintext_size
    }

    pub fn set_scrubbing(&self, scrubbing: bool) {
        self.shared.set_fadvise(!scrubbing);
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.shared.hits.load(Ordering::Relaxed),
            self.shared.misses.load(Ordering::Relaxed),
        )
    }

    pub fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, VaultError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(VaultError::InvalidFormat("session closed"));
        }
        let total_size = self.shared.header.plaintext_size;
        if offset >= total_size || dst.is_empty() {
            return Ok(0);
        }

        let want = dst.len().min((total_size - offset) as usize);
        let chunk_size = self.shared.header.chunk_size as u64;
        let mut written = 0usize;
        let mut pos = offset;

        while written < want {
            let chunk_idx = pos / chunk_size;
            let in_chunk = (pos % chunk_size) as usize;

            let copied = {
                let mut guard = self.shared.cache.lock().unwrap();
                if let Some(cached) = guard.get(chunk_idx) {
                    self.shared.hits.fetch_add(1, Ordering::Relaxed);
                    let avail = cached.len().saturating_sub(in_chunk);
                    let n = avail.min(want - written);
                    dst[written..written + n].copy_from_slice(&cached[in_chunk..in_chunk + n]);
                    Some(n)
                } else {
                    None
                }
            };

            let n = if let Some(n) = copied {
                n
            } else {
                self.shared.misses.fetch_add(1, Ordering::Relaxed);
                let plain = self.shared.decrypt_chunk(chunk_idx)?;
                let avail = plain.len().saturating_sub(in_chunk);
                let n = avail.min(want - written);
                dst[written..written + n].copy_from_slice(&plain[in_chunk..in_chunk + n]);
                let mut guard = self.shared.cache.lock().unwrap();
                guard.insert(chunk_idx, &plain, chunk_idx < 2);
                n
            };

            written += n;
            pos += n as u64;

            // Signal lookahead prefetch for sequential reads
            if let Ok(mut target) = self.shared.prefetch_target.try_lock() {
                *target = Some(chunk_idx);
                self.shared.prefetch_cv.notify_one();
            }
        }

        Ok(written)
    }
}

impl Drop for VaultVideoSession {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Release);
        {
            let _guard = self.shared.prefetch_target.lock().unwrap();
            self.shared.prefetch_cv.notify_all();
        }
        if let Some(handle) = self.prefetch_thread.take() {
            let _ = handle.join();
        }
    }
}
