//! Zero-disk streaming `.7z` and split multi-volume `.7z.001..NNN` reader.
//!
//! Designed for Usenet NZB releases packed in split 7-Zip archives (with or
//! without `<meta type="password">` AES-256 encryption):
//!
//! * **Multi-volume concatenation ([`ConcatByteSource`])**: treats split
//!   `.7z.001`, `.7z.002`, …, `.7z.NNN` volumes as one continuous logical
//!   stream with O(1) seeking across volume boundaries.
//! * **Minimal metadata inspection**: reads only the 32-byte SignatureHeader
//!   from volume 1 (reusing the cached first segment at 0 extra network cost)
//!   and the trailing End Header from the last volume (1–2 NNTP segments) to
//!   decrypt and parse the archive catalog before downloading gigabytes.
//! * **Zero-disk streaming extraction**:
//!   - `Copy` (store `-m0`) and `7zAES` + `Copy` (encrypted store `-m0 -p…`)
//!     stream in O(1) RAM with **O(1) random-access seeking (`open(offset)`)**,
//!     so `SampleHasher` deduplication, transfer resume, `StreamProbe`,
//!     container sanitization and `StreamingPar2` all work identically to raw
//!     MKV/MP4 sources without touching disk.
//!   - `LZMA` and `LZMA2` (with or without `7zAES`, including solid folders)
//!     stream forward through bounded channels in RAM with zero disk writes.

use crate::nzb_source::NzbByteSource;
use aes::Aes256;
use aes::cipher::{Block, BlockModeDecrypt, KeyIvInit};
use async_trait::async_trait;
use bytes::Bytes;
use futures::{StreamExt, stream};
use lzma_rust2::{Lzma2Reader, LzmaReader};
use reborn_providers::{ByteSource, NameHints, OpenedStream, SourceError, Validators};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{self, Read};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Standard 6-byte 7-Zip file signature (`37 7A BC AF 27 1C`).
pub const SEVENZ_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

const SIGNATURE_HEADER_LEN: u64 = 32;
const MAX_HEADER_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENCODED_HEADER_DEPTH: usize = 4;
const MAX_AES_CYCLES_POWER: u8 = 24;
const MAX_LZMA_DICT_BYTES: u32 = 256 * 1024 * 1024;
const MAX_FILES_IN_ARCHIVE: usize = 10_000;
const STREAM_CHUNK: usize = 64 * 1024;

// 7z header property IDs (7zFormat.txt).
const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_ENCODED_HEADER: u8 = 0x17;

// 7z coder method IDs.
const CODEC_COPY: &[u8] = &[0x00];
const CODEC_LZMA: &[u8] = &[0x03, 0x01, 0x01];
const CODEC_LZMA2: &[u8] = &[0x21];
const CODEC_7ZAES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];

/// True when `name` is a PAR 2.0 index or recovery volume (`*.par2`).
pub fn is_par2_file(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("par2"))
}

/// Parses a split 7-Zip volume filename (`<stem>.7z.<digits>`, e.g.
/// `Movie.7z.001`) into `(lowercase_group_key, volume_number)`.
pub fn split_7z_volume(name: &str) -> Option<(String, u32)> {
    let (prefix, suffix) = name.rsplit_once('.')?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let vol: u32 = suffix.parse().ok()?;
    if vol == 0 {
        return None;
    }
    if !prefix.to_ascii_lowercase().ends_with(".7z") {
        return None;
    }
    Some((prefix.to_ascii_lowercase(), vol))
}

/// True when `name` or leading magic bytes identify a standalone `.7z` archive.
pub fn is_7z_archive(name: &str, head_bytes: &[u8]) -> bool {
    head_bytes.starts_with(&SEVENZ_MAGIC)
        || name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("7z"))
}

/// Extracts a password enclosed in `{{password}}` from a filename or label.
pub fn extract_password_from_filename(label: &str) -> Option<String> {
    let start = label.find("{{")? + 2;
    let rest = &label[start..];
    let end = rest.find("}}")?;
    let pw = &rest[..end];
    (!pw.is_empty()).then(|| pw.to_owned())
}

/// Resolves the archive password in priority order:
/// 1. Explicit CLI/caller override (`override_pw`).
/// 2. `<head><meta type="password">` from the NZB metadata.
/// 3. `{{password}}` in the NZB filename/label.
pub fn extract_nzb_password(
    meta: &[(String, String)],
    file_label: &str,
    override_pw: Option<&str>,
) -> Option<String> {
    if let Some(pw) = override_pw.filter(|s| !s.is_empty()) {
        return Some(pw.to_owned());
    }
    if let Some((_, pw)) = meta
        .iter()
        .find(|(k, v)| k.eq_ignore_ascii_case("password") && !v.is_empty())
    {
        return Some(pw.clone());
    }
    extract_password_from_filename(file_label)
}

/// One ordered volume inside a [`ConcatByteSource`].
pub struct VolumeSlice {
    pub source: Arc<dyn ByteSource>,
    /// Optional direct `NzbByteSource` handle for single-connection bounded
    /// segment reads (used for the 7z End Header and 16-byte CBC seek IVs).
    pub nzb: Option<Arc<NzbByteSource>>,
    pub offset: u64,
    pub size: u64,
    /// Optional leading bytes already fetched during inspection (e.g. first 64
    /// bytes of volume 1).
    pub head_cache: Vec<u8>,
}

/// Concatenates one or more contiguous volume [`ByteSource`]s (such as
/// `.7z.001` .. `.7z.NNN`) into a single seekable logical stream.
pub struct ConcatByteSource {
    volumes: Arc<Vec<VolumeSlice>>,
    total_size: u64,
}

impl ConcatByteSource {
    pub fn new(mut volumes: Vec<VolumeSlice>) -> Result<Self, SourceError> {
        if volumes.is_empty() {
            return Err(SourceError::Unexpected("empty volume list".into()));
        }
        let mut cursor = 0u64;
        for v in &mut volumes {
            v.offset = cursor;
            cursor = cursor
                .checked_add(v.size)
                .ok_or_else(|| SourceError::Unexpected("combined archive size overflow".into()))?;
        }
        Ok(Self {
            volumes: Arc::new(volumes),
            total_size: cursor,
        })
    }

    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    /// Reads an exact byte slice `[start, start + len)` across volume
    /// boundaries, using cached leading bytes or bounded single-connection NNTP
    /// reads whenever available.
    pub async fn read_exact(&self, start: u64, len: usize) -> Result<Vec<u8>, SourceError> {
        let end = start
            .checked_add(len as u64)
            .ok_or_else(|| SourceError::Unexpected("7z read range overflow".into()))?;
        if end > self.total_size {
            return Err(SourceError::Unexpected(
                "7z read range exceeds archive size".into(),
            ));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        // Fast path: served entirely from volume 0's cached leading bytes (0 network calls).
        if let Some(first) = self.volumes.first()
            && end <= first.head_cache.len() as u64
        {
            return Ok(first.head_cache[start as usize..end as usize].to_vec());
        }

        let mut out = Vec::with_capacity(len);
        let mut pos = start;
        while pos < end {
            let vi = self.volume_index_for(pos)?;
            let vol = &self.volumes[vi];
            let local_start = pos - vol.offset;
            let local_end = (end - vol.offset).min(vol.size);
            let want = (local_end - local_start) as usize;
            if let Some(nzb) = &vol.nzb {
                let bytes = nzb.read_exact_range(local_start, local_end).await?;
                if bytes.len() != want {
                    return Err(SourceError::Changed);
                }
                out.extend_from_slice(&bytes);
            } else {
                let opened = vol.source.open_range(local_start, local_end).await?;
                let mut skip = local_start.saturating_sub(opened.start_offset);
                let mut stream = opened.stream;
                let mut got = 0usize;
                while got < want {
                    let Some(chunk) = stream.next().await else {
                        return Err(SourceError::Changed);
                    };
                    let mut chunk = chunk?;
                    if skip > 0 {
                        let drop_n = (skip as usize).min(chunk.len());
                        chunk = chunk.slice(drop_n..);
                        skip -= drop_n as u64;
                    }
                    if chunk.is_empty() {
                        continue;
                    }
                    let take = (want - got).min(chunk.len());
                    out.extend_from_slice(&chunk[..take]);
                    got += take;
                }
            }
            pos += want as u64;
        }
        Ok(out)
    }

    fn volume_index_for(&self, offset: u64) -> Result<usize, SourceError> {
        let idx = self
            .volumes
            .partition_point(|v| v.offset.saturating_add(v.size) <= offset);
        if idx >= self.volumes.len() {
            return Err(SourceError::Unexpected(
                "offset exceeds concatenated volume size".into(),
            ));
        }
        Ok(idx)
    }
}

#[async_trait]
impl ByteSource for ConcatByteSource {
    async fn open(&self, offset: u64) -> Result<OpenedStream, SourceError> {
        if offset > self.total_size {
            return Err(SourceError::Unexpected(
                "concat offset exceeds archive size".into(),
            ));
        }
        if offset == self.total_size {
            return Ok(OpenedStream {
                stream: Box::pin(stream::empty()),
                start_offset: offset,
                validators: Validators {
                    size: Some(self.total_size),
                    ..Default::default()
                },
                range_supported: true,
                name_hints: NameHints::default(),
            });
        }
        let start_vi = self.volume_index_for(offset)?;
        let local_start = offset - self.volumes[start_vi].offset;
        let first_opened = self.volumes[start_vi].source.open(local_start).await?;
        let first_skip = local_start.saturating_sub(first_opened.start_offset);

        struct ConcatState {
            volumes: Arc<Vec<VolumeSlice>>,
            vol_idx: usize,
            stream: Option<futures::stream::BoxStream<'static, Result<Bytes, SourceError>>>,
            skip: u64,
            vol_remaining: u64,
        }

        let state = ConcatState {
            volumes: Arc::clone(&self.volumes),
            vol_idx: start_vi,
            stream: Some(first_opened.stream),
            skip: first_skip,
            vol_remaining: self.volumes[start_vi].size - local_start,
        };

        let out_stream = stream::try_unfold(state, |mut st| async move {
            loop {
                if let Some(active) = st.stream.as_mut() {
                    match active.next().await {
                        Some(Ok(mut chunk)) => {
                            if st.skip > 0 {
                                let drop_n = (st.skip as usize).min(chunk.len());
                                chunk = chunk.slice(drop_n..);
                                st.skip -= drop_n as u64;
                            }
                            if chunk.is_empty() {
                                continue;
                            }
                            let take = (st.vol_remaining as usize).min(chunk.len());
                            st.vol_remaining -= take as u64;
                            return Ok(Some((chunk.slice(..take), st)));
                        }
                        Some(Err(e)) => return Err(e),
                        None => {
                            st.stream = None;
                            if st.vol_remaining != 0 {
                                return Err(SourceError::Changed);
                            }
                        }
                    }
                }
                st.vol_idx += 1;
                if st.vol_idx >= st.volumes.len() {
                    return Ok(None);
                }
                let next_vol = &st.volumes[st.vol_idx];
                if next_vol.size == 0 {
                    continue;
                }
                let opened = next_vol.source.open(0).await?;
                if opened.start_offset != 0 {
                    return Err(SourceError::Changed);
                }
                st.stream = Some(opened.stream);
                st.skip = 0;
                st.vol_remaining = next_vol.size;
            }
        });

        Ok(OpenedStream {
            stream: Box::pin(out_stream),
            start_offset: offset,
            validators: Validators {
                size: Some(self.total_size),
                ..Default::default()
            },
            range_supported: true,
            name_hints: NameHints::default(),
        })
    }

    async fn open_range(&self, start: u64, end: u64) -> Result<OpenedStream, SourceError> {
        if start > self.total_size {
            return Err(SourceError::Unexpected(
                "concat offset exceeds archive size".into(),
            ));
        }
        let end = end.min(self.total_size);
        let validators = Validators {
            size: Some(self.total_size),
            ..Default::default()
        };
        if start >= end {
            return Ok(OpenedStream {
                stream: Box::pin(stream::empty()),
                start_offset: start,
                validators,
                range_supported: true,
                name_hints: NameHints::default(),
            });
        }
        let len = end - start;
        // For bounded ranges up to 4 MiB (dedup samples, headers, seek IVs),
        // read strictly the covering segments without spinning up parallel
        // NNTP prefetch pipelines past `end`.
        if len <= 4 * 1024 * 1024 {
            let mut bytes = Bytes::from(self.read_exact(start, len as usize).await?);
            let mut chunks = Vec::new();
            while !bytes.is_empty() {
                let n = bytes.len().min(64 * 1024);
                chunks.push(Ok(bytes.split_to(n)));
            }
            return Ok(OpenedStream {
                stream: Box::pin(stream::iter(chunks)),
                start_offset: start,
                validators,
                range_supported: true,
                name_hints: NameHints::default(),
            });
        }
        let opened = self.open(start).await?;
        let skip = start.saturating_sub(opened.start_offset);
        Ok(OpenedStream {
            stream: Box::pin(take_bounded_stream(opened.stream, skip, len)),
            start_offset: start,
            validators,
            range_supported: true,
            name_hints: NameHints::default(),
        })
    }
}

/// One extracted regular file exposed by [`SevenZipArchive`].
pub struct SevenZipEntry {
    pub name: String,
    pub path: Vec<String>,
    pub size: u64,
    pub crc: Option<u32>,
    pub source: Arc<dyn ByteSource>,
}

/// Parsed 7-Zip archive backed by a seekable [`ConcatByteSource`].
pub struct SevenZipArchive {
    pub entries: Vec<SevenZipEntry>,
}

impl SevenZipArchive {
    /// Reads and validates the 7-Zip SignatureHeader + End Header (decrypting
    /// and decompressing `EncodedHeader` in RAM when present) without
    /// downloading the file payloads, and returns streamable [`ByteSource`]s
    /// for every non-empty file inside the archive.
    pub async fn open(
        backing: Arc<ConcatByteSource>,
        password: Option<&str>,
    ) -> Result<Self, SourceError> {
        if backing.total_size() < SIGNATURE_HEADER_LEN {
            return Err(SourceError::Unexpected(
                "file is too small to be a 7z archive".into(),
            ));
        }
        let sig = backing.read_exact(0, SIGNATURE_HEADER_LEN as usize).await?;
        if sig[..6] != SEVENZ_MAGIC {
            return Err(SourceError::Unexpected("invalid 7z signature".into()));
        }
        let start_crc = u32::from_le_bytes([sig[8], sig[9], sig[10], sig[11]]);
        if crc32fast::hash(&sig[12..32]) != start_crc {
            return Err(SourceError::Unexpected(
                "corrupt 7z start header CRC".into(),
            ));
        }
        let next_header_offset = u64::from_le_bytes(sig[12..20].try_into().unwrap());
        let next_header_size = u64::from_le_bytes(sig[20..28].try_into().unwrap());
        let next_header_crc = u32::from_le_bytes([sig[28], sig[29], sig[30], sig[31]]);

        let header_size = usize::try_from(next_header_size)
            .ok()
            .filter(|&n| n <= MAX_HEADER_BYTES)
            .ok_or_else(|| SourceError::Unsupported("7z header exceeds safety limit".into()))?;
        let header_pos = SIGNATURE_HEADER_LEN
            .checked_add(next_header_offset)
            .ok_or_else(|| SourceError::Unexpected("7z header offset overflow".into()))?;

        let mut header_bytes = backing.read_exact(header_pos, header_size).await?;
        if crc32fast::hash(&header_bytes) != next_header_crc {
            return Err(SourceError::Unexpected("corrupt 7z end header CRC".into()));
        }

        // Decode `kEncodedHeader` layers (typically LZMA + optional 7zAES) until
        // we reach plaintext `kHeader`.
        for _ in 0..MAX_ENCODED_HEADER_DEPTH {
            let mut cur = Cursor::new(&header_bytes);
            let id = cur.read_u8()?;
            match id {
                K_HEADER => {
                    return Self::from_plain_header(backing, &header_bytes[1..], password).await;
                }
                K_ENCODED_HEADER => {
                    let streams = parse_streams_info(&mut cur)?;
                    if streams.folders.len() != 1 {
                        return Err(SourceError::Unsupported(
                            "unsupported multi-folder 7z encoded header".into(),
                        ));
                    }
                    let folder = &streams.folders[0];
                    let pack_pos = SIGNATURE_HEADER_LEN
                        .checked_add(streams.pack_pos)
                        .ok_or_else(|| {
                            SourceError::Unexpected("7z encoded header offset overflow".into())
                        })?;
                    let pack_size = *streams.pack_sizes.first().ok_or_else(|| {
                        SourceError::Unexpected("7z encoded header missing pack size".into())
                    })?;
                    let pack_len = usize::try_from(pack_size)
                        .ok()
                        .filter(|&n| n <= MAX_HEADER_BYTES)
                        .ok_or_else(|| {
                            SourceError::Unsupported(
                                "7z encoded header exceeds safety limit".into(),
                            )
                        })?;
                    let packed = backing.read_exact(pack_pos, pack_len).await?;
                    let pipeline = build_folder_pipeline(folder, password).await?;
                    let decoded = decode_header_in_memory(
                        &packed,
                        &pipeline,
                        folder.final_unpack_size(),
                        folder.crc,
                    )?;
                    header_bytes = decoded;
                }
                other => {
                    return Err(SourceError::Unexpected(format!(
                        "unexpected 7z header property 0x{other:02x}"
                    )));
                }
            }
        }
        Err(SourceError::Unsupported(
            "7z encoded header nesting exceeds limit".into(),
        ))
    }

    async fn from_plain_header(
        backing: Arc<ConcatByteSource>,
        body: &[u8],
        password: Option<&str>,
    ) -> Result<Self, SourceError> {
        let mut cur = Cursor::new(body);
        let mut streams: Option<StreamsInfo> = None;
        let mut files: Option<FilesInfo> = None;
        loop {
            let id = cur.read_u8()?;
            match id {
                K_END => break,
                K_ARCHIVE_PROPERTIES => skip_archive_properties(&mut cur)?,
                K_ADDITIONAL_STREAMS_INFO => {
                    let _ = parse_streams_info(&mut cur)?;
                }
                K_MAIN_STREAMS_INFO => {
                    streams = Some(parse_streams_info(&mut cur)?);
                }
                K_FILES_INFO => {
                    files = Some(parse_files_info(&mut cur)?);
                }
                other => {
                    return Err(SourceError::Unexpected(format!(
                        "unexpected 7z header section 0x{other:02x}"
                    )));
                }
            }
        }
        let files = files.ok_or_else(|| SourceError::Unexpected("7z missing FilesInfo".into()))?;
        let Some(streams) = streams else {
            return Ok(Self {
                entries: Vec::new(),
            });
        };

        // Precompute pack offsets and decode pipelines per folder (deriving
        // any 7zAES key once per folder on the blocking pool).
        let mut folder_pack_offsets = Vec::with_capacity(streams.folders.len());
        let mut folder_pack_sizes = Vec::with_capacity(streams.folders.len());
        let mut folder_pipelines = Vec::with_capacity(streams.folders.len());
        let mut pack_cursor = SIGNATURE_HEADER_LEN
            .checked_add(streams.pack_pos)
            .ok_or_else(|| SourceError::Unexpected("7z pack_pos overflow".into()))?;
        for (pack_idx, folder) in streams.folders.iter().enumerate() {
            let n_pack = folder.num_packed_streams;
            if n_pack != 1 {
                return Err(SourceError::Unsupported(
                    "multi-stream 7z coder (e.g. BCJ2) is not supported".into(),
                ));
            }
            let sz = *streams
                .pack_sizes
                .get(pack_idx)
                .ok_or_else(|| SourceError::Unexpected("7z missing pack size".into()))?;
            folder_pack_offsets.push(pack_cursor);
            folder_pack_sizes.push(sz);
            pack_cursor = pack_cursor
                .checked_add(sz)
                .ok_or_else(|| SourceError::Unexpected("7z pack cursor overflow".into()))?;
            folder_pipelines.push(Arc::new(build_folder_pipeline(folder, password).await?));
        }

        // Flatten substreams across folders so we can match non-empty files 1:1.
        struct SubStreamLoc {
            folder_idx: usize,
            offset_in_folder: u64,
            size: u64,
            crc: Option<u32>,
        }
        let mut substreams = Vec::new();
        for (fi, folder) in streams.folders.iter().enumerate() {
            let mut off = 0u64;
            for sub in &folder.substreams {
                substreams.push(SubStreamLoc {
                    folder_idx: fi,
                    offset_in_folder: off,
                    size: sub.size,
                    crc: sub.crc,
                });
                off = off.checked_add(sub.size).ok_or_else(|| {
                    SourceError::Unexpected("7z substream offset overflow".into())
                })?;
            }
        }

        let mut entries = Vec::new();
        let mut sub_idx = 0usize;
        for f in &files.files {
            if f.is_empty_stream {
                continue;
            }
            let loc = substreams.get(sub_idx).ok_or_else(|| {
                SourceError::Unexpected("7z FilesInfo/StreamsInfo mismatch".into())
            })?;
            sub_idx += 1;
            if loc.size == 0 {
                continue;
            }
            let (path, name) = split_archive_path(&f.name);
            let name = if name.is_empty() {
                format!("file-{}", entries.len() + 1)
            } else {
                name
            };
            let source: Arc<dyn ByteSource> = Arc::new(SevenZipEntrySource {
                backing: Arc::clone(&backing),
                name: name.clone(),
                pack_offset: folder_pack_offsets[loc.folder_idx],
                pack_size: folder_pack_sizes[loc.folder_idx],
                substream_offset: loc.offset_in_folder,
                size: loc.size,
                pipeline: Arc::clone(&folder_pipelines[loc.folder_idx]),
            });
            entries.push(SevenZipEntry {
                name,
                path,
                size: loc.size,
                crc: loc.crc,
                source,
            });
        }
        Ok(Self { entries })
    }
}

// ------------------------------------------------------------ Pipelines --

#[derive(Clone)]
enum CompressionKind {
    Lzma { props: u8, dict_size: u32 },
    Lzma2 { dict_size: u32 },
}

#[derive(Clone)]
struct AesStage {
    key: Arc<[u8; 32]>,
    iv: [u8; 16],
    /// Plaintext length emitted by the AES stage (before any following
    /// decompressor truncates zero-padding).
    out_size: u64,
}

#[derive(Clone)]
enum FolderPipeline {
    /// Uncompressed, unencrypted (`Copy`). Full O(1) seek support.
    Copy,
    /// Uncompressed + `7zAES` (`-m0 -p…`). Full O(1) seek support via CBC IV!
    AesCopy { key: Arc<[u8; 32]>, iv: [u8; 16] },
    /// Streaming forward decompression (`LZMA` / `LZMA2`) with optional `7zAES`.
    Compressed {
        aes: Option<AesStage>,
        comp: CompressionKind,
        folder_unpack_size: u64,
    },
}

struct SevenZipEntrySource {
    backing: Arc<ConcatByteSource>,
    name: String,
    pack_offset: u64,
    pack_size: u64,
    substream_offset: u64,
    size: u64,
    pipeline: Arc<FolderPipeline>,
}

#[async_trait]
impl ByteSource for SevenZipEntrySource {
    async fn open(&self, offset: u64) -> Result<OpenedStream, SourceError> {
        if offset > self.size {
            return Err(SourceError::Unexpected(
                "7z entry offset exceeds file size".into(),
            ));
        }
        if offset == self.size {
            return Ok(OpenedStream {
                stream: Box::pin(stream::empty()),
                start_offset: offset,
                validators: Validators {
                    size: Some(self.size),
                    ..Default::default()
                },
                range_supported: matches!(
                    *self.pipeline,
                    FolderPipeline::Copy | FolderPipeline::AesCopy { .. }
                ),
                name_hints: NameHints {
                    content_disposition: Some(self.name.clone()),
                    ..Default::default()
                },
            });
        }

        match self.pipeline.as_ref() {
            FolderPipeline::Copy => {
                let abs_start = self
                    .pack_offset
                    .checked_add(self.substream_offset)
                    .and_then(|v| v.checked_add(offset))
                    .ok_or_else(|| SourceError::Unexpected("7z offset overflow".into()))?;
                let remaining = self.size - offset;
                let opened = self.backing.open(abs_start).await?;
                let skip = abs_start.saturating_sub(opened.start_offset);
                let out_stream = take_bounded_stream(opened.stream, skip, remaining);
                Ok(OpenedStream {
                    stream: Box::pin(out_stream),
                    start_offset: offset,
                    validators: Validators {
                        size: Some(self.size),
                        ..Default::default()
                    },
                    range_supported: true,
                    name_hints: NameHints {
                        content_disposition: Some(self.name.clone()),
                        ..Default::default()
                    },
                })
            }
            FolderPipeline::AesCopy { key, iv } => {
                let stream_pos = self
                    .substream_offset
                    .checked_add(offset)
                    .ok_or_else(|| SourceError::Unexpected("7z stream offset overflow".into()))?;
                let aligned = (stream_pos / 16) * 16;
                let skip_prefix = (stream_pos - aligned) as usize;
                let seek_iv: [u8; 16] = if aligned == 0 {
                    *iv
                } else {
                    let prev_ct = self
                        .backing
                        .read_exact(self.pack_offset + aligned - 16, 16)
                        .await?;
                    prev_ct.try_into().map_err(|_| SourceError::Changed)?
                };
                let abs_ct_start = self.pack_offset.checked_add(aligned).ok_or_else(|| {
                    SourceError::Unexpected("7z ciphertext offset overflow".into())
                })?;
                let end_pos = self
                    .substream_offset
                    .checked_add(self.size)
                    .ok_or_else(|| SourceError::Unexpected("7z end offset overflow".into()))?;
                let end_aligned = end_pos.div_ceil(16) * 16;
                let ct_needed = end_aligned
                    .saturating_sub(aligned)
                    .min(self.pack_size.saturating_sub(aligned));
                let opened = self.backing.open(abs_ct_start).await?;
                let ct_skip = abs_ct_start.saturating_sub(opened.start_offset);
                let ct_stream = take_bounded_stream(opened.stream, ct_skip, ct_needed);

                struct AesStreamState {
                    inner: futures::stream::BoxStream<'static, Result<Bytes, SourceError>>,
                    dec: StreamingAesDecoder,
                    skip_prefix: usize,
                    remaining: u64,
                }
                let st = AesStreamState {
                    inner: Box::pin(ct_stream),
                    dec: StreamingAesDecoder::new(key, &seek_iv),
                    skip_prefix,
                    remaining: self.size - offset,
                };
                let out_stream = stream::try_unfold(st, |mut st| async move {
                    loop {
                        if st.remaining == 0 {
                            return Ok(None);
                        }
                        match st.inner.next().await {
                            Some(Ok(chunk)) => {
                                let mut plain = st.dec.push(&chunk);
                                if plain.is_empty() {
                                    continue;
                                }
                                if st.skip_prefix > 0 {
                                    let drop_n = st.skip_prefix.min(plain.len());
                                    plain.drain(..drop_n);
                                    st.skip_prefix -= drop_n;
                                }
                                if plain.is_empty() {
                                    continue;
                                }
                                let take = (st.remaining as usize).min(plain.len());
                                plain.truncate(take);
                                st.remaining -= take as u64;
                                return Ok(Some((Bytes::from(plain), st)));
                            }
                            Some(Err(e)) => return Err(e),
                            None => return Err(SourceError::Changed),
                        }
                    }
                });
                Ok(OpenedStream {
                    stream: Box::pin(out_stream),
                    start_offset: offset,
                    validators: Validators {
                        size: Some(self.size),
                        ..Default::default()
                    },
                    range_supported: true,
                    name_hints: NameHints {
                        content_disposition: Some(self.name.clone()),
                        ..Default::default()
                    },
                })
            }
            FolderPipeline::Compressed {
                aes,
                comp,
                folder_unpack_size,
            } => {
                // Streaming forward decompression from folder byte 0 (0 disk,
                // bounded channels). `Engine` handles `start_offset: 0` cleanly.
                let opened = self.backing.open(self.pack_offset).await?;
                let skip_in = self.pack_offset.saturating_sub(opened.start_offset);
                let mut packed_stream =
                    Box::pin(take_bounded_stream(opened.stream, skip_in, self.pack_size));

                let (in_tx, in_rx) = mpsc::channel::<Result<Bytes, SourceError>>(4);
                let (out_tx, out_rx) = mpsc::channel::<Result<Bytes, SourceError>>(4);

                tokio::spawn(async move {
                    while let Some(item) = packed_stream.next().await {
                        if in_tx.send(item).await.is_err() {
                            break;
                        }
                    }
                });

                let aes = aes.clone();
                let comp = comp.clone();
                let folder_unpack = *folder_unpack_size;
                let skip_sub = self.substream_offset;
                let entry_size = self.size;
                tokio::task::spawn_blocking(move || {
                    let res = run_streaming_decompress(
                        ChannelReader::new(in_rx),
                        aes.as_ref(),
                        &comp,
                        folder_unpack,
                        skip_sub,
                        entry_size,
                        &out_tx,
                    );
                    if let Err(e) = res {
                        let _ = out_tx.blocking_send(Err(e));
                    }
                });

                let out_stream = stream::unfold(out_rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                });
                Ok(OpenedStream {
                    stream: Box::pin(out_stream),
                    start_offset: 0,
                    validators: Validators {
                        size: Some(self.size),
                        ..Default::default()
                    },
                    range_supported: false,
                    name_hints: NameHints {
                        content_disposition: Some(self.name.clone()),
                        ..Default::default()
                    },
                })
            }
        }
    }

    async fn open_range(&self, start: u64, end: u64) -> Result<OpenedStream, SourceError> {
        if start > self.size {
            return Err(SourceError::Unexpected(
                "7z entry offset exceeds file size".into(),
            ));
        }
        let end = end.min(self.size);
        let validators = Validators {
            size: Some(self.size),
            ..Default::default()
        };
        let name_hints = NameHints {
            content_disposition: Some(self.name.clone()),
            ..Default::default()
        };
        if start >= end {
            return Ok(OpenedStream {
                stream: Box::pin(stream::empty()),
                start_offset: start,
                validators,
                range_supported: matches!(
                    *self.pipeline,
                    FolderPipeline::Copy | FolderPipeline::AesCopy { .. }
                ),
                name_hints,
            });
        }
        let wanted = end - start;
        match self.pipeline.as_ref() {
            FolderPipeline::Copy => {
                let abs_start = self
                    .pack_offset
                    .checked_add(self.substream_offset)
                    .and_then(|v| v.checked_add(start))
                    .ok_or_else(|| SourceError::Unexpected("7z offset overflow".into()))?;
                let abs_end = abs_start
                    .checked_add(wanted)
                    .ok_or_else(|| SourceError::Unexpected("7z end offset overflow".into()))?;
                let opened = self.backing.open_range(abs_start, abs_end).await?;
                let skip = abs_start.saturating_sub(opened.start_offset);
                Ok(OpenedStream {
                    stream: Box::pin(take_bounded_stream(opened.stream, skip, wanted)),
                    start_offset: start,
                    validators,
                    range_supported: true,
                    name_hints,
                })
            }
            FolderPipeline::AesCopy { key, iv } => {
                let stream_pos = self
                    .substream_offset
                    .checked_add(start)
                    .ok_or_else(|| SourceError::Unexpected("7z stream offset overflow".into()))?;
                let aligned = (stream_pos / 16) * 16;
                let skip_prefix = (stream_pos - aligned) as usize;
                let seek_iv: [u8; 16] = if aligned == 0 {
                    *iv
                } else {
                    let prev_ct = self
                        .backing
                        .read_exact(self.pack_offset + aligned - 16, 16)
                        .await?;
                    prev_ct.try_into().map_err(|_| SourceError::Changed)?
                };
                let abs_ct_start = self.pack_offset.checked_add(aligned).ok_or_else(|| {
                    SourceError::Unexpected("7z ciphertext offset overflow".into())
                })?;
                let end_pos = self
                    .substream_offset
                    .checked_add(end)
                    .ok_or_else(|| SourceError::Unexpected("7z end offset overflow".into()))?;
                let end_aligned = end_pos.div_ceil(16) * 16;
                let ct_needed = end_aligned
                    .saturating_sub(aligned)
                    .min(self.pack_size.saturating_sub(aligned));
                let abs_ct_end = abs_ct_start
                    .checked_add(ct_needed)
                    .ok_or_else(|| SourceError::Unexpected("7z ciphertext end overflow".into()))?;
                let opened = self.backing.open_range(abs_ct_start, abs_ct_end).await?;
                let ct_skip = abs_ct_start.saturating_sub(opened.start_offset);
                let ct_stream = take_bounded_stream(opened.stream, ct_skip, ct_needed);

                struct AesRangeState {
                    inner: futures::stream::BoxStream<'static, Result<Bytes, SourceError>>,
                    dec: StreamingAesDecoder,
                    skip_prefix: usize,
                    remaining: u64,
                }
                let st = AesRangeState {
                    inner: Box::pin(ct_stream),
                    dec: StreamingAesDecoder::new(key, &seek_iv),
                    skip_prefix,
                    remaining: wanted,
                };
                let out_stream = stream::try_unfold(st, |mut st| async move {
                    loop {
                        if st.remaining == 0 {
                            return Ok(None);
                        }
                        match st.inner.next().await {
                            Some(Ok(chunk)) => {
                                let mut plain = st.dec.push(&chunk);
                                if plain.is_empty() {
                                    continue;
                                }
                                if st.skip_prefix > 0 {
                                    let drop_n = st.skip_prefix.min(plain.len());
                                    plain.drain(..drop_n);
                                    st.skip_prefix -= drop_n;
                                }
                                if plain.is_empty() {
                                    continue;
                                }
                                let take = (st.remaining as usize).min(plain.len());
                                plain.truncate(take);
                                st.remaining -= take as u64;
                                return Ok(Some((Bytes::from(plain), st)));
                            }
                            Some(Err(e)) => return Err(e),
                            None => return Err(SourceError::Changed),
                        }
                    }
                });
                Ok(OpenedStream {
                    stream: Box::pin(out_stream),
                    start_offset: start,
                    validators,
                    range_supported: true,
                    name_hints,
                })
            }
            FolderPipeline::Compressed { .. } => self.open(start).await,
        }
    }
}

fn take_bounded_stream(
    inner: futures::stream::BoxStream<'static, Result<Bytes, SourceError>>,
    skip: u64,
    remaining: u64,
) -> impl futures::Stream<Item = Result<Bytes, SourceError>> {
    stream::try_unfold(
        (inner, skip, remaining),
        |(mut inner, mut skip, mut remaining)| async move {
            loop {
                if remaining == 0 {
                    return Ok(None);
                }
                match inner.next().await {
                    Some(Ok(mut chunk)) => {
                        if skip > 0 {
                            let drop_n = (skip as usize).min(chunk.len());
                            chunk = chunk.slice(drop_n..);
                            skip -= drop_n as u64;
                        }
                        if chunk.is_empty() {
                            continue;
                        }
                        let take = (remaining as usize).min(chunk.len());
                        remaining -= take as u64;
                        return Ok(Some((chunk.slice(..take), (inner, skip, remaining))));
                    }
                    Some(Err(e)) => return Err(e),
                    None => return Err(SourceError::Changed),
                }
            }
        },
    )
}

// ------------------------------------------------------ Sync decompression

struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, SourceError>>,
    buf: Bytes,
    source_err: Option<SourceError>,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Bytes, SourceError>>) -> Self {
        Self {
            rx,
            buf: Bytes::new(),
            source_err: None,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        while self.buf.is_empty() {
            match self.rx.blocking_recv() {
                Some(Ok(b)) => self.buf = b,
                Some(Err(e)) => {
                    let msg = e.to_string();
                    self.source_err = Some(e);
                    return Err(io::Error::other(msg));
                }
                None => return Ok(0),
            }
        }
        let n = dst.len().min(self.buf.len());
        dst[..n].copy_from_slice(&self.buf[..n]);
        self.buf = self.buf.slice(n..);
        Ok(n)
    }
}

struct AesSyncReader<R: Read> {
    inner: R,
    dec: StreamingAesDecoder,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    raw_buf: Vec<u8>,
    remaining_out: u64,
}

impl<R: Read> AesSyncReader<R> {
    fn new(inner: R, stage: &AesStage) -> Self {
        Self {
            inner,
            dec: StreamingAesDecoder::new(&stage.key, &stage.iv),
            plain_buf: Vec::new(),
            plain_pos: 0,
            raw_buf: vec![0u8; STREAM_CHUNK],
            remaining_out: stage.out_size,
        }
    }
}

impl<R: Read> Read for AesSyncReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() || self.remaining_out == 0 {
            return Ok(0);
        }
        while self.plain_pos >= self.plain_buf.len() {
            let n = self.inner.read(&mut self.raw_buf)?;
            if n == 0 {
                return Ok(0);
            }
            self.plain_buf = self.dec.push(&self.raw_buf[..n]);
            self.plain_pos = 0;
        }
        let avail = self.plain_buf.len() - self.plain_pos;
        let take = dst
            .len()
            .min(avail)
            .min(usize::try_from(self.remaining_out).unwrap_or(usize::MAX));
        dst[..take].copy_from_slice(&self.plain_buf[self.plain_pos..self.plain_pos + take]);
        self.plain_pos += take;
        self.remaining_out -= take as u64;
        Ok(take)
    }
}

fn run_streaming_decompress(
    reader: ChannelReader,
    aes: Option<&AesStage>,
    comp: &CompressionKind,
    folder_unpack_size: u64,
    mut skip_bytes: u64,
    mut remaining_out: u64,
    out_tx: &mpsc::Sender<Result<Bytes, SourceError>>,
) -> Result<(), SourceError> {
    let mut boxed: Box<dyn Read> = match aes {
        Some(stage) => Box::new(AesSyncReader::new(reader, stage)),
        None => Box::new(reader),
    };
    let mut decoder: Box<dyn Read> = match comp {
        CompressionKind::Lzma { props, dict_size } => Box::new(
            LzmaReader::new_with_props(boxed, folder_unpack_size, *props, *dict_size, None)
                .map_err(|e| {
                    SourceError::Unsupported(format!(
                        "7z LZMA decode failed (wrong password or corrupt archive): {e}"
                    ))
                })?,
        ),
        CompressionKind::Lzma2 { dict_size } => {
            Box::new(Lzma2Reader::new(&mut boxed, *dict_size, None).take(folder_unpack_size))
        }
    };

    let mut buf = vec![0u8; STREAM_CHUNK];
    while skip_bytes > 0 {
        let want = buf
            .len()
            .min(usize::try_from(skip_bytes).unwrap_or(usize::MAX));
        let n = decoder.read(&mut buf[..want]).map_err(|e| {
            SourceError::Unsupported(format!(
                "7z decompression failed (wrong password or corrupt stream): {e}"
            ))
        })?;
        if n == 0 {
            return Err(SourceError::Changed);
        }
        skip_bytes -= n as u64;
    }

    while remaining_out > 0 {
        let want = buf
            .len()
            .min(usize::try_from(remaining_out).unwrap_or(usize::MAX));
        let n = decoder.read(&mut buf[..want]).map_err(|e| {
            SourceError::Unsupported(format!(
                "7z decompression failed (wrong password or corrupt stream): {e}"
            ))
        })?;
        if n == 0 {
            return Err(SourceError::Changed);
        }
        remaining_out -= n as u64;
        if out_tx
            .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
            .is_err()
        {
            return Ok(());
        }
    }
    Ok(())
}

fn decode_header_in_memory(
    packed: &[u8],
    pipeline: &FolderPipeline,
    unpack_size: u64,
    expected_crc: Option<u32>,
) -> Result<Vec<u8>, SourceError> {
    let target = usize::try_from(unpack_size)
        .ok()
        .filter(|&n| n <= MAX_HEADER_BYTES)
        .ok_or_else(|| SourceError::Unsupported("7z decoded header exceeds safety limit".into()))?;
    let out = match pipeline {
        FolderPipeline::Copy => {
            if packed.len() < target {
                return Err(SourceError::Unexpected("truncated 7z header".into()));
            }
            packed[..target].to_vec()
        }
        FolderPipeline::AesCopy { key, iv } => {
            let mut dec = StreamingAesDecoder::new(key, iv);
            let mut plain = dec.push(packed);
            if plain.len() < target {
                return Err(SourceError::Unsupported(
                    "wrong 7z archive password or truncated encrypted header".into(),
                ));
            }
            plain.truncate(target);
            plain
        }
        FolderPipeline::Compressed {
            aes,
            comp,
            folder_unpack_size,
        } => {
            let input_slice: Vec<u8> = if let Some(stage) = aes {
                let mut dec = StreamingAesDecoder::new(&stage.key, &stage.iv);
                let mut plain = dec.push(packed);
                let lim = usize::try_from(stage.out_size).unwrap_or(plain.len());
                plain.truncate(lim);
                plain
            } else {
                packed.to_vec()
            };
            let mut cursor = io::Cursor::new(input_slice);
            let mut out = Vec::with_capacity(target);
            match comp {
                CompressionKind::Lzma { props, dict_size } => {
                    let mut r = LzmaReader::new_with_props(
                        &mut cursor,
                        *folder_unpack_size,
                        *props,
                        *dict_size,
                        None,
                    )
                    .map_err(|e| {
                        SourceError::Unsupported(format!(
                            "wrong 7z archive password or corrupt encrypted header: {e}"
                        ))
                    })?;
                    r.read_to_end(&mut out).map_err(|e| {
                        SourceError::Unsupported(format!(
                            "wrong 7z archive password or corrupt encrypted header: {e}"
                        ))
                    })?;
                }
                CompressionKind::Lzma2 { dict_size } => {
                    let mut r =
                        Lzma2Reader::new(&mut cursor, *dict_size, None).take(*folder_unpack_size);
                    r.read_to_end(&mut out).map_err(|e| {
                        SourceError::Unsupported(format!(
                            "wrong 7z archive password or corrupt encrypted header: {e}"
                        ))
                    })?;
                }
            }
            out.truncate(target);
            out
        }
    };
    if out.len() != target {
        return Err(SourceError::Unsupported(
            "wrong 7z archive password or truncated header".into(),
        ));
    }
    if let Some(crc) = expected_crc
        && crc32fast::hash(&out) != crc
    {
        return Err(SourceError::Unsupported(
            "wrong 7z archive password (header CRC mismatch)".into(),
        ));
    }
    Ok(out)
}

// ------------------------------------------------------ 7zAES crypto

struct AesProps {
    num_cycles_power: u8,
    salt: Vec<u8>,
    iv: [u8; 16],
}

fn parse_aes_props(props: &[u8]) -> Result<AesProps, SourceError> {
    let b0 = *props
        .first()
        .ok_or_else(|| SourceError::Unexpected("empty 7zAES properties".into()))?;
    let num_cycles_power = b0 & 0x3F;
    if num_cycles_power != 0x3F && num_cycles_power > MAX_AES_CYCLES_POWER {
        return Err(SourceError::Unsupported(format!(
            "7zAES key derivation cost (2^{num_cycles_power}) exceeds safety limit"
        )));
    }
    let salt_flag = usize::from((b0 >> 7) & 1);
    let iv_flag = usize::from((b0 >> 6) & 1);
    if salt_flag == 0 && iv_flag == 0 {
        return Ok(AesProps {
            num_cycles_power,
            salt: Vec::new(),
            iv: [0u8; 16],
        });
    }
    let b1 = *props
        .get(1)
        .ok_or_else(|| SourceError::Unexpected("truncated 7zAES properties".into()))?;
    let salt_size = salt_flag + usize::from(b1 >> 4);
    let iv_size = iv_flag + usize::from(b1 & 0x0F);
    if iv_size > 16 || props.len() < 2 + salt_size + iv_size {
        return Err(SourceError::Unexpected(
            "invalid 7zAES salt/IV lengths".into(),
        ));
    }
    let salt = props[2..2 + salt_size].to_vec();
    let mut iv = [0u8; 16];
    iv[..iv_size].copy_from_slice(&props[2 + salt_size..2 + salt_size + iv_size]);
    Ok(AesProps {
        num_cycles_power,
        salt,
        iv,
    })
}

fn derive_7zaes_key(password: &str, props: &AesProps) -> [u8; 32] {
    let mut pw_utf16 = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        pw_utf16.extend_from_slice(&unit.to_le_bytes());
    }
    if props.num_cycles_power == 0x3F {
        let mut key = [0u8; 32];
        for (i, &b) in props
            .salt
            .iter()
            .chain(pw_utf16.iter())
            .take(32)
            .enumerate()
        {
            key[i] = b;
        }
        return key;
    }
    let rounds = 1u64 << props.num_cycles_power;
    let mut hasher = Sha256::new();
    for round in 0..rounds {
        if !props.salt.is_empty() {
            hasher.update(&props.salt);
        }
        if !pw_utf16.is_empty() {
            hasher.update(&pw_utf16);
        }
        hasher.update(round.to_le_bytes());
    }
    hasher.finalize().into()
}

struct StreamingAesDecoder {
    dec: cbc::Decryptor<Aes256>,
    carry: [u8; 16],
    carry_len: usize,
}

impl StreamingAesDecoder {
    fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            dec: cbc::Decryptor::<Aes256>::new(key.into(), iv.into()),
            carry: [0u8; 16],
            carry_len: 0,
        }
    }

    fn push(&mut self, mut input: &[u8]) -> Vec<u8> {
        let total = self.carry_len + input.len();
        let full_blocks = total / 16;
        let mut out = Vec::with_capacity(full_blocks * 16);

        if self.carry_len > 0 && self.carry_len + input.len() >= 16 {
            let need = 16 - self.carry_len;
            self.carry[self.carry_len..].copy_from_slice(&input[..need]);
            input = &input[need..];
            let mut block = Block::<cbc::Decryptor<Aes256>>::from(self.carry);
            self.dec.decrypt_block(&mut block);
            out.extend_from_slice(&block);
            self.carry_len = 0;
        }

        let aligned_len = (input.len() / 16) * 16;
        if aligned_len > 0 {
            let mut blocks: Vec<Block<cbc::Decryptor<Aes256>>> = input[..aligned_len]
                .as_chunks::<16>()
                .0
                .iter()
                .map(|&arr| Block::<cbc::Decryptor<Aes256>>::from(arr))
                .collect();
            self.dec.decrypt_blocks(&mut blocks);
            for b in &blocks {
                out.extend_from_slice(b);
            }
            input = &input[aligned_len..];
        }

        if !input.is_empty() {
            self.carry[self.carry_len..self.carry_len + input.len()].copy_from_slice(input);
            self.carry_len += input.len();
        }
        out
    }
}

// ------------------------------------------------------ Folder graph

async fn build_folder_pipeline(
    folder: &Folder,
    password: Option<&str>,
) -> Result<FolderPipeline, SourceError> {
    let ordered = folder.ordered_chain()?;
    let mut aes: Option<AesStage> = None;
    let mut comp: Option<CompressionKind> = None;

    for (coder, out_size) in ordered {
        match coder.codec_id.as_slice() {
            CODEC_COPY => {}
            CODEC_7ZAES => {
                if aes.is_some() {
                    return Err(SourceError::Unsupported(
                        "nested 7zAES coders are not supported".into(),
                    ));
                }
                let pw = password.ok_or_else(|| {
                    SourceError::Unsupported(
                        "7z archive is encrypted; provide a password via <meta type=\"password\">, {{password}} in filename, or --password"
                            .into(),
                    )
                })?;
                let props = parse_aes_props(&coder.properties)?;
                let iv = props.iv;
                let pw_owned = pw.to_owned();
                let key = tokio::task::spawn_blocking(move || derive_7zaes_key(&pw_owned, &props))
                    .await
                    .map_err(|e| SourceError::Unexpected(format!("7zAES KDF failed: {e}")))?;
                aes = Some(AesStage {
                    key: Arc::new(key),
                    iv,
                    out_size,
                });
            }
            CODEC_LZMA => {
                if comp.is_some() {
                    return Err(SourceError::Unsupported(
                        "chained compression codecs are not supported".into(),
                    ));
                }
                if coder.properties.len() != 5 {
                    return Err(SourceError::Unexpected(
                        "invalid 7z LZMA properties length".into(),
                    ));
                }
                let props_byte = coder.properties[0];
                let dict_size = u32::from_le_bytes(coder.properties[1..5].try_into().unwrap());
                if dict_size > MAX_LZMA_DICT_BYTES {
                    return Err(SourceError::Unsupported(format!(
                        "7z LZMA dictionary size ({dict_size} B) exceeds safety limit"
                    )));
                }
                comp = Some(CompressionKind::Lzma {
                    props: props_byte,
                    dict_size,
                });
            }
            CODEC_LZMA2 => {
                if comp.is_some() {
                    return Err(SourceError::Unsupported(
                        "chained compression codecs are not supported".into(),
                    ));
                }
                if coder.properties.len() != 1 {
                    return Err(SourceError::Unexpected(
                        "invalid 7z LZMA2 properties length".into(),
                    ));
                }
                let dict_size = decode_lzma2_dict_size(coder.properties[0])?;
                if dict_size > MAX_LZMA_DICT_BYTES {
                    return Err(SourceError::Unsupported(format!(
                        "7z LZMA2 dictionary size ({dict_size} B) exceeds safety limit"
                    )));
                }
                comp = Some(CompressionKind::Lzma2 { dict_size });
            }
            other => {
                return Err(SourceError::Unsupported(format!(
                    "unsupported 7z codec {:02x?}",
                    other
                )));
            }
        }
    }

    Ok(match (aes, comp) {
        (None, None) => FolderPipeline::Copy,
        (Some(stage), None) => FolderPipeline::AesCopy {
            key: stage.key,
            iv: stage.iv,
        },
        (aes, Some(comp)) => FolderPipeline::Compressed {
            aes,
            comp,
            folder_unpack_size: folder.final_unpack_size(),
        },
    })
}

fn decode_lzma2_dict_size(prop: u8) -> Result<u32, SourceError> {
    if prop > 40 {
        return Err(SourceError::Unexpected(
            "invalid LZMA2 property byte".into(),
        ));
    }
    if prop == 40 {
        return Ok(u32::MAX);
    }
    Ok((2u32 | u32::from(prop & 1)) << (u32::from(prop / 2) + 11))
}

// ------------------------------------------------------ Binary header parser

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, SourceError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| SourceError::Unexpected("unexpected EOF in 7z header".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], SourceError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| SourceError::Unexpected("7z header length overflow".into()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| SourceError::Unexpected("unexpected EOF in 7z header".into()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_le(&mut self) -> Result<u32, SourceError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }

    /// Reads 7z variable-length `UINT64` (`NUMBER` in `7zFormat.txt`).
    fn read_num(&mut self) -> Result<u64, SourceError> {
        let first = self.read_u8()?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8u32 {
            if (first & mask) == 0 {
                let high = u64::from(first & (mask - 1));
                return Ok(value | (high << (8 * i)));
            }
            let next = u64::from(self.read_u8()?);
            value |= next << (8 * i);
            mask >>= 1;
        }
        Ok(value)
    }

    fn read_usize(&mut self) -> Result<usize, SourceError> {
        usize::try_from(self.read_num()?)
            .map_err(|_| SourceError::Unexpected("7z header integer exceeds usize".into()))
    }

    fn read_bitvec(&mut self, count: usize) -> Result<Vec<bool>, SourceError> {
        let byte_len = count.div_ceil(8);
        let raw = self.read_bytes(byte_len)?;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            out.push((raw[i / 8] & (0x80 >> (i & 7))) != 0);
        }
        Ok(out)
    }

    fn read_all_or_bitvec(&mut self, count: usize) -> Result<Vec<bool>, SourceError> {
        let all = self.read_u8()?;
        if all != 0 {
            Ok(vec![true; count])
        } else {
            self.read_bitvec(count)
        }
    }

    fn read_digests(&mut self, count: usize) -> Result<Vec<Option<u32>>, SourceError> {
        let defined = self.read_all_or_bitvec(count)?;
        let mut out = Vec::with_capacity(count);
        for is_def in defined {
            out.push(if is_def {
                Some(self.read_u32_le()?)
            } else {
                None
            });
        }
        Ok(out)
    }
}

struct Coder {
    codec_id: Vec<u8>,
    properties: Vec<u8>,
    num_in: usize,
    num_out: usize,
}

struct SubStreamInfo {
    size: u64,
    crc: Option<u32>,
}

struct Folder {
    coders: Vec<Coder>,
    bind_pairs: Vec<(usize, usize)>,
    num_packed_streams: usize,
    unpack_sizes: Vec<u64>,
    crc: Option<u32>,
    substreams: Vec<SubStreamInfo>,
}

impl Folder {
    fn final_out_index(&self) -> Result<usize, SourceError> {
        let total_out: usize = self.coders.iter().map(|c| c.num_out).sum();
        let bound_out: HashSet<usize> = self.bind_pairs.iter().map(|&(_, out_i)| out_i).collect();
        let unbound: Vec<usize> = (0..total_out).filter(|i| !bound_out.contains(i)).collect();
        if unbound.len() != 1 {
            return Err(SourceError::Unsupported(
                "7z folder must have exactly one unbound output stream".into(),
            ));
        }
        Ok(unbound[0])
    }

    fn final_unpack_size(&self) -> u64 {
        self.final_out_index()
            .ok()
            .and_then(|i| self.unpack_sizes.get(i).copied())
            .unwrap_or(0)
    }

    /// Resolves `bind_pairs` into an execution order from packed input coder
    /// first to final uncompressed output coder last.
    fn ordered_chain(&self) -> Result<Vec<(&Coder, u64)>, SourceError> {
        if self.coders.iter().any(|c| c.num_in != 1 || c.num_out != 1) {
            return Err(SourceError::Unsupported(
                "complex multi-stream 7z coders are not supported".into(),
            ));
        }
        let mut cur = self.final_out_index()?;
        let mut visited = HashSet::new();
        let mut chain_rev = Vec::new();
        while visited.insert(cur) {
            let coder = self
                .coders
                .get(cur)
                .ok_or_else(|| SourceError::Unexpected("7z coder index out of bounds".into()))?;
            let out_sz = *self
                .unpack_sizes
                .get(cur)
                .ok_or_else(|| SourceError::Unexpected("7z missing coder unpack size".into()))?;
            chain_rev.push((coder, out_sz));
            if let Some(&(_, prev_out)) = self.bind_pairs.iter().find(|&&(in_i, _)| in_i == cur) {
                cur = prev_out;
            } else {
                break;
            }
        }
        if chain_rev.len() != self.coders.len() {
            return Err(SourceError::Unexpected(
                "disconnected or cyclic 7z coder bind pairs".into(),
            ));
        }
        chain_rev.reverse();
        Ok(chain_rev)
    }
}

struct StreamsInfo {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folders: Vec<Folder>,
}

struct FileMeta {
    name: String,
    is_empty_stream: bool,
}

struct FilesInfo {
    files: Vec<FileMeta>,
}

fn skip_archive_properties(cur: &mut Cursor<'_>) -> Result<(), SourceError> {
    loop {
        let id = cur.read_u8()?;
        if id == K_END {
            return Ok(());
        }
        let sz = cur.read_usize()?;
        let _ = cur.read_bytes(sz)?;
    }
}

fn parse_streams_info(cur: &mut Cursor<'_>) -> Result<StreamsInfo, SourceError> {
    let mut pack_pos = 0u64;
    let mut pack_sizes = Vec::new();
    let mut folders = Vec::new();

    let mut id = cur.read_u8()?;
    if id == K_PACK_INFO {
        pack_pos = cur.read_num()?;
        let num_pack = cur.read_usize()?;
        if num_pack > MAX_FILES_IN_ARCHIVE {
            return Err(SourceError::Unsupported("too many 7z pack streams".into()));
        }
        loop {
            let pid = cur.read_u8()?;
            match pid {
                K_END => break,
                K_SIZE => {
                    pack_sizes = Vec::with_capacity(num_pack);
                    for _ in 0..num_pack {
                        pack_sizes.push(cur.read_num()?);
                    }
                }
                K_CRC => {
                    let _ = cur.read_digests(num_pack)?;
                }
                other => {
                    return Err(SourceError::Unexpected(format!(
                        "unexpected 7z PackInfo property 0x{other:02x}"
                    )));
                }
            }
        }
        id = cur.read_u8()?;
    }

    if id == K_UNPACK_INFO {
        let fid = cur.read_u8()?;
        if fid != K_FOLDER {
            return Err(SourceError::Unexpected("expected 7z kFolder".into()));
        }
        let num_folders = cur.read_usize()?;
        if num_folders > MAX_FILES_IN_ARCHIVE {
            return Err(SourceError::Unsupported("too many 7z folders".into()));
        }
        let external = cur.read_u8()?;
        if external != 0 {
            return Err(SourceError::Unsupported(
                "external 7z folder definitions are not supported".into(),
            ));
        }
        folders = Vec::with_capacity(num_folders);
        for _ in 0..num_folders {
            let num_coders = cur.read_usize()?;
            if num_coders == 0 || num_coders > 16 {
                return Err(SourceError::Unsupported("invalid 7z coder count".into()));
            }
            let mut coders = Vec::with_capacity(num_coders);
            let mut total_in = 0usize;
            let mut total_out = 0usize;
            for _ in 0..num_coders {
                let flags = cur.read_u8()?;
                let id_size = usize::from(flags & 0x0F);
                let is_complex = (flags & 0x10) != 0;
                let has_attrs = (flags & 0x20) != 0;
                let codec_id = cur.read_bytes(id_size)?.to_vec();
                let (num_in, num_out) = if is_complex {
                    (cur.read_usize()?, cur.read_usize()?)
                } else {
                    (1, 1)
                };
                let properties = if has_attrs {
                    let psz = cur.read_usize()?;
                    cur.read_bytes(psz)?.to_vec()
                } else {
                    Vec::new()
                };
                total_in += num_in;
                total_out += num_out;
                coders.push(Coder {
                    codec_id,
                    properties,
                    num_in,
                    num_out,
                });
            }
            let num_bind_pairs = total_out.saturating_sub(1);
            let mut bind_pairs = Vec::with_capacity(num_bind_pairs);
            for _ in 0..num_bind_pairs {
                bind_pairs.push((cur.read_usize()?, cur.read_usize()?));
            }
            let num_packed_streams = total_in
                .checked_sub(num_bind_pairs)
                .ok_or_else(|| SourceError::Unexpected("invalid 7z bind pairs".into()))?;
            if num_packed_streams > 1 {
                for _ in 0..num_packed_streams {
                    let _ = cur.read_usize()?;
                }
            }
            folders.push(Folder {
                coders,
                bind_pairs,
                num_packed_streams,
                unpack_sizes: Vec::new(),
                crc: None,
                substreams: Vec::new(),
            });
        }

        let sz_id = cur.read_u8()?;
        if sz_id != K_CODERS_UNPACK_SIZE {
            return Err(SourceError::Unexpected(
                "expected 7z kCodersUnPackSize".into(),
            ));
        }
        for folder in &mut folders {
            let total_out: usize = folder.coders.iter().map(|c| c.num_out).sum();
            folder.unpack_sizes = Vec::with_capacity(total_out);
            for _ in 0..total_out {
                folder.unpack_sizes.push(cur.read_num()?);
            }
        }

        loop {
            let uid = cur.read_u8()?;
            match uid {
                K_END => break,
                K_CRC => {
                    let crcs = cur.read_digests(folders.len())?;
                    for (f, crc) in folders.iter_mut().zip(crcs) {
                        f.crc = crc;
                    }
                }
                other => {
                    return Err(SourceError::Unexpected(format!(
                        "unexpected 7z UnPackInfo property 0x{other:02x}"
                    )));
                }
            }
        }
        id = cur.read_u8()?;
    }

    // Default: one substream per folder.
    let mut num_substreams = vec![1usize; folders.len()];
    if id == K_SUB_STREAMS_INFO {
        let mut explicit_sizes: Vec<Vec<u64>> = Vec::new();
        let mut explicit_crcs: Option<Vec<Option<u32>>> = None;
        loop {
            let sid = cur.read_u8()?;
            match sid {
                K_END => break,
                K_NUM_UNPACK_STREAM => {
                    for slot in &mut num_substreams {
                        *slot = cur.read_usize()?;
                    }
                }
                K_SIZE => {
                    explicit_sizes = Vec::with_capacity(folders.len());
                    for (folder, &count) in folders.iter().zip(&num_substreams) {
                        let mut list = Vec::with_capacity(count);
                        let mut sum = 0u64;
                        for _ in 0..count.saturating_sub(1) {
                            let s = cur.read_num()?;
                            sum = sum.checked_add(s).ok_or_else(|| {
                                SourceError::Unexpected("7z substream size overflow".into())
                            })?;
                            list.push(s);
                        }
                        if count > 0 {
                            let total = folder.final_unpack_size();
                            let last = total.checked_sub(sum).ok_or_else(|| {
                                SourceError::Unexpected("7z substream sizes exceed folder".into())
                            })?;
                            list.push(last);
                        }
                        explicit_sizes.push(list);
                    }
                }
                K_CRC => {
                    let crc_count: usize = folders
                        .iter()
                        .zip(&num_substreams)
                        .map(|(f, &n)| if n == 1 && f.crc.is_some() { 0 } else { n })
                        .sum();
                    explicit_crcs = Some(cur.read_digests(crc_count)?);
                }
                other => {
                    return Err(SourceError::Unexpected(format!(
                        "unexpected 7z SubStreamsInfo property 0x{other:02x}"
                    )));
                }
            }
        }
        let mut crc_iter = explicit_crcs.unwrap_or_default().into_iter();
        for (fi, folder) in folders.iter_mut().enumerate() {
            let count = num_substreams[fi];
            let sizes: Vec<u64> = if !explicit_sizes.is_empty() {
                explicit_sizes[fi].clone()
            } else if count == 1 {
                vec![folder.final_unpack_size()]
            } else {
                vec![0; count]
            };
            folder.substreams = Vec::with_capacity(count);
            for sz in sizes {
                let crc = if count == 1 && folder.crc.is_some() {
                    folder.crc
                } else {
                    crc_iter.next().flatten()
                };
                folder.substreams.push(SubStreamInfo { size: sz, crc });
            }
        }
        id = cur.read_u8()?;
    } else {
        for folder in &mut folders {
            folder.substreams = vec![SubStreamInfo {
                size: folder.final_unpack_size(),
                crc: folder.crc,
            }];
        }
    }

    if id != K_END {
        return Err(SourceError::Unexpected(format!(
            "expected 7z kEnd at end of StreamsInfo, got 0x{id:02x}"
        )));
    }
    Ok(StreamsInfo {
        pack_pos,
        pack_sizes,
        folders,
    })
}

fn parse_files_info(cur: &mut Cursor<'_>) -> Result<FilesInfo, SourceError> {
    let num_files = cur.read_usize()?;
    if num_files > MAX_FILES_IN_ARCHIVE {
        return Err(SourceError::Unsupported(
            "too many files in 7z archive".into(),
        ));
    }
    let mut empty_streams = vec![false; num_files];
    let mut names = vec![String::new(); num_files];

    loop {
        let pid = cur.read_u8()?;
        if pid == K_END {
            break;
        }
        let size = cur.read_usize()?;
        let payload = cur.read_bytes(size)?;
        let mut pcur = Cursor::new(payload);
        match pid {
            K_EMPTY_STREAM => {
                empty_streams = pcur.read_bitvec(num_files)?;
            }
            K_EMPTY_FILE | K_ANTI => {
                // Only non-empty streams are transferred; directories and
                // 0-byte empty entries are skipped via `empty_streams`.
            }
            K_NAME => {
                let external = pcur.read_u8()?;
                if external != 0 {
                    return Err(SourceError::Unsupported(
                        "external 7z file names are not supported".into(),
                    ));
                }
                let raw = &payload[1..];
                if raw.len() % 2 != 0 {
                    return Err(SourceError::Unexpected(
                        "odd byte length in 7z UTF-16LE names".into(),
                    ));
                }
                let mut units = Vec::new();
                let mut idx = 0usize;
                for pair in raw.as_chunks::<2>().0 {
                    let u = u16::from_le_bytes(*pair);
                    if u == 0 {
                        if idx < num_files {
                            names[idx] = String::from_utf16_lossy(&units);
                            idx += 1;
                        }
                        units.clear();
                    } else {
                        units.push(u);
                    }
                }
            }
            _ => {
                // Timestamps, attributes, comments, dummy padding: ignored.
            }
        }
    }

    let files = names
        .into_iter()
        .zip(empty_streams)
        .map(|(name, is_empty_stream)| FileMeta {
            name,
            is_empty_stream,
        })
        .collect();
    Ok(FilesInfo { files })
}

fn split_archive_path(raw: &str) -> (Vec<String>, String) {
    let mut parts: Vec<String> = raw
        .split(['/', '\\'])
        .map(str::trim)
        .filter(|c| !c.is_empty() && *c != "." && *c != "..")
        .map(ToOwned::to_owned)
        .collect();
    let name = parts.pop().unwrap_or_default();
    (parts, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockModeEncrypt;
    use futures::TryStreamExt;

    struct MemSource(Vec<u8>);

    #[async_trait]
    impl ByteSource for MemSource {
        async fn open(&self, offset: u64) -> Result<OpenedStream, SourceError> {
            let start = (offset as usize).min(self.0.len());
            let chunks: Vec<Result<Bytes, SourceError>> = self.0[start..]
                .chunks(1024)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            Ok(OpenedStream {
                stream: Box::pin(stream::iter(chunks)),
                start_offset: start as u64,
                validators: Validators {
                    size: Some(self.0.len() as u64),
                    ..Default::default()
                },
                range_supported: true,
                name_hints: NameHints::default(),
            })
        }
    }

    fn write_num(out: &mut Vec<u8>, val: u64) {
        if val < 0x80 {
            out.push(val as u8);
            return;
        }
        let mut extra = 1u32;
        while extra < 8 && val >= (1u64 << (7 * (extra + 1))) {
            extra += 1;
        }
        if extra == 8 {
            out.push(0xFF);
            out.extend_from_slice(&val.to_le_bytes());
        } else {
            let mask = !((1u8 << (8 - extra)) - 1);
            let high = (val >> (8 * extra)) as u8;
            out.push(mask | high);
            for i in 0..extra {
                out.push(((val >> (8 * i)) & 0xFF) as u8);
            }
        }
    }

    fn encrypt_7zaes(
        password: &str,
        salt: &[u8],
        iv: [u8; 16],
        plain: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        // Low cycle power (2^6 = 64) keeps unit tests instant while exercising
        // the exact same SHA-256 + AES-256-CBC path as 2^19.
        let props = AesProps {
            num_cycles_power: 6,
            salt: salt.to_vec(),
            iv,
        };
        let key = derive_7zaes_key(password, &props);
        let padded_len = plain.len().div_ceil(16).max(1) * 16;
        let mut padded = vec![0u8; padded_len];
        padded[..plain.len()].copy_from_slice(plain);

        let mut enc = cbc::Encryptor::<Aes256>::new((&key).into(), (&iv).into());
        let mut blocks: Vec<Block<cbc::Encryptor<Aes256>>> = padded
            .as_chunks::<16>()
            .0
            .iter()
            .map(|&arr| Block::<cbc::Encryptor<Aes256>>::from(arr))
            .collect();
        enc.encrypt_blocks(&mut blocks);
        let mut ct = Vec::with_capacity(padded_len);
        for b in &blocks {
            ct.extend_from_slice(b);
        }

        // Encode 7zAES coder properties.
        let mut prop_bytes = Vec::new();
        let b0 = props.num_cycles_power | (if !salt.is_empty() { 0x80 } else { 0 }) | 0x40; // IV present
        prop_bytes.push(b0);
        let salt_part = if salt.is_empty() {
            0
        } else {
            (salt.len() - 1) as u8
        };
        let iv_part = 15u8; // 16 - 1
        prop_bytes.push((salt_part << 4) | iv_part);
        prop_bytes.extend_from_slice(salt);
        prop_bytes.extend_from_slice(&iv);
        (ct, prop_bytes)
    }

    /// Builds a valid `.7z` archive in memory (store or `7zAES` encrypted store,
    /// optionally with an encrypted `kEncodedHeader`).
    fn build_store_7z(
        file_name: &str,
        payload: &[u8],
        password: Option<&str>,
        encrypt_header: bool,
    ) -> Vec<u8> {
        let salt = b"salty";
        let data_iv = [0x11u8; 16];
        let (packed_data, data_aes_props) = match password {
            Some(pw) => {
                let (ct, props) = encrypt_7zaes(pw, salt, data_iv, payload);
                (ct, Some(props))
            }
            None => (payload.to_vec(), None),
        };

        // Build plain `kHeader`.
        let mut hdr = Vec::new();
        hdr.push(K_HEADER);
        hdr.push(K_MAIN_STREAMS_INFO);
        hdr.push(K_PACK_INFO);
        write_num(&mut hdr, 0); // pack_pos
        write_num(&mut hdr, 1); // num_pack_streams
        hdr.push(K_SIZE);
        write_num(&mut hdr, packed_data.len() as u64);
        hdr.push(K_END);

        hdr.push(K_UNPACK_INFO);
        hdr.push(K_FOLDER);
        write_num(&mut hdr, 1); // num_folders
        hdr.push(0); // external = 0
        write_num(&mut hdr, 1); // num_coders
        if let Some(props) = &data_aes_props {
            hdr.push((CODEC_7ZAES.len() as u8) | 0x20);
            hdr.extend_from_slice(CODEC_7ZAES);
            write_num(&mut hdr, props.len() as u64);
            hdr.extend_from_slice(props);
        } else {
            hdr.push(CODEC_COPY.len() as u8);
            hdr.extend_from_slice(CODEC_COPY);
        }
        hdr.push(K_CODERS_UNPACK_SIZE);
        write_num(&mut hdr, payload.len() as u64);
        hdr.push(K_CRC);
        hdr.push(1); // all defined
        hdr.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
        hdr.push(K_END); // end UnPackInfo
        hdr.push(K_END); // end MainStreamsInfo

        hdr.push(K_FILES_INFO);
        write_num(&mut hdr, 1);
        hdr.push(K_NAME);
        let mut name_buf = vec![0u8]; // external = 0
        for u in file_name.encode_utf16() {
            name_buf.extend_from_slice(&u.to_le_bytes());
        }
        name_buf.extend_from_slice(&0u16.to_le_bytes());
        write_num(&mut hdr, name_buf.len() as u64);
        hdr.extend_from_slice(&name_buf);
        hdr.push(K_END); // end FilesInfo
        hdr.push(K_END); // end Header

        let mut body = packed_data;
        let end_header = if let (Some(pw), true) = (password, encrypt_header) {
            let hdr_pos = body.len() as u64;
            let hdr_iv = [0x22u8; 16];
            let (enc_hdr, hdr_props) = encrypt_7zaes(pw, b"hdr", hdr_iv, &hdr);
            body.extend_from_slice(&enc_hdr);

            let mut eh = Vec::new();
            eh.push(K_ENCODED_HEADER);
            eh.push(K_PACK_INFO);
            write_num(&mut eh, hdr_pos);
            write_num(&mut eh, 1);
            eh.push(K_SIZE);
            write_num(&mut eh, enc_hdr.len() as u64);
            eh.push(K_END);
            eh.push(K_UNPACK_INFO);
            eh.push(K_FOLDER);
            write_num(&mut eh, 1);
            eh.push(0);
            write_num(&mut eh, 1);
            eh.push((CODEC_7ZAES.len() as u8) | 0x20);
            eh.extend_from_slice(CODEC_7ZAES);
            write_num(&mut eh, hdr_props.len() as u64);
            eh.extend_from_slice(&hdr_props);
            eh.push(K_CODERS_UNPACK_SIZE);
            write_num(&mut eh, hdr.len() as u64);
            eh.push(K_CRC);
            eh.push(1);
            eh.extend_from_slice(&crc32fast::hash(&hdr).to_le_bytes());
            eh.push(K_END);
            eh.push(K_END);
            eh
        } else {
            hdr
        };

        let next_header_offset = body.len() as u64;
        let next_header_size = end_header.len() as u64;
        let next_header_crc = crc32fast::hash(&end_header);

        let mut start_hdr_body = Vec::with_capacity(20);
        start_hdr_body.extend_from_slice(&next_header_offset.to_le_bytes());
        start_hdr_body.extend_from_slice(&next_header_size.to_le_bytes());
        start_hdr_body.extend_from_slice(&next_header_crc.to_le_bytes());
        let start_crc = crc32fast::hash(&start_hdr_body);

        let mut out = Vec::with_capacity(32 + body.len() + end_header.len());
        out.extend_from_slice(&SEVENZ_MAGIC);
        out.extend_from_slice(&[0x00, 0x04]);
        out.extend_from_slice(&start_crc.to_le_bytes());
        out.extend_from_slice(&start_hdr_body);
        out.extend_from_slice(&body);
        out.extend_from_slice(&end_header);
        out
    }

    async fn read_all(src: &dyn ByteSource, offset: u64) -> Vec<u8> {
        let opened = src.open(offset).await.unwrap();
        let chunks: Vec<Bytes> = opened.stream.try_collect().await.unwrap();
        chunks.concat()
    }

    async fn read_range(src: &dyn ByteSource, start: u64, end: u64) -> Vec<u8> {
        let opened = src.open_range(start, end).await.unwrap();
        assert_eq!(opened.start_offset, start);
        let chunks: Vec<Bytes> = opened.stream.try_collect().await.unwrap();
        chunks.concat()
    }

    #[test]
    fn volume_and_password_helpers_parse_cleanly() {
        assert_eq!(
            split_7z_volume("Street.Fighter.2026.7z.001"),
            Some(("street.fighter.2026.7z".into(), 1))
        );
        assert_eq!(
            split_7z_volume("Movie.7Z.019"),
            Some(("movie.7z".into(), 19))
        );
        assert_eq!(split_7z_volume("Movie.7z.000"), None);
        assert_eq!(split_7z_volume("Movie.mkv"), None);
        assert!(is_par2_file("Movie.vol000+001.par2"));
        assert!(is_par2_file("Movie.PAR2"));
        assert!(!is_par2_file("Movie.7z.001"));

        let meta = vec![("password".into(), "from-meta".into())];
        assert_eq!(
            extract_nzb_password(&meta, "Movie{{from-name}}.nzb", Some("from-cli")).as_deref(),
            Some("from-cli")
        );
        assert_eq!(
            extract_nzb_password(&meta, "Movie{{from-name}}.nzb", None).as_deref(),
            Some("from-meta")
        );
        assert_eq!(
            extract_nzb_password(&[], "Movie{{from-name}}.nzb", None).as_deref(),
            Some("from-name")
        );
    }

    #[tokio::test]
    async fn encrypted_split_7z_supports_streaming_and_random_access_seek() {
        let payload: Vec<u8> = (0..123_457u32)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        let archive_bytes =
            build_store_7z("Dir/Pelicula.2026.mkv", &payload, Some("s3cr3t-pass"), true);

        // Slice into 3 uneven multi-volume chunks (.7z.001, .7z.002, .7z.003).
        let cut1 = archive_bytes.len() / 3;
        let cut2 = (archive_bytes.len() * 2) / 3;
        let v1 = archive_bytes[..cut1].to_vec();
        let v2 = archive_bytes[cut1..cut2].to_vec();
        let v3 = archive_bytes[cut2..].to_vec();
        let concat = Arc::new(
            ConcatByteSource::new(vec![
                VolumeSlice {
                    head_cache: v1[..64.min(v1.len())].to_vec(),
                    size: v1.len() as u64,
                    source: Arc::new(MemSource(v1)),
                    nzb: None,
                    offset: 0,
                },
                VolumeSlice {
                    head_cache: Vec::new(),
                    size: v2.len() as u64,
                    source: Arc::new(MemSource(v2)),
                    nzb: None,
                    offset: 0,
                },
                VolumeSlice {
                    head_cache: Vec::new(),
                    size: v3.len() as u64,
                    source: Arc::new(MemSource(v3)),
                    nzb: None,
                    offset: 0,
                },
            ])
            .unwrap(),
        );

        // Wrong password and missing password must fail with clear Unsupported error.
        let err_missing = SevenZipArchive::open(Arc::clone(&concat), None).await;
        assert!(matches!(err_missing, Err(SourceError::Unsupported(_))));
        let err_wrong = SevenZipArchive::open(Arc::clone(&concat), Some("wrong")).await;
        assert!(matches!(err_wrong, Err(SourceError::Unsupported(_))));

        // Correct password opens cleanly and supports full streaming + arbitrary CBC seek.
        let arc = SevenZipArchive::open(concat, Some("s3cr3t-pass"))
            .await
            .unwrap();
        assert_eq!(arc.entries.len(), 1);
        let entry = &arc.entries[0];
        assert_eq!(entry.name, "Pelicula.2026.mkv");
        assert_eq!(entry.path, vec!["Dir".to_string()]);
        assert_eq!(entry.size, payload.len() as u64);

        let full = read_all(entry.source.as_ref(), 0).await;
        assert_eq!(full, payload);

        // Verify CBC random-access seek across non-16-byte-aligned and cross-volume offsets!
        for off in [
            1u64,
            15,
            16,
            17,
            1023,
            41_153,
            82_305,
            payload.len() as u64 - 17,
        ] {
            let tail = read_all(entry.source.as_ref(), off).await;
            assert_eq!(
                tail,
                payload[off as usize..],
                "seek mismatch at offset {off}"
            );
        }

        // Verify bounded `open_range` slices (as used by binary deduplication) across
        // AES block and split-volume boundaries without streaming to EOF.
        for (start, end) in [
            (0u64, 64u64),
            (17, 1_041),
            (41_140, 41_300),
            (82_290, 82_500),
            (payload.len() as u64 - 64, payload.len() as u64 + 100),
        ] {
            let clamped = (end as usize).min(payload.len());
            let slice = read_range(entry.source.as_ref(), start, end).await;
            assert_eq!(
                slice,
                payload[start as usize..clamped],
                "open_range mismatch at {start}..{end}"
            );
        }
    }

    #[tokio::test]
    async fn unencrypted_7z_store_streams_and_seeks() {
        let payload: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let archive_bytes = build_store_7z("Sample.mkv", &payload, None, false);
        let concat = Arc::new(
            ConcatByteSource::new(vec![VolumeSlice {
                head_cache: archive_bytes[..64].to_vec(),
                size: archive_bytes.len() as u64,
                source: Arc::new(MemSource(archive_bytes)),
                nzb: None,
                offset: 0,
            }])
            .unwrap(),
        );
        let arc = SevenZipArchive::open(concat, None).await.unwrap();
        assert_eq!(arc.entries.len(), 1);
        assert_eq!(read_all(arc.entries[0].source.as_ref(), 0).await, payload);
        assert_eq!(
            read_all(arc.entries[0].source.as_ref(), 12_345).await,
            payload[12_345..]
        );
        assert_eq!(
            read_range(arc.entries[0].source.as_ref(), 12_345, 16_789).await,
            payload[12_345..16_789]
        );
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        (0..bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn decodes_real_7zip_store_split_solid_lzma2_and_lzma1_fixtures() {
        // Real archives produced by official 7-Zip (`-pTestPass123 -mhe=on`):
        // 1) Multi-volume split `-mx=0` (store + 7zAES + encrypted header)
        let v1 = decode_hex(
            "377abcaf271c0004edee43c370010000000000002f00000000000000548d1a6295b50355ab19421a220d80080ae359bba4d7e2f109c3447c2c6e106bd096543a02ffeb9e04e3b747bf6459a0876701ff42fb560397c17a262718d0be920f9985987c1f0a0183c9fd84fc08b64d92b6a61db50cdb037c2695ab6f36694c0490eb6156b5f295305daaa2762c4a6129bf5815f90bf3eb0a3eba16c6d23f80bf7809",
        );
        let v2 = decode_hex(
            "881c7cfec8605d39fbf4d23aa107d2d087f6bc9b61473be8d7b20ec0ff108b05a84b9149d72cd1ca494ed5198ee20eae6e1be764bd34087594a6bd2c3890ea61c87b2e4fdc2ea82e167131329bf626d66c65ec03ee5920d62ec5ab2dfc7a0f43474d3f3a108b6932c4eb8fb8487740c6a59aaf2131aa16cf228bbcb444ceeea035501cbbbea595496f3396e298913b5b06cd37e447bea0b035853e731b922218",
        );
        let v3 = decode_hex(
            "227f7f3ec842d5f1eff76146e85f94c616993efe5da3408063e712e8025a2168f25cb51d2f6954fcb63e9093a25de4c03c039f04493e045e031c658999c4413add30689b5155179006db08eedeb7222b1706810001097000070b0100012406f1070112530fd3b685ce0bcd93f26fdf66ef598c7ba60c6a0a0114e2c7940000",
        );
        let expected_movie =
            "MatroskaHeader-Hello-UsenetHD-Store-Payload-0123456789-ABCDEF!".repeat(4);

        let split = Arc::new(
            ConcatByteSource::new(vec![
                VolumeSlice {
                    head_cache: v1[..64].to_vec(),
                    size: v1.len() as u64,
                    source: Arc::new(MemSource(v1)),
                    nzb: None,
                    offset: 0,
                },
                VolumeSlice {
                    head_cache: Vec::new(),
                    size: v2.len() as u64,
                    source: Arc::new(MemSource(v2)),
                    nzb: None,
                    offset: 0,
                },
                VolumeSlice {
                    head_cache: Vec::new(),
                    size: v3.len() as u64,
                    source: Arc::new(MemSource(v3)),
                    nzb: None,
                    offset: 0,
                },
            ])
            .unwrap(),
        );
        let arc = SevenZipArchive::open(split, Some("TestPass123"))
            .await
            .unwrap();
        assert_eq!(arc.entries.len(), 1);
        assert_eq!(arc.entries[0].name, "movie.mkv");
        assert_eq!(
            read_all(arc.entries[0].source.as_ref(), 0).await,
            expected_movie.as_bytes()
        );
        // Verify O(1) CBC seek inside official 7-Zip encrypted split archive!
        assert_eq!(
            read_all(arc.entries[0].source.as_ref(), 77).await,
            &expected_movie.as_bytes()[77..]
        );

        // 2) Official 7-Zip solid multi-file `-mx=5` (LZMA2 + 7zAES + LZMA-compressed encrypted header)
        let solid_bytes = decode_hex(
            "377abcaf271c00046f25605600010000000000003e00000000000000f0e5c7ed3fc4adfab1e7fe11f4d15e5132899b65f79ffeb10ac0858e381e6107f44c198584430b58f2ffbd321c46bc1a07b2b17f46a67ee1ae59b7c28c987e6ee088a94dee5a593e3517822a4635a94beeb0c5ddcb46fbc0cc4b654d6da6bffb1d0bb32d5f25a15a6b5413f82a3da17fc21447ce31b58c607a4dc7726cce1a58062544f18c360d01bd65c2632ff6ce5b067ba7702c2cf2be132b15281ec630ec905583590da7f4c1ea016e92f7afa2524fa97a7fbb0e440634cc080bd70c1705bbe7e1e4cd409d9060ddf8eddce020179bb3c6b6b623337f337673e79ea8dc6ba708bf73b14ab0bb5ca3d1c755157567655420fc1b2168d187370a53a17e775d58a1d1571706700109809000070b0100022406f1070112530fbbae8c030ab817c05f3650994490274923030101055d0010000001000c8082809e0a011e5a535d0000",
        );
        let expected_alpha =
            "Alpha solid file contents repeated repeated repeated 1234567890".repeat(3);
        let expected_beta = "Beta second solid file inside LZMA2+7zAES folder 9876543210".repeat(3);
        let solid_src = Arc::new(
            ConcatByteSource::new(vec![VolumeSlice {
                head_cache: solid_bytes[..64].to_vec(),
                size: solid_bytes.len() as u64,
                source: Arc::new(MemSource(solid_bytes)),
                nzb: None,
                offset: 0,
            }])
            .unwrap(),
        );
        let solid = SevenZipArchive::open(solid_src, Some("TestPass123"))
            .await
            .unwrap();
        assert_eq!(solid.entries.len(), 2);
        assert_eq!(solid.entries[0].name, "alpha.txt");
        assert_eq!(solid.entries[1].name, "beta.txt");
        assert_eq!(
            read_all(solid.entries[0].source.as_ref(), 0).await,
            expected_alpha.as_bytes()
        );
        assert_eq!(
            read_all(solid.entries[1].source.as_ref(), 0).await,
            expected_beta.as_bytes()
        );

        // 3) Official 7-Zip `-m0=LZMA` (LZMA1 + 7zAES + encrypted header)
        let lzma1_bytes = decode_hex(
            "377abcaf271c000408c942d6c0000000000000002f000000000000003c220c7ff1f9108e18114329de19e03c1b06a14976ad7a058b44a12918951f87e64c2154bbadf8bc2f3a9a1592ad3a5f3c87b8b545fd54cde9b328aff28567d5e47e3507bec424605889c7b0b03234013f01897f19dfacc8d958cb1a008484c55ee5bd8a9458a168f54fdc0e2b7eb73668faef2c1f9ed6b0003d01b8799943d465802c06c550d625e15883ea05c5b557b76de7f1a0c6867bb7546c5357b2a0bea78cca26736ea14a87ba9a358b64efb1d086644cc8c4f073c6bdc11178815b5642b06d1a1706400109808000070b0100012406f1070112530f2315c41c6e99097e07954e29dc9922bd0c7a0a01a3c5e75e0000",
        );
        let lzma1_src = Arc::new(
            ConcatByteSource::new(vec![VolumeSlice {
                head_cache: lzma1_bytes[..64].to_vec(),
                size: lzma1_bytes.len() as u64,
                source: Arc::new(MemSource(lzma1_bytes)),
                nzb: None,
                offset: 0,
            }])
            .unwrap(),
        );
        let lzma1 = SevenZipArchive::open(lzma1_src, Some("TestPass123"))
            .await
            .unwrap();
        assert_eq!(lzma1.entries.len(), 1);
        assert_eq!(lzma1.entries[0].name, "alpha.txt");
        assert_eq!(
            read_all(lzma1.entries[0].source.as_ref(), 0).await,
            expected_alpha.as_bytes()
        );
    }
}
