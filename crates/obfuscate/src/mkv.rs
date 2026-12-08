//! Safe, exact-length, in-place streaming Matroska/WebM (EBML) metadata
//! sanitizer.
//!
//! Strips identifying container metadata that `ffprobe` and header scanners
//! read while keeping **every audio, video, subtitle track, embedded font,
//! chapter, seek index (`SeekHead`/`Cues`) and `Cluster` payload bit-for-bit
//! untouched**:
//!
//! * `Info` (`0x1549A966`):
//!   - `Title` (`0x7BA9`) and `DateUTC` (`0x4461`) → replaced in-place with
//!     exact-length `EBML Void` (`0xEC`).
//!   - `MuxingApp` (`0x4D80`) and `WritingApp` (`0x5741`) → overwritten
//!     in-place with generic ASCII (`"mkv"` + spaces) of the exact same length
//!     (both elements are mandatory in Matroska v1–v4).
//!   - `SegmentUID` (`0x73A4`, 16 bytes) → replaced with a deterministic
//!     per-job random 128-bit UID, unless the file is a linked multi-segment
//!     MKV (`PrevUID` / `NextUID` / `SegmentFamily` present).
//!   - `CRC-32` (`0xBF`) → recalculated over the sanitized `Info` payload
//!     (RFC 8794 §6.2, little-endian IEEE CRC-32).
//! * `Tags` (`0x1254C367`):
//!   - Identifying `SimpleTag` entries (`TITLE`, `COMMENT`, `ENCODER`,
//!     `_STATISTICS_WRITING_APP`, `_STATISTICS_WRITING_DATE_UTC`, `IMDB`,
//!     `TMDB`, etc.) → replaced in-place with exact-length `EBML Void`
//!     (`0xEC`), while preserving harmless numeric track statistics (`BPS`,
//!     `DURATION`, `NUMBER_OF_FRAMES`, `NUMBER_OF_BYTES`, `_STATISTICS_TAGS`).
//!   - `CRC-32` (`0xBF`) inside `Tag` and `Tags` → recalculated if present.
//! * `Tracks` (`0x1654AE6B`), `Attachments` (`0x1941A469`), `Chapters`
//!   (`0x1043A770`), `SeekHead` (`0x114D9B74`), `Cues` (`0x1C53BB6B`), and
//!   `Cluster` (`0x1F43B675`) → **never modified**, streamed through in O(1)
//!   memory.
//! * Non-MKV/WebM files or unexpected EBML structures fall back cleanly to
//!   passthrough without modifying a single byte.

use std::io::{self, Read, Write};

const ID_EBML: u32 = 0x1A45_DFA3;
const ID_DOC_TYPE: u32 = 0x4282;
const ID_SEGMENT: u32 = 0x1853_8067;
const ID_INFO: u32 = 0x1549_A966;
const ID_TAGS: u32 = 0x1254_C367;
const ID_VOID: u32 = 0xEC;
const ID_CRC32: u32 = 0xBF;

// Children of Info
const ID_SEGMENT_UID: u32 = 0x73A4;
const ID_PREV_UID: u32 = 0x3C_B923;
const ID_NEXT_UID: u32 = 0x3E_B923;
const ID_SEGMENT_FAMILY: u32 = 0x4444;
const ID_DATE_UTC: u32 = 0x4461;
const ID_TITLE: u32 = 0x7BA9;
const ID_MUXING_APP: u32 = 0x4D80;
const ID_WRITING_APP: u32 = 0x5741;

// Children of Tags
const ID_TAG: u32 = 0x7373;
const ID_SIMPLE_TAG: u32 = 0x67C8;
const ID_TAG_NAME: u32 = 0x45A3;

/// Maximum EBML header size we buffer for DocType detection.
const MAX_EBML_HEADER_BYTES: u64 = 64 * 1024;
/// Maximum `Info` or `Tags` element payload size we buffer for in-place
/// sanitization. Anything larger passes through untouched to keep RAM O(1).
const MAX_METADATA_BYTES: u64 = 256 * 1024;

/// Summary of what a streaming container sanitizer touched while processing a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SanitizeStats {
    pub detected_mkv: bool,
    pub info_sanitized: bool,
    pub tags_sanitized: usize,
    pub elements_voided: usize,
    pub uid_replaced: bool,
    pub detected_mp4: bool,
    pub mp4_boxes_cleared: usize,
    pub mp4_bytes_cleared: u64,
    pub detected_avi: bool,
    pub avi_chunks_cleared: usize,
    pub avi_bytes_cleared: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetaKind {
    Info,
    Tags,
}

enum State {
    ReadEbmlHeader {
        hdr: Vec<u8>,
    },
    BufferEbmlHeader {
        remaining: usize,
        buf: Vec<u8>,
    },
    ReadSegmentHeader {
        hdr: Vec<u8>,
    },
    SkipBeforeSegment {
        remaining: u64,
    },
    ReadChildHeader {
        hdr: Vec<u8>,
        segment_remaining: Option<u64>,
    },
    BufferMetadata {
        kind: MetaKind,
        remaining: usize,
        buf: Vec<u8>,
        segment_remaining: Option<u64>,
    },
    SkipChild {
        remaining: u64,
        segment_remaining: Option<u64>,
    },
    Passthrough,
}

/// Streaming, exact-length Matroska/WebM metadata sanitizer.
///
/// Feed bytes in arbitrary chunk sizes via [`push`](Self::push) and flush
/// any trailing bytes with [`finish`](Self::finish). The total output length
/// is guaranteed to equal the total input length.
pub struct MkvSanitizer {
    media_uid: [u8; 16],
    state: State,
    stats: SanitizeStats,
}

impl MkvSanitizer {
    pub fn new(media_uid: [u8; 16]) -> Self {
        Self {
            media_uid,
            state: State::ReadEbmlHeader {
                hdr: Vec::with_capacity(12),
            },
            stats: SanitizeStats::default(),
        }
    }

    pub fn stats(&self) -> SanitizeStats {
        self.stats
    }

    /// Zero-copy fast path for callers holding a chunk of `len` bytes.
    ///
    /// Returns `true` when the entire `len`-byte chunk is guaranteed to pass
    /// through unmodified (e.g. inside `Cluster`, `Tracks`, `Attachments`,
    /// `Cues`, or non-MKV passthrough), advancing the internal state with a
    /// single integer subtraction and **zero allocations or copies**.
    ///
    /// When this returns `false`, call [`push`](Self::push) with the chunk.
    pub fn try_advance_passthrough(&mut self, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let n = len as u64;
        match &mut self.state {
            State::Passthrough => true,
            State::SkipBeforeSegment { remaining } if *remaining >= n => {
                *remaining -= n;
                if *remaining == 0 {
                    self.state = State::ReadSegmentHeader {
                        hdr: Vec::with_capacity(12),
                    };
                }
                true
            }
            State::SkipChild {
                remaining,
                segment_remaining,
            } if *remaining >= n => {
                *remaining -= n;
                if let Some(sr) = segment_remaining {
                    *sr = sr.saturating_sub(n);
                }
                if *remaining == 0 {
                    let sr = *segment_remaining;
                    self.state = if sr == Some(0) {
                        State::Passthrough
                    } else {
                        State::ReadChildHeader {
                            hdr: Vec::with_capacity(12),
                            segment_remaining: sr,
                        }
                    };
                }
                true
            }
            _ => false,
        }
    }

    /// Processes `input` and appends sanitized bytes to `out`.
    pub fn push(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        while !input.is_empty() {
            match &mut self.state {
                State::Passthrough => {
                    out.extend_from_slice(input);
                    return;
                }
                State::SkipBeforeSegment { remaining } => {
                    let take = (*remaining).min(input.len() as u64) as usize;
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.state = State::ReadSegmentHeader {
                            hdr: Vec::with_capacity(12),
                        };
                    }
                }
                State::SkipChild {
                    remaining,
                    segment_remaining,
                } => {
                    let take = (*remaining).min(input.len() as u64) as usize;
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *remaining -= take as u64;
                    if let Some(sr) = segment_remaining {
                        *sr = sr.saturating_sub(take as u64);
                    }
                    if *remaining == 0 {
                        let sr = *segment_remaining;
                        self.state = if sr == Some(0) {
                            State::Passthrough
                        } else {
                            State::ReadChildHeader {
                                hdr: Vec::with_capacity(12),
                                segment_remaining: sr,
                            }
                        };
                    }
                }
                State::ReadEbmlHeader { hdr } => {
                    // Quick reject: Matroska/WebM always starts with 0x1A 0x45 0xDF 0xA3.
                    if hdr.is_empty() && input[0] != 0x1A {
                        self.state = State::Passthrough;
                        continue;
                    }
                    let need = 12usize.saturating_sub(hdr.len()).min(input.len());
                    let prev_len = hdr.len();
                    hdr.extend_from_slice(&input[..need]);
                    match parse_header(hdr) {
                        HeaderParse::Incomplete => {
                            input = &input[need..];
                            if hdr.len() >= 12 {
                                out.extend_from_slice(hdr);
                                self.state = State::Passthrough;
                            }
                        }
                        HeaderParse::Invalid => {
                            out.extend_from_slice(hdr);
                            input = &input[need..];
                            self.state = State::Passthrough;
                        }
                        HeaderParse::Complete {
                            id,
                            size,
                            header_len,
                        } => {
                            let consumed = header_len - prev_len;
                            out.extend_from_slice(&hdr[..header_len]);
                            input = &input[consumed..];
                            match (id, size) {
                                (ID_EBML, Some(sz)) if sz <= MAX_EBML_HEADER_BYTES => {
                                    let sz = sz as usize;
                                    self.state = State::BufferEbmlHeader {
                                        remaining: sz,
                                        buf: Vec::with_capacity(sz),
                                    };
                                }
                                _ => {
                                    self.state = State::Passthrough;
                                }
                            }
                        }
                    }
                }
                State::BufferEbmlHeader { remaining, buf } => {
                    let take = (*remaining).min(input.len());
                    buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *remaining -= take;
                    if *remaining == 0 {
                        let is_mkv = ebml_header_is_matroska(buf);
                        out.extend_from_slice(buf);
                        if is_mkv {
                            self.stats.detected_mkv = true;
                            self.state = State::ReadSegmentHeader {
                                hdr: Vec::with_capacity(12),
                            };
                        } else {
                            self.state = State::Passthrough;
                        }
                    }
                }
                State::ReadSegmentHeader { hdr } => {
                    let need = 12usize.saturating_sub(hdr.len()).min(input.len());
                    let prev_len = hdr.len();
                    hdr.extend_from_slice(&input[..need]);
                    match parse_header(hdr) {
                        HeaderParse::Incomplete => {
                            input = &input[need..];
                            if hdr.len() >= 12 {
                                out.extend_from_slice(hdr);
                                self.state = State::Passthrough;
                            }
                        }
                        HeaderParse::Invalid => {
                            out.extend_from_slice(hdr);
                            input = &input[need..];
                            self.state = State::Passthrough;
                        }
                        HeaderParse::Complete {
                            id,
                            size,
                            header_len,
                        } => {
                            let consumed = header_len - prev_len;
                            out.extend_from_slice(&hdr[..header_len]);
                            input = &input[consumed..];
                            if id == ID_SEGMENT {
                                self.state = State::ReadChildHeader {
                                    hdr: Vec::with_capacity(12),
                                    segment_remaining: size,
                                };
                            } else if id == ID_VOID
                                && let Some(sz) = size
                            {
                                self.state = State::SkipBeforeSegment { remaining: sz };
                            } else {
                                self.state = State::Passthrough;
                            }
                        }
                    }
                }
                State::ReadChildHeader {
                    hdr,
                    segment_remaining,
                } => {
                    let need = 12usize.saturating_sub(hdr.len()).min(input.len());
                    let prev_len = hdr.len();
                    hdr.extend_from_slice(&input[..need]);
                    match parse_header(hdr) {
                        HeaderParse::Incomplete => {
                            input = &input[need..];
                            if hdr.len() >= 12 {
                                out.extend_from_slice(hdr);
                                self.state = State::Passthrough;
                            }
                        }
                        HeaderParse::Invalid => {
                            out.extend_from_slice(hdr);
                            input = &input[need..];
                            self.state = State::Passthrough;
                        }
                        HeaderParse::Complete {
                            id,
                            size,
                            header_len,
                        } => {
                            let consumed = header_len - prev_len;
                            out.extend_from_slice(&hdr[..header_len]);
                            input = &input[consumed..];
                            let sr = segment_remaining.map(|r| r.saturating_sub(header_len as u64));
                            match (id, size) {
                                (ID_INFO, Some(sz)) if sz <= MAX_METADATA_BYTES => {
                                    let sz = sz as usize;
                                    self.state = State::BufferMetadata {
                                        kind: MetaKind::Info,
                                        remaining: sz,
                                        buf: Vec::with_capacity(sz),
                                        segment_remaining: sr,
                                    };
                                }
                                (ID_TAGS, Some(sz)) if sz <= MAX_METADATA_BYTES => {
                                    let sz = sz as usize;
                                    self.state = State::BufferMetadata {
                                        kind: MetaKind::Tags,
                                        remaining: sz,
                                        buf: Vec::with_capacity(sz),
                                        segment_remaining: sr,
                                    };
                                }
                                (_, Some(0)) => {
                                    self.state = if sr == Some(0) {
                                        State::Passthrough
                                    } else {
                                        State::ReadChildHeader {
                                            hdr: Vec::with_capacity(12),
                                            segment_remaining: sr,
                                        }
                                    };
                                }
                                (_, Some(sz)) => {
                                    self.state = State::SkipChild {
                                        remaining: sz,
                                        segment_remaining: sr,
                                    };
                                }
                                (_, None) => {
                                    // Unknown-size child (e.g. live Cluster):
                                    // pass the rest of the stream untouched.
                                    self.state = State::Passthrough;
                                }
                            }
                        }
                    }
                }
                State::BufferMetadata {
                    kind,
                    remaining,
                    buf,
                    segment_remaining,
                } => {
                    let take = (*remaining).min(input.len());
                    buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *remaining -= take;
                    if let Some(sr) = segment_remaining {
                        *sr = sr.saturating_sub(take as u64);
                    }
                    if *remaining == 0 {
                        let expected_len = buf.len();
                        match kind {
                            MetaKind::Info => {
                                sanitize_info(buf, self.media_uid, &mut self.stats);
                            }
                            MetaKind::Tags => {
                                sanitize_tags(buf, &mut self.stats);
                            }
                        }
                        debug_assert_eq!(buf.len(), expected_len);
                        out.extend_from_slice(buf);
                        let sr = *segment_remaining;
                        self.state = if sr == Some(0) {
                            State::Passthrough
                        } else {
                            State::ReadChildHeader {
                                hdr: Vec::with_capacity(12),
                                segment_remaining: sr,
                            }
                        };
                    }
                }
            }
        }
    }

    /// Flushes any buffered partial element at EOF without dropping bytes.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        match std::mem::replace(&mut self.state, State::Passthrough) {
            State::ReadEbmlHeader { hdr }
            | State::ReadSegmentHeader { hdr }
            | State::ReadChildHeader { hdr, .. } => {
                out.extend_from_slice(&hdr);
            }
            State::BufferEbmlHeader { buf, .. } | State::BufferMetadata { buf, .. } => {
                out.extend_from_slice(&buf);
            }
            State::SkipBeforeSegment { .. } | State::SkipChild { .. } | State::Passthrough => {}
        }
    }
}

/// Convenience helper for standalone / non-Usenet use: streams `reader`
/// through [`MkvSanitizer`] into `writer` using a bounded 256 KiB buffer,
/// writing directly without an intermediate copy during passthrough regions.
pub fn sanitize_reader_to_writer<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    media_uid: [u8; 16],
) -> io::Result<(u64, SanitizeStats)> {
    let mut sanitizer = MkvSanitizer::new(media_uid);
    let mut in_buf = vec![0u8; 256 * 1024];
    let mut out_buf = Vec::new();
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut in_buf)?;
        if n == 0 {
            break;
        }
        if sanitizer.try_advance_passthrough(n) {
            writer.write_all(&in_buf[..n])?;
            total += n as u64;
            continue;
        }
        out_buf.clear();
        sanitizer.push(&in_buf[..n], &mut out_buf);
        if !out_buf.is_empty() {
            writer.write_all(&out_buf)?;
            total += out_buf.len() as u64;
        }
    }
    out_buf.clear();
    sanitizer.finish(&mut out_buf);
    if !out_buf.is_empty() {
        writer.write_all(&out_buf)?;
        total += out_buf.len() as u64;
    }
    Ok((total, sanitizer.stats()))
}

enum HeaderParse {
    Incomplete,
    Invalid,
    Complete {
        id: u32,
        size: Option<u64>,
        header_len: usize,
    },
}

fn parse_header(buf: &[u8]) -> HeaderParse {
    let (id, id_len) = match parse_vint_id(buf) {
        Some(v) => v,
        None => {
            return if buf.is_empty() || (buf[0] != 0 && (buf[0].leading_zeros() as usize + 1) <= 4)
            {
                HeaderParse::Incomplete
            } else {
                HeaderParse::Invalid
            };
        }
    };
    let rest = &buf[id_len..];
    if rest.is_empty() {
        return HeaderParse::Incomplete;
    }
    let first = rest[0];
    if first == 0 {
        return HeaderParse::Invalid;
    }
    let size_len = first.leading_zeros() as usize + 1;
    if size_len > 8 {
        return HeaderParse::Invalid;
    }
    if rest.len() < size_len {
        return HeaderParse::Incomplete;
    }
    let mask = if size_len == 8 {
        0u8
    } else {
        (1u8 << (8 - size_len)) - 1
    };
    let mut val = (first & mask) as u64;
    for &b in &rest[1..size_len] {
        val = (val << 8) | b as u64;
    }
    let unknown_sentinel = (1u64 << (7 * size_len)) - 1;
    let size = (val != unknown_sentinel).then_some(val);
    HeaderParse::Complete {
        id,
        size,
        header_len: id_len + size_len,
    }
}

fn parse_vint_id(buf: &[u8]) -> Option<(u32, usize)> {
    let first = *buf.first()?;
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 4 || buf.len() < len {
        return None;
    }
    let mut id = 0u32;
    for &b in &buf[..len] {
        id = (id << 8) | b as u32;
    }
    Some((id, len))
}

#[derive(Debug, Clone, Copy)]
struct ChildSpan {
    id: u32,
    elem_start: usize,
    data_start: usize,
    elem_end: usize,
}

fn scan_children(payload: &[u8]) -> Option<Vec<ChildSpan>> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < payload.len() {
        match parse_header(&payload[pos..]) {
            HeaderParse::Complete {
                id,
                size: Some(sz),
                header_len,
            } => {
                let data_start = pos + header_len;
                let sz = usize::try_from(sz).ok()?;
                let elem_end = data_start.checked_add(sz)?;
                if elem_end > payload.len() {
                    return None;
                }
                out.push(ChildSpan {
                    id,
                    elem_start: pos,
                    data_start,
                    elem_end,
                });
                pos = elem_end;
            }
            _ => return None,
        }
    }
    Some(out)
}

fn ebml_header_is_matroska(payload: &[u8]) -> bool {
    let Some(children) = scan_children(payload) else {
        return false;
    };
    for c in children {
        if c.id == ID_DOC_TYPE {
            let raw = &payload[c.data_start..c.elem_end];
            let trimmed = raw
                .iter()
                .rposition(|&b| b != 0)
                .map_or(&[][..], |i| &raw[..=i]);
            return matches!(trimmed, b"matroska" | b"webm");
        }
    }
    false
}

/// Replaces `slice` in-place with an `EBML Void` (`0xEC`) element of the
/// exact same total byte length. Returns `false` if `slice.len() < 2`.
fn write_void(slice: &mut [u8]) -> bool {
    let total = slice.len();
    if total < 2 {
        return false;
    }
    let after_id = total - 1;
    // Choose the smallest VINT width w (1..=8) such that payload = after_id - w
    // fits in 7*w bits and is strictly less than the all-ones sentinel.
    let mut chosen = None;
    for w in 1usize..=8 {
        if after_id < w {
            break;
        }
        let payload_len = (after_id - w) as u64;
        let max_val = (1u64 << (7 * w)) - 2;
        if payload_len <= max_val {
            chosen = Some((w, payload_len));
            break;
        }
    }
    let Some((w, payload_len)) = chosen else {
        return false;
    };
    slice[0] = ID_VOID as u8;
    let marker = 1u64 << (7 * w);
    let encoded = marker | payload_len;
    for i in 0..w {
        let shift = 8 * (w - 1 - i);
        slice[1 + i] = ((encoded >> shift) & 0xFF) as u8;
    }
    slice[1 + w..].fill(0);
    true
}

fn overwrite_generic_app(data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    data.fill(b' ');
    let tag = b"mkv";
    let n = tag.len().min(data.len());
    data[..n].copy_from_slice(&tag[..n]);
}

fn recalculate_crc32(payload: &mut [u8], crc_span: ChildSpan) {
    if crc_span.elem_end - crc_span.data_start != 4 {
        return;
    }
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&payload[..crc_span.elem_start]);
    hasher.update(&payload[crc_span.elem_end..]);
    let crc = hasher.finalize();
    payload[crc_span.data_start..crc_span.elem_end].copy_from_slice(&crc.to_le_bytes());
}

fn sanitize_info(payload: &mut [u8], media_uid: [u8; 16], stats: &mut SanitizeStats) {
    let Some(children) = scan_children(payload) else {
        return;
    };
    let is_linked = children
        .iter()
        .any(|c| matches!(c.id, ID_PREV_UID | ID_NEXT_UID | ID_SEGMENT_FAMILY));
    let mut crc_span = None;
    let mut modified = false;

    for c in children {
        match c.id {
            ID_CRC32 => crc_span = Some(c),
            ID_TITLE | ID_DATE_UTC if write_void(&mut payload[c.elem_start..c.elem_end]) => {
                stats.elements_voided += 1;
                modified = true;
            }
            ID_MUXING_APP | ID_WRITING_APP => {
                overwrite_generic_app(&mut payload[c.data_start..c.elem_end]);
                modified = true;
            }
            ID_SEGMENT_UID if !is_linked && (c.elem_end - c.data_start) == 16 => {
                payload[c.data_start..c.elem_end].copy_from_slice(&media_uid);
                stats.uid_replaced = true;
                modified = true;
            }
            _ => {}
        }
    }

    if modified {
        stats.info_sanitized = true;
        if let Some(crc) = crc_span {
            recalculate_crc32(payload, crc);
        }
    }
}

/// Technical per-track statistic tag names that carry no identifying release
/// metadata and are safe to keep.
fn is_safe_technical_tag(name: &str) -> bool {
    let base = name.split('-').next().unwrap_or(name).to_ascii_uppercase();
    matches!(
        base.as_str(),
        "BPS" | "DURATION" | "NUMBER_OF_FRAMES" | "NUMBER_OF_BYTES" | "_STATISTICS_TAGS"
    )
}

fn simple_tag_is_safe(payload: &[u8]) -> bool {
    let Some(children) = scan_children(payload) else {
        return false;
    };
    for c in children {
        if c.id == ID_TAG_NAME {
            let Ok(name) = std::str::from_utf8(&payload[c.data_start..c.elem_end]) else {
                return false;
            };
            return is_safe_technical_tag(name.trim_end_matches('\0'));
        }
    }
    false
}

fn sanitize_tags(payload: &mut [u8], stats: &mut SanitizeStats) {
    let Some(children) = scan_children(payload) else {
        return;
    };
    let mut outer_crc = None;
    let mut outer_modified = false;

    for c in children {
        match c.id {
            ID_CRC32 => outer_crc = Some(c),
            ID_TAG if sanitize_single_tag(&mut payload[c.data_start..c.elem_end], stats) => {
                outer_modified = true;
            }
            _ => {}
        }
    }

    if outer_modified {
        stats.tags_sanitized += 1;
        if let Some(crc) = outer_crc {
            recalculate_crc32(payload, crc);
        }
    }
}

fn sanitize_single_tag(payload: &mut [u8], stats: &mut SanitizeStats) -> bool {
    let Some(children) = scan_children(payload) else {
        return false;
    };
    let mut tag_crc = None;
    let mut modified = false;

    for c in children {
        match c.id {
            ID_CRC32 => tag_crc = Some(c),
            ID_SIMPLE_TAG
                if !simple_tag_is_safe(&payload[c.data_start..c.elem_end])
                    && write_void(&mut payload[c.elem_start..c.elem_end]) =>
            {
                stats.elements_voided += 1;
                modified = true;
            }
            _ => {}
        }
    }

    if modified && let Some(crc) = tag_crc {
        recalculate_crc32(payload, crc);
    }
    modified
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_id(id: u32) -> Vec<u8> {
        let bytes = id.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(3);
        bytes[first_nz..].to_vec()
    }

    fn encode_size(len: usize) -> Vec<u8> {
        for w in 1usize..=8 {
            let max_val = (1u64 << (7 * w)) - 2;
            if (len as u64) <= max_val {
                let val = (1u64 << (7 * w)) | (len as u64);
                let mut out = vec![0u8; w];
                for (i, byte) in out.iter_mut().enumerate() {
                    *byte = ((val >> (8 * (w - 1 - i))) & 0xFF) as u8;
                }
                return out;
            }
        }
        unreachable!()
    }

    fn elem(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = encode_id(id);
        out.extend_from_slice(&encode_size(payload.len()));
        out.extend_from_slice(payload);
        out
    }

    fn elem_with_crc(id: u32, body: &[u8]) -> Vec<u8> {
        let crc = crc32fast::hash(body);
        let mut payload = elem(ID_CRC32, &crc.to_le_bytes());
        payload.extend_from_slice(body);
        elem(id, &payload)
    }

    fn build_synthetic_mkv(linked: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let ebml_hdr = elem(ID_EBML, &elem(ID_DOC_TYPE, b"matroska"));

        let mut info_body = Vec::new();
        info_body.extend_from_slice(&elem(ID_TITLE, b"Secret.Movie.2026.2160p.WEB-DL-GROUP"));
        info_body.extend_from_slice(&elem(ID_MUXING_APP, b"libebml v1.4.5 + libmatroska v1.7.1"));
        info_body.extend_from_slice(&elem(ID_WRITING_APP, b"mkvmerge v86.0 ('Winter') 64-bit"));
        info_body.extend_from_slice(&elem(
            ID_DATE_UTC,
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        ));
        info_body.extend_from_slice(&elem(ID_SEGMENT_UID, &[0xAA; 16]));
        if linked {
            info_body.extend_from_slice(&elem(ID_NEXT_UID, &[0xBB; 16]));
        }
        let info = elem_with_crc(ID_INFO, &info_body);

        // Tracks: must stay 100% untouched (video + Castellano audio + Forced subs)
        let tracks = elem(0x1654_AE6B, b"TRACKS_CASTELLANO_EAC3_FORCED_SUBS_DATA");
        // Attachments: ASS fonts must stay 100% untouched
        let attachments = elem(0x1941_A469, b"EMBEDDED_ASS_FONT_TTF_BYTES");
        // Cluster: video/audio/sub packets must stay 100% untouched
        let cluster = elem(0x1F43_B675, &vec![0x55u8; 4096]);

        // Tags: mix of safe technical stats + identifying release tags
        let safe_bps = elem(
            ID_SIMPLE_TAG,
            &[elem(ID_TAG_NAME, b"BPS"), elem(0x4487, b"12345678")].concat(),
        );
        let leaky_app = elem(
            ID_SIMPLE_TAG,
            &[
                elem(ID_TAG_NAME, b"_STATISTICS_WRITING_APP"),
                elem(0x4487, b"mkvmerge v86.0"),
            ]
            .concat(),
        );
        let leaky_imdb = elem(
            ID_SIMPLE_TAG,
            &[elem(ID_TAG_NAME, b"IMDB"), elem(0x4487, b"tt1234567")].concat(),
        );
        let tag_body = [safe_bps, leaky_app, leaky_imdb].concat();
        let tag = elem_with_crc(ID_TAG, &tag_body);
        let tags = elem_with_crc(ID_TAGS, &tag);

        let segment_body = [
            info,
            tracks.clone(),
            attachments.clone(),
            cluster.clone(),
            tags,
        ]
        .concat();
        let segment = elem(ID_SEGMENT, &segment_body);
        let mkv = [ebml_hdr, segment].concat();
        (mkv, tracks, attachments, cluster)
    }

    #[test]
    fn sanitizes_mkv_in_place_preserving_length_tracks_attachments_clusters_and_crc() {
        let (mkv, tracks, attachments, cluster) = build_synthetic_mkv(false);
        let new_uid = [0x11u8; 16];

        // Feed in awkward 13-byte chunks to stress cross-chunk header parsing.
        let mut s = MkvSanitizer::new(new_uid);
        let mut out = Vec::new();
        for chunk in mkv.chunks(13) {
            s.push(chunk, &mut out);
        }
        s.finish(&mut out);

        assert_eq!(out.len(), mkv.len(), "file length must stay identical");
        let stats = s.stats();
        assert!(stats.detected_mkv);
        assert!(stats.info_sanitized);
        assert_eq!(stats.tags_sanitized, 1);
        assert!(stats.uid_replaced);
        assert_eq!(stats.elements_voided, 4); // Title, DateUTC, _STATISTICS_WRITING_APP, IMDB

        // Identifying strings must be completely gone.
        let out_str = String::from_utf8_lossy(&out);
        assert!(!out_str.contains("Secret.Movie.2026"));
        assert!(!out_str.contains("libebml"));
        assert!(!out_str.contains("mkvmerge"));
        assert!(!out_str.contains("tt1234567"));

        // Safe technical stats, tracks, attachments and cluster must remain bit-for-bit intact!
        assert!(out_str.contains("12345678"));
        assert!(out.windows(tracks.len()).any(|w| w == tracks.as_slice()));
        assert!(
            out.windows(attachments.len())
                .any(|w| w == attachments.as_slice())
        );
        assert!(out.windows(cluster.len()).any(|w| w == cluster.as_slice()));

        // Verify recalculated Info CRC-32 is valid!
        let HeaderParse::Complete {
            size: Some(ebml_sz),
            header_len: ebml_hl,
            ..
        } = parse_header(&out)
        else {
            panic!("ebml header");
        };
        let seg_start = ebml_hl + ebml_sz as usize;
        let HeaderParse::Complete {
            header_len: seg_hl, ..
        } = parse_header(&out[seg_start..])
        else {
            panic!("segment header");
        };
        let info_start = seg_start + seg_hl;
        let HeaderParse::Complete {
            id: ID_INFO,
            size: Some(info_sz),
            header_len: info_hl,
        } = parse_header(&out[info_start..])
        else {
            panic!("info header");
        };
        let info_payload = &out[info_start + info_hl..info_start + info_hl + info_sz as usize];
        let children = scan_children(info_payload).unwrap();
        let crc_child = children.iter().find(|c| c.id == ID_CRC32).unwrap();
        let stored_crc = u32::from_le_bytes(
            info_payload[crc_child.data_start..crc_child.elem_end]
                .try_into()
                .unwrap(),
        );
        let expected_crc = crc32fast::hash(&info_payload[crc_child.elem_end..]);
        assert_eq!(stored_crc, expected_crc, "Info CRC-32 must be valid");
        let uid_child = children.iter().find(|c| c.id == ID_SEGMENT_UID).unwrap();
        assert_eq!(
            &info_payload[uid_child.data_start..uid_child.elem_end],
            &new_uid
        );
    }

    #[test]
    fn linked_mkv_preserves_segment_uid() {
        let (mkv, _, _, _) = build_synthetic_mkv(true);
        let mut s = MkvSanitizer::new([0x22u8; 16]);
        let mut out = Vec::new();
        s.push(&mkv, &mut out);
        s.finish(&mut out);

        assert_eq!(out.len(), mkv.len());
        assert!(!s.stats().uid_replaced);
        assert!(out.windows(16).any(|w| w == [0xAA; 16]));
    }

    #[test]
    fn non_mkv_passes_through_untouched() {
        let data = b"not an mkv file at all - could be mp4, rar, zip, or random bytes";
        let mut out = Vec::new();
        let (written, stats) =
            sanitize_reader_to_writer(&data[..], &mut out, [0x33u8; 16]).unwrap();
        assert_eq!(written as usize, data.len());
        assert_eq!(out, data);
        assert!(!stats.detected_mkv);
        assert!(!stats.info_sanitized);
    }

    #[test]
    fn write_void_exact_lengths() {
        for len in [2usize, 3, 127, 128, 129, 130, 500, 16385, 16386] {
            let mut buf = vec![0xFF; len];
            assert!(write_void(&mut buf), "len={len}");
            let HeaderParse::Complete {
                id,
                size: Some(sz),
                header_len,
            } = parse_header(&buf)
            else {
                panic!("invalid void for len={len}");
            };
            assert_eq!(id, ID_VOID);
            assert_eq!(header_len + sz as usize, len);
        }
    }

    #[test]
    fn zero_copy_passthrough_matches_push_bit_for_bit() {
        let (mkv, _, _, _) = build_synthetic_mkv(false);
        let uid = [0x44u8; 16];

        let mut slow = MkvSanitizer::new(uid);
        let mut expected = Vec::new();
        for chunk in mkv.chunks(256) {
            slow.push(chunk, &mut expected);
        }
        slow.finish(&mut expected);

        let mut fast = MkvSanitizer::new(uid);
        let mut actual = Vec::new();
        let mut fast_hits = 0usize;
        for chunk in mkv.chunks(256) {
            if fast.try_advance_passthrough(chunk.len()) {
                actual.extend_from_slice(chunk);
                fast_hits += 1;
            } else {
                fast.push(chunk, &mut actual);
            }
        }
        fast.finish(&mut actual);

        assert!(
            fast_hits > 10,
            "Cluster chunks must hit zero-copy fast path"
        );
        assert_eq!(actual, expected);
        assert_eq!(fast.stats(), slow.stats());
    }
}
