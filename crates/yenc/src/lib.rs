//! yEnc 1.3 encoder / decoder (multipart form), as used for Usenet binaries.
//!
//! Reference: <http://www.yenc.org/yenc-draft.1.3.txt>.
//!
//! * Each output byte is `(input + 42) mod 256`.
//! * Critical bytes NUL, LF, CR and `=` are escaped as `=` followed by
//!   `(byte + 64) mod 256`. We also escape TAB/SPACE at the start or end of a
//!   line and `.` at the start of a line, so that transports that trim
//!   whitespace or apply NNTP dot-stuffing can never corrupt data.
//! * Lines are `line_len` encoded characters (an escape may add one extra).
//!
//! A segment ("part") is encoded independently from the rest of the file so
//! the transfer engine only ever holds a bounded number of segments in RAM.

use std::fmt::Write as _;

pub const DEFAULT_LINE_LEN: usize = 128;

/// Metadata of one encoded part. Offsets are 0-based internally; the wire
/// format (`=ypart begin= end=`) is 1-based inclusive, handled here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartHeader<'a> {
    /// File name written in `=ybegin name=`. Validated by [`validate_name`].
    pub name: &'a str,
    /// 1-based part number.
    pub part: u32,
    pub total: u32,
    /// Size of the whole file.
    pub file_size: u64,
    /// 0-based byte offset of this part within the file.
    pub offset: u64,
    /// CRC32 of the whole file, only known (and only written) on the last part.
    pub file_crc32: Option<u32>,
    pub line_len: usize,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum YencError {
    #[error("file name is empty, too long or contains control characters")]
    InvalidName,
    #[error("missing =ybegin line")]
    MissingBegin,
    #[error("missing =ypart line")]
    MissingPart,
    #[error("missing =yend line")]
    MissingEnd,
    #[error("malformed header: {0}")]
    MalformedHeader(&'static str),
    #[error("decoded size {decoded} does not match declared size {declared}")]
    SizeMismatch { decoded: u64, declared: u64 },
    #[error("part CRC32 mismatch: expected {expected:08x}, got {actual:08x}")]
    CrcMismatch { expected: u32, actual: u32 },
    #[error("escape character at end of line")]
    DanglingEscape,
}

/// yEnc names are the remainder of the `=ybegin` line, so they must not
/// contain line breaks or other control characters (header injection).
pub fn validate_name(name: &str) -> Result<(), YencError> {
    if name.is_empty()
        || name.len() > 255
        || name.trim() != name
        || name.chars().any(|c| c.is_control())
    {
        return Err(YencError::InvalidName);
    }
    Ok(())
}

/// Upper bound of the encoded body size for `n` input bytes (for buffer
/// budgeting): worst case every byte escaped, plus CRLF per line and headers.
pub fn encoded_len_bound(n: usize, line_len: usize) -> usize {
    let line_len = line_len.max(1);
    n * 2 + (n / line_len + 1) * 3 + 1024
}

/// Realistic initial capacity for [`encode_part_with_crc`]: typical binary
/// payloads expand by ~3-4% (escaped bytes + CRLFs + headers). `Vec` still
/// grows seamlessly for adversarial payloads without over-allocating 2x on
/// every segment.
fn estimated_encoded_len(n: usize, line_len: usize) -> usize {
    let line_len = line_len.max(1);
    n + n / 16 + (n / line_len + 1) * 2 + 512
}

/// Encodes one part, appending the complete article body (headers, data,
/// trailer, CRLF line endings) to `out`. Returns the CRC32 of `data`.
pub fn encode_part(data: &[u8], h: &PartHeader<'_>, out: &mut Vec<u8>) -> Result<u32, YencError> {
    let crc = crc32fast::hash(data);
    encode_part_with_crc(data, h, crc, out)?;
    Ok(crc)
}

/// Same as [`encode_part`], reusing a caller-computed `crc` of `data` to avoid
/// scanning the payload a second time.
pub fn encode_part_with_crc(
    data: &[u8],
    h: &PartHeader<'_>,
    crc: u32,
    out: &mut Vec<u8>,
) -> Result<(), YencError> {
    validate_name(h.name)?;
    if h.part == 0 || h.total == 0 || h.part > h.total {
        return Err(YencError::MalformedHeader("part/total"));
    }
    let line_len = if h.line_len == 0 {
        DEFAULT_LINE_LEN
    } else {
        h.line_len
    };
    out.reserve(estimated_encoded_len(data.len(), line_len));

    let mut hdr = String::with_capacity(256);
    let _ = write!(
        hdr,
        "=ybegin part={} total={} line={} size={} name={}\r\n=ypart begin={} end={}\r\n",
        h.part,
        h.total,
        line_len,
        h.file_size,
        h.name,
        h.offset + 1,
        h.offset + data.len() as u64
    );
    out.extend_from_slice(hdr.as_bytes());

    encode_data(data, line_len, out);

    hdr.clear();
    let _ = write!(
        hdr,
        "=yend size={} part={} pcrc32={:08x}",
        data.len(),
        h.part,
        crc
    );
    if let Some(fc) = h.file_crc32 {
        let _ = write!(hdr, " crc32={fc:08x}");
    }
    hdr.push_str("\r\n");
    out.extend_from_slice(hdr.as_bytes());
    Ok(())
}

fn encode_data(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
    // Leave room for the first and last columns and exclude the final input byte.
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 18 && line_len >= 18 {
        if data.len() >= 34 && line_len >= 34 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime detection guarantees AVX2 support.
            unsafe { encode_data_avx2(data, line_len, out) };
        } else {
            encode_data_sse2(data, line_len, out);
        }
        return;
    }
    #[cfg(target_arch = "aarch64")]
    if data.len() >= 18 && line_len >= 18 {
        encode_data_neon(data, line_len, out);
        return;
    }
    encode_data_scalar(data, line_len, out);
}

const INTERIOR: u8 = 1;
const LINE_START: u8 = 2;
const LINE_END: u8 = 4;

const ESCAPE_CONTEXTS: [u8; 256] = {
    let mut contexts = [0; 256];
    contexts[0x00] = INTERIOR | LINE_START | LINE_END;
    contexts[0x0A] = INTERIOR | LINE_START | LINE_END;
    contexts[0x0D] = INTERIOR | LINE_START | LINE_END;
    contexts[b'=' as usize] = INTERIOR | LINE_START | LINE_END;
    contexts[b'\t' as usize] = LINE_START | LINE_END;
    contexts[b' ' as usize] = LINE_START | LINE_END;
    contexts[b'.' as usize] = LINE_START;
    contexts
};

/// Writes one shifted byte and returns the number of bytes to retain.
///
/// # Safety
/// The caller must provide space for two writes even if the byte is unescaped.
#[inline(always)]
unsafe fn write_encoded_byte(dst: *mut u8, shifted: u8, context: u8) -> usize {
    let escape = ESCAPE_CONTEXTS[shifted as usize] & context != 0;
    // SAFETY: The caller guarantees that both destination bytes are writable.
    unsafe {
        dst.write(if escape { b'=' } else { shifted });
        dst.add(1).write(shifted.wrapping_add(64));
    }
    1 + usize::from(escape)
}

/// WIDTH = 0 selects scalar encoding and never calls `write_chunk`.
///
/// # Safety
/// Given WIDTH readable source and writable destination bytes, `write_chunk`
/// must shift and initialize those destination bytes and return the length of
/// the prefix before the first critical byte (WIDTH if the whole chunk is clean).
/// Subsequent writes overwrite the stored bytes from the first escape onward.
#[inline(always)]
unsafe fn encode_data_with<const WIDTH: usize>(
    mut data: &[u8],
    line_len: usize,
    out: &mut Vec<u8>,
    write_chunk: impl Fn(*const u8, *mut u8) -> usize,
) {
    let line_len = line_len.max(1);
    while let Some((&first, _)) = data.split_first() {
        // A line can run one byte over its limit when its last byte is escaped.
        // The extra two bytes hold CRLF. Check per line because the public
        // reservation can be exceeded by dense escapes.
        let line_capacity = line_len
            .saturating_add(1)
            .min(data.len() * 2)
            .saturating_add(2);
        let start = out.len();
        out.reserve(line_capacity);
        let dst = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let mut i = 1;

        // SAFETY: The line has room for two bytes per input byte up to its
        // limit (including a possible one-byte overrun), plus CRLF. Scalar
        // writes start below the limit, and chunk writes fit both the unread
        // input and the interior of the line. Nothing reallocates within the
        // block, and set_len exposes only the bytes we retained and initialized.
        unsafe {
            let mut col = write_encoded_byte(dst, first.wrapping_add(42), LINE_START);
            let last = data.len() - 1;
            while col + 1 < line_len && i < last {
                let mut scalar_end = last;
                if WIDTH != 0 && col + WIDTH < line_len && WIDTH <= last - i {
                    scalar_end = i + WIDTH / 2;
                    let clean = write_chunk(data.as_ptr().add(i), dst.add(col));
                    col += clean;
                    i += clean;
                    if clean == WIDTH {
                        continue;
                    }
                    dst.add(col).write(b'=');
                    dst.add(col + 1).write(data[i].wrapping_add(42 + 64));
                    col += 2;
                    i += 1;
                    // Finish part of a chunk in scalar code after an early hit
                    // to avoid repeatedly scanning the same bytes in dense data.
                    if clean >= WIDTH / 4 {
                        continue;
                    }
                }
                while col + 1 < line_len && i < scalar_end {
                    col += write_encoded_byte(dst.add(col), data[i].wrapping_add(42), INTERIOR);
                    i += 1;
                }
            }
            if col < line_len && i < data.len() {
                col += write_encoded_byte(dst.add(col), data[i].wrapping_add(42), LINE_END);
                i += 1;
            }
            dst.add(col).write(b'\r');
            dst.add(col + 1).write(b'\n');
            out.set_len(start + col + 2);
        }
        data = &data[i..];
    }
}

fn encode_data_scalar(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
    // SAFETY: The zero-width encoder does not call the chunk writer.
    unsafe { encode_data_with::<0>(data, line_len, out, |_, _| unreachable!()) };
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn encode_data_avx2(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
    use std::arch::x86_64::*;

    // SAFETY: The caller detected AVX2. Each call receives 32 valid bytes per
    // buffer, stores all 32 shifted bytes, and returns their clean prefix length.
    unsafe {
        encode_data_with::<32>(data, line_len, out, |src, dst| {
            let shifted = _mm256_add_epi8(_mm256_loadu_si256(src.cast()), _mm256_set1_epi8(42));
            let nul = _mm256_cmpeq_epi8(shifted, _mm256_setzero_si256());
            let lf = _mm256_cmpeq_epi8(shifted, _mm256_set1_epi8(0x0A));
            let cr = _mm256_cmpeq_epi8(shifted, _mm256_set1_epi8(0x0D));
            let equals = _mm256_cmpeq_epi8(shifted, _mm256_set1_epi8(b'=' as i8));
            let critical = _mm256_or_si256(_mm256_or_si256(nul, lf), _mm256_or_si256(cr, equals));
            _mm256_storeu_si256(dst.cast(), shifted);
            (_mm256_movemask_epi8(critical) as u32).trailing_zeros() as usize
        });
    }
}

#[cfg(target_arch = "x86_64")]
fn encode_data_sse2(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
    use std::arch::x86_64::*;

    // SAFETY: SSE2 is baseline on x86_64. Each call receives 16 valid bytes per
    // buffer, stores all 16 shifted bytes, and returns their clean prefix length.
    unsafe {
        encode_data_with::<16>(data, line_len, out, |src, dst| {
            let shifted = _mm_add_epi8(_mm_loadu_si128(src.cast()), _mm_set1_epi8(42));
            let nul = _mm_cmpeq_epi8(shifted, _mm_setzero_si128());
            let lf = _mm_cmpeq_epi8(shifted, _mm_set1_epi8(0x0A));
            let cr = _mm_cmpeq_epi8(shifted, _mm_set1_epi8(0x0D));
            let equals = _mm_cmpeq_epi8(shifted, _mm_set1_epi8(b'=' as i8));
            let critical = _mm_or_si128(_mm_or_si128(nul, lf), _mm_or_si128(cr, equals));
            _mm_storeu_si128(dst.cast(), shifted);
            (_mm_movemask_epi8(critical) as u16).trailing_zeros() as usize
        });
    }
}

#[cfg(target_arch = "aarch64")]
fn encode_data_neon(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
    use std::arch::aarch64::*;

    const LANES: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    // SAFETY: NEON is baseline on aarch64. Each call receives 16 valid bytes per
    // buffer, stores all 16 shifted bytes, and returns their clean prefix length.
    unsafe {
        encode_data_with::<16>(data, line_len, out, |src, dst| {
            let shifted = vaddq_u8(vld1q_u8(src), vdupq_n_u8(42));
            let nul = vceqzq_u8(shifted);
            let lf = vceqq_u8(shifted, vdupq_n_u8(0x0A));
            let cr = vceqq_u8(shifted, vdupq_n_u8(0x0D));
            let equals = vceqq_u8(shifted, vdupq_n_u8(b'='));
            let critical = vorrq_u8(vorrq_u8(nul, lf), vorrq_u8(cr, equals));
            vst1q_u8(dst, shifted);
            // Replace noncritical lane indices with 255 and find the first hit.
            usize::from(vminvq_u8(vornq_u8(vld1q_u8(LANES.as_ptr()), critical))).min(16)
        });
    }
}

#[cfg(test)]
fn encode_data_reference(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
    let mut col = 0usize;
    let last = data.len().saturating_sub(1);
    for (i, &b) in data.iter().enumerate() {
        let o = b.wrapping_add(42);
        let at_line_start = col == 0;
        let at_line_end = col + 1 >= line_len || i == last;
        let escape = match o {
            0x00 | 0x0A | 0x0D | b'=' => true,
            b'\t' | b' ' => at_line_start || at_line_end,
            b'.' => at_line_start,
            _ => false,
        };
        if escape {
            out.push(b'=');
            out.push(o.wrapping_add(64));
            col += 2;
        } else {
            out.push(o);
            col += 1;
        }
        if col >= line_len && i != last {
            out.extend_from_slice(b"\r\n");
            col = 0;
        }
    }
    if !data.is_empty() {
        out.extend_from_slice(b"\r\n");
    }
}

/// Result of decoding one article body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPart {
    pub name: String,
    pub part: Option<u32>,
    pub total: Option<u32>,
    pub file_size: u64,
    /// 0-based offset of the data within the file.
    pub offset: u64,
    pub data: Vec<u8>,
    pub pcrc32: Option<u32>,
    pub file_crc32: Option<u32>,
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    // keys are space separated `key=value`; `name=` is always last and may contain spaces
    let pat = format!("{key}=");
    let mut search = line;
    loop {
        let pos = search.find(&pat)?;
        let before_ok = pos == 0 || search.as_bytes()[pos - 1] == b' ';
        let rest = &search[pos + pat.len()..];
        if before_ok {
            if key == "name" {
                return Some(rest.trim_end_matches(['\r', '\n']));
            }
            return Some(
                rest.split(' ')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(['\r', '\n']),
            );
        }
        search = rest;
    }
}

fn num<T: std::str::FromStr>(line: &str, key: &str) -> Option<T> {
    field(line, key)?.parse().ok()
}

fn hex32(line: &str, key: &str) -> Option<u32> {
    u32::from_str_radix(field(line, key)?.trim(), 16).ok()
}

/// Decodes an article body produced by [`encode_part`] or any conforming
/// yEnc encoder. `body` must already be dot-unstuffed by the NNTP layer.
/// Verifies the part CRC32 and size when present.
pub fn decode_part(body: &[u8]) -> Result<DecodedPart, YencError> {
    decode_part_inner(body, false)
}

/// Decodes a verification sample and requires its yEnc size, range and CRC
/// metadata. The reference downloader also accepts legacy bodies without
/// those declarations.
pub fn decode_part_checked(body: &[u8]) -> Result<DecodedPart, YencError> {
    decode_part_inner(body, true)
}

fn decode_part_inner(body: &[u8], check_metadata: bool) -> Result<DecodedPart, YencError> {
    let mut lines = body
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));

    let begin = loop {
        match lines.next() {
            Some(l) if l.starts_with(b"=ybegin ") => break String::from_utf8_lossy(l).into_owned(),
            Some(_) => continue,
            None => return Err(YencError::MissingBegin),
        }
    };
    let name = field(&begin, "name")
        .ok_or(YencError::MalformedHeader("name"))?
        .to_string();
    let file_size: u64 = num(&begin, "size").ok_or(YencError::MalformedHeader("size"))?;
    let part: Option<u32> = num(&begin, "part");
    let total: Option<u32> = num(&begin, "total");

    let mut offset = 0u64;
    let mut part_end: Option<u64> = None;
    if part.is_some() {
        let l = lines.next().ok_or(YencError::MissingPart)?;
        if !l.starts_with(b"=ypart ") {
            return Err(YencError::MissingPart);
        }
        let l = String::from_utf8_lossy(l);
        let b: u64 = num(&l, "begin").ok_or(YencError::MalformedHeader("begin"))?;
        offset = b
            .checked_sub(1)
            .ok_or(YencError::MalformedHeader("begin"))?;
        part_end = num(&l, "end");
    }

    // Pre-size the output buffer from the declared part/file length plus one
    // line of slack so `out.reserve(line.len())` never triggers a final-line
    // doubling when escapes make the last line slightly longer than its decoded
    // bytes. Clamped to `body.len()` so untrusted headers cannot over-allocate.
    let expected_cap = part_end
        .and_then(|end| end.checked_sub(offset))
        .or_else(|| part.is_none().then_some(file_size))
        .map_or(body.len(), |n| {
            usize::try_from(n)
                .unwrap_or(body.len())
                .saturating_add(256)
                .min(body.len())
        });
    let mut data = Vec::with_capacity(expected_cap);
    let decode_line = select_line_decoder();

    let end_line = loop {
        let l = match lines.next() {
            Some(l) => l,
            None => return Err(YencError::MissingEnd),
        };
        if l.starts_with(b"=yend") {
            break String::from_utf8_lossy(l).into_owned();
        }
        decode_line(l, &mut data)?;
    };

    let declared: Option<u64> = num(&end_line, "size");
    if let Some(d) = declared
        && d != data.len() as u64
    {
        return Err(YencError::SizeMismatch {
            decoded: data.len() as u64,
            declared: d,
        });
    }
    let pcrc32 = hex32(&end_line, "pcrc32");
    let file_crc32 = hex32(&end_line, "crc32");
    let expected = if part.is_some() {
        pcrc32
    } else {
        pcrc32.or(file_crc32)
    };
    if check_metadata {
        if declared.is_none() {
            return Err(YencError::MalformedHeader("size"));
        }
        if part.is_some()
            && (part_end.is_none() || part_end != offset.checked_add(data.len() as u64))
        {
            return Err(YencError::MalformedHeader("end"));
        }
        if field(&end_line, "part").is_some() && num::<u32>(&end_line, "part") != part {
            return Err(YencError::MalformedHeader("part"));
        }
        if expected.is_none() {
            return Err(YencError::MalformedHeader("pcrc32/crc32"));
        }
    }
    let actual = crc32fast::hash(&data);
    if let Some(e) = expected
        && e != actual
    {
        return Err(YencError::CrcMismatch {
            expected: e,
            actual,
        });
    }
    Ok(DecodedPart {
        name,
        part,
        total,
        file_size,
        offset,
        data,
        pcrc32,
        file_crc32,
    })
}

type LineDecoder = fn(&[u8], &mut Vec<u8>) -> Result<(), YencError>;

fn select_line_decoder() -> LineDecoder {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            decode_line_avx2_entry
        } else {
            decode_line_sse2
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        decode_line_neon
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        decode_line_scalar
    }
}

/// WIDTH = 0 selects scalar decoding and never calls `write_chunk`.
///
/// # Safety
/// Given WIDTH readable source and writable destination bytes, `write_chunk`
/// must subtract 42 from all WIDTH bytes, store them to `dst`, and return the
/// length of the prefix before the first `=` escape byte (WIDTH if none).
/// Subsequent writes overwrite the stored bytes from the first escape onward.
#[inline(always)]
unsafe fn decode_line_with<const WIDTH: usize>(
    line: &[u8],
    out: &mut Vec<u8>,
    write_chunk: impl Fn(*const u8, *mut u8) -> usize,
) -> Result<(), YencError> {
    if line.is_empty() {
        return Ok(());
    }
    let start = out.len();
    // Every encoded byte produces at most one decoded byte (`=X` produces 1
    // from 2), so `line.len()` is a strict upper bound for this line.
    out.reserve(line.len());
    let src = line.as_ptr();
    let dst = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
    let len = line.len();
    let mut i = 0usize;
    let mut w = 0usize;

    // SAFETY: `dst` has at least `len` writable bytes and `w <= i` holds as an
    // invariant, so `len - w >= len - i`. Every chunk call checks
    // `i + WIDTH <= len`, guaranteeing WIDTH readable bytes in `src` and WIDTH
    // writable bytes in `dst`. Scalar writes check `i < len` (and `i + 1 < len`
    // for escapes). `set_len(start + w)` only runs on `Ok`, exposing exactly
    // the initialized decoded bytes.
    unsafe {
        while i < len {
            let mut scalar_end = len;
            if WIDTH != 0 && i + WIDTH <= len {
                let clean = write_chunk(src.add(i), dst.add(w));
                i += clean;
                w += clean;
                if clean == WIDTH {
                    continue;
                }
                if i + 1 >= len {
                    return Err(YencError::DanglingEscape);
                }
                dst.add(w).write((*src.add(i + 1)).wrapping_sub(64 + 42));
                w += 1;
                i += 2;
                // Finish part of a chunk in scalar code after an early hit
                // to avoid repeatedly scanning the same bytes in dense data.
                if clean >= WIDTH / 4 {
                    continue;
                }
                scalar_end = (i + WIDTH / 2).min(len);
            }
            while i < scalar_end {
                let c = *src.add(i);
                if c == b'=' {
                    if i + 1 >= len {
                        return Err(YencError::DanglingEscape);
                    }
                    dst.add(w).write((*src.add(i + 1)).wrapping_sub(64 + 42));
                    i += 2;
                    w += 1;
                } else {
                    dst.add(w).write(c.wrapping_sub(42));
                    i += 1;
                    w += 1;
                }
            }
        }
        out.set_len(start + w);
    }
    Ok(())
}

#[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn decode_line_scalar(line: &[u8], out: &mut Vec<u8>) -> Result<(), YencError> {
    // SAFETY: The zero-width decoder does not call the chunk writer.
    unsafe { decode_line_with::<0>(line, out, |_, _| unreachable!()) }
}

#[cfg(target_arch = "x86_64")]
fn decode_line_avx2_entry(line: &[u8], out: &mut Vec<u8>) -> Result<(), YencError> {
    // SAFETY: `select_line_decoder` checks `is_x86_feature_detected!("avx2")`
    // before returning this function pointer.
    unsafe { decode_line_avx2(line, out) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn decode_line_avx2(line: &[u8], out: &mut Vec<u8>) -> Result<(), YencError> {
    use std::arch::x86_64::*;

    // SAFETY: The caller detected AVX2. Each call receives 32 valid bytes per
    // buffer, stores all 32 decoded bytes, and returns the prefix before `=`.
    unsafe {
        decode_line_with::<32>(line, out, |src, dst| {
            let raw = _mm256_loadu_si256(src.cast());
            let eq = _mm256_cmpeq_epi8(raw, _mm256_set1_epi8(b'=' as i8));
            let decoded = _mm256_sub_epi8(raw, _mm256_set1_epi8(42));
            _mm256_storeu_si256(dst.cast(), decoded);
            (_mm256_movemask_epi8(eq) as u32).trailing_zeros() as usize
        })
    }
}

#[cfg(target_arch = "x86_64")]
fn decode_line_sse2(line: &[u8], out: &mut Vec<u8>) -> Result<(), YencError> {
    use std::arch::x86_64::*;

    // SAFETY: SSE2 is baseline on x86_64. Each call receives 16 valid bytes per
    // buffer, stores all 16 decoded bytes, and returns the prefix before `=`.
    unsafe {
        decode_line_with::<16>(line, out, |src, dst| {
            let raw = _mm_loadu_si128(src.cast());
            let eq = _mm_cmpeq_epi8(raw, _mm_set1_epi8(b'=' as i8));
            let decoded = _mm_sub_epi8(raw, _mm_set1_epi8(42));
            _mm_storeu_si128(dst.cast(), decoded);
            (_mm_movemask_epi8(eq) as u16).trailing_zeros() as usize
        })
    }
}

#[cfg(target_arch = "aarch64")]
fn decode_line_neon(line: &[u8], out: &mut Vec<u8>) -> Result<(), YencError> {
    use std::arch::aarch64::*;

    const LANES: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    // SAFETY: NEON is baseline on aarch64. Each call receives 16 valid bytes
    // per buffer, stores all 16 decoded bytes, and returns the prefix before `=`.
    unsafe {
        decode_line_with::<16>(line, out, |src, dst| {
            let raw = vld1q_u8(src);
            let eq = vceqq_u8(raw, vdupq_n_u8(b'='));
            let decoded = vsubq_u8(raw, vdupq_n_u8(42));
            vst1q_u8(dst, decoded);
            usize::from(vminvq_u8(vornq_u8(vld1q_u8(LANES.as_ptr()), eq))).min(16)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE_LENGTHS: [usize; 8] = [1, 2, 3, 16, 32, 64, 128, 256];

    fn random_data(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9u32;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    fn assert_data_matches_reference(data: &[u8], line_len: usize) {
        let mut expected = b"prefix".to_vec();
        encode_data_reference(data, line_len, &mut expected);

        let check = |name, encode: fn(&[u8], usize, &mut Vec<u8>)| {
            let mut actual = b"prefix".to_vec();
            encode(data, line_len, &mut actual);
            assert!(
                actual == expected,
                "{name} output differs for {} input bytes at line length {line_len}",
                data.len(),
            );
        };
        check("dispatch", encode_data);
        check("scalar", encode_data_scalar);
        #[cfg(target_arch = "x86_64")]
        {
            check("SSE2", encode_data_sse2);
            if std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: Runtime detection guarantees AVX2 support.
                check("AVX2", |data, line_len, out| unsafe {
                    encode_data_avx2(data, line_len, out);
                });
            }
        }
        #[cfg(target_arch = "aarch64")]
        check("NEON", encode_data_neon);
    }

    #[test]
    fn data_matches_reference_at_input_and_line_boundaries() {
        let data = random_data(716_800);
        for line_len in LINE_LENGTHS
            .into_iter()
            .chain([0, 17, 18, 33, 34, usize::MAX])
        {
            for len in [
                0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 63, 64, 126, 127, 128, 129, 255, 256, 1024,
                4097, 716_800,
            ] {
                assert_data_matches_reference(&data[..len], line_len);
            }
        }
    }

    #[test]
    fn data_matches_reference_for_all_values_at_every_column() {
        for line_len in LINE_LENGTHS {
            for col in 0..line_len {
                let mut data = vec![0; col];
                data.extend((0..=255u8).cycle().take(3 * 256));
                assert_data_matches_reference(&data, line_len);

                // The unescaped prefix places each test value at exactly col.
                let mut data = vec![0; 2 * line_len];
                for byte in 0..=255u8 {
                    data[col] = byte;
                    assert_data_matches_reference(&data, line_len);
                }
            }
        }
    }

    #[test]
    fn data_matches_reference_for_dense_escapes() {
        let shifted = [0x00u8, 0x0A, 0x0D, b'=', b' ', b'\t', b'.'];
        let critical = shifted.map(|byte| byte.wrapping_sub(42));
        for line_len in LINE_LENGTHS {
            for &byte in &critical {
                assert_data_matches_reference(&vec![byte; 4097], line_len);
            }
            for col in 0..line_len {
                let mut data = vec![0; col];
                data.extend(critical.into_iter().cycle().take(3 * line_len));
                assert_data_matches_reference(&data, line_len);
                for &last in &critical {
                    let mut data = vec![0; col];
                    data.push(last);
                    assert_data_matches_reference(&data, line_len);
                }
            }
        }
    }

    #[test]
    fn random_part_matches_reference_and_roundtrips() {
        let data = random_data(716_800);
        let mut article = Vec::new();
        encode_part(&data, &hdr("random.bin", data.len()), &mut article).unwrap();
        assert_eq!(decode_part(&article).unwrap().data, data);

        let body = article.splitn(3, |&byte| byte == b'\n').nth(2).unwrap();
        let end = body.windows(8).rposition(|w| w == b"\r\n=yend ").unwrap() + 2;
        let mut expected = Vec::new();
        encode_data_reference(&data, DEFAULT_LINE_LEN, &mut expected);
        assert_eq!(body[..end], expected);
    }

    fn hdr(name: &str, data_len: usize) -> PartHeader<'_> {
        PartHeader {
            name,
            part: 1,
            total: 1,
            file_size: data_len as u64,
            offset: 0,
            file_crc32: None,
            line_len: 128,
        }
    }

    #[test]
    fn roundtrip_all_byte_values() {
        let data: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
        let mut out = Vec::new();
        let crc = encode_part(&data, &hdr("all bytes.bin", data.len()), &mut out).unwrap();
        assert_eq!(crc, crc32fast::hash(&data));
        let d = decode_part(&out).unwrap();
        assert_eq!(d.data, data);
        assert_eq!(d.name, "all bytes.bin");
        assert_eq!(d.offset, 0);
        assert_eq!(d.pcrc32, Some(crc));
    }

    #[test]
    fn no_bare_critical_bytes_and_line_limits() {
        let data: Vec<u8> = (0..=255u8).cycle().take(50_000).collect();
        let mut out = Vec::new();
        encode_part(&data, &hdr("x", data.len()), &mut out).unwrap();
        for line in out.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let line = line.strip_suffix(b"\r").expect("CRLF endings");
            assert!(!line.contains(&0) && !line.contains(&b'\r'));
            if line.starts_with(b"=y") {
                continue;
            }
            assert!(line.len() <= 129, "line too long: {}", line.len());
            assert_ne!(line.first(), Some(&b'.'), "line must not start with a dot");
            assert_ne!(line.first(), Some(&b' '));
            assert_ne!(line.last(), Some(&b' '));
            assert_ne!(line.last(), Some(&b'\t'));
        }
    }

    #[test]
    fn multipart_offsets_and_file_crc() {
        let file: Vec<u8> = (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let parts = file.chunks(3_000).collect::<Vec<_>>();
        let file_crc = crc32fast::hash(&file);
        let mut rebuilt = vec![0u8; file.len()];
        let mut off = 0u64;
        for (i, p) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let h = PartHeader {
                name: "f.bin",
                part: i as u32 + 1,
                total: parts.len() as u32,
                file_size: file.len() as u64,
                offset: off,
                file_crc32: last.then_some(file_crc),
                line_len: 128,
            };
            let mut out = Vec::new();
            encode_part(p, &h, &mut out).unwrap();
            let d = decode_part(&out).unwrap();
            assert_eq!(d.offset, off);
            assert_eq!(d.part, Some(i as u32 + 1));
            assert_eq!(d.file_crc32, last.then_some(file_crc));
            rebuilt[d.offset as usize..d.offset as usize + d.data.len()].copy_from_slice(&d.data);
            off += p.len() as u64;
        }
        assert_eq!(rebuilt, file);
    }

    #[test]
    fn detects_corruption() {
        let data = vec![1u8; 1000];
        let mut out = Vec::new();
        encode_part(&data, &hdr("x", 1000), &mut out).unwrap();
        let pos = out.iter().position(|&b| b == 43).unwrap(); // 1+42
        out[pos] = 44;
        assert!(matches!(
            decode_part(&out),
            Err(YencError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn rejects_header_injection_in_name() {
        let mut out = Vec::new();
        for bad in ["a\r\n=yend", "", " lead", "tab\tname", "nul\0"] {
            assert_eq!(
                encode_part(b"x", &hdr(bad, 1), &mut out),
                Err(YencError::InvalidName)
            );
        }
    }

    #[test]
    fn preserves_leading_double_dots_in_unstuffed_body() {
        // The NNTP layer already undoes dot-stuffing. An encoder that does not
        // escape '.' at column 0 encodes two consecutive 0x04 bytes as "..";
        // yEnc decoding must preserve both bytes instead of stripping one dot.
        let body = b"=ybegin line=128 size=2 name=d\r\n..\r\n=yend size=2\r\n";
        let d = decode_part(body).unwrap();
        let dot_byte = b'.'.wrapping_sub(42);
        assert_eq!(d.data, vec![dot_byte, dot_byte]);
    }

    #[test]
    fn empty_part() {
        let mut out = Vec::new();
        encode_part(&[], &hdr("e", 0), &mut out).unwrap();
        assert_eq!(decode_part(&out).unwrap().data, Vec::<u8>::new());
    }

    #[test]
    fn realistic_initial_capacity_and_all_escaped_roundtrip() {
        let typical: Vec<u8> = (0..100_000usize)
            .map(|i| (i.wrapping_mul(31)) as u8)
            .collect();
        let mut out = Vec::new();
        encode_part(&typical, &hdr("t.bin", typical.len()), &mut out).unwrap();
        assert!(
            out.capacity() < encoded_len_bound(typical.len(), DEFAULT_LINE_LEN),
            "expected < 2x worst-case allocation, got {}",
            out.capacity()
        );
        assert_eq!(decode_part(&out).unwrap().data, typical);

        // Adversarial 100%-escaped payload (214 + 42 == 0x00 mod 256) grows cleanly.
        let all_escaped = vec![214u8; 4096];
        let mut out2 = Vec::new();
        encode_part(&all_escaped, &hdr("esc.bin", all_escaped.len()), &mut out2).unwrap();
        assert_eq!(decode_part(&out2).unwrap().data, all_escaped);
    }

    fn decode_line_reference(line: &[u8], out: &mut Vec<u8>) -> Result<(), YencError> {
        let mut it = line.iter();
        while let Some(&c) = it.next() {
            if c == b'=' {
                let n = it.next().ok_or(YencError::DanglingEscape)?;
                out.push(n.wrapping_sub(64).wrapping_sub(42));
            } else {
                out.push(c.wrapping_sub(42));
            }
        }
        Ok(())
    }

    fn assert_decode_line_matches_reference(line: &[u8]) {
        let mut expected_buf = b"prefix".to_vec();
        let expected = decode_line_reference(line, &mut expected_buf);

        let check = |name, decode: LineDecoder| {
            let mut actual_buf = b"prefix".to_vec();
            let actual = decode(line, &mut actual_buf);
            assert_eq!(
                actual,
                expected,
                "{name} status differs for {} bytes",
                line.len()
            );
            if expected.is_ok() {
                assert_eq!(
                    actual_buf,
                    expected_buf,
                    "{name} output differs for {} bytes",
                    line.len()
                );
            } else {
                assert_eq!(
                    actual_buf,
                    b"prefix",
                    "{name} mutated out len on error for {} bytes",
                    line.len()
                );
            }
        };

        check("dispatch", select_line_decoder());
        check("scalar", decode_line_scalar);
        #[cfg(target_arch = "x86_64")]
        {
            check("SSE2", decode_line_sse2);
            if std::arch::is_x86_feature_detected!("avx2") {
                check("AVX2", decode_line_avx2_entry);
            }
        }
        #[cfg(target_arch = "aarch64")]
        check("NEON", decode_line_neon);
    }

    #[test]
    fn decode_line_matches_reference_at_boundaries_and_escapes() {
        // Lengths around every SIMD width (0..=140, plus 256 and 1025).
        let raw_clean: Vec<u8> = (0..1025usize)
            .map(|i| {
                let b = (i % 256) as u8;
                if b == b'=' { b'A' } else { b }
            })
            .collect();
        for len in (0..=70).chain([127, 128, 129, 255, 256, 1025]) {
            assert_decode_line_matches_reference(&raw_clean[..len]);
        }

        // Single escape placed at every lane offset (0..=64) including trailing dangling '='.
        for len in 1..=65 {
            for pos in 0..len {
                let mut line = raw_clean[..len].to_vec();
                line[pos] = b'=';
                assert_decode_line_matches_reference(&line);
            }
        }

        // Dense escapes: consecutive `==` pairs, alternating `=X`, and trailing dangling `=`.
        for len in 0..=70 {
            let mut dense = Vec::with_capacity(len * 2 + 1);
            for i in 0..len {
                dense.push(b'=');
                dense.push((i % 256) as u8);
            }
            assert_decode_line_matches_reference(&dense);
            dense.push(b'=');
            assert_decode_line_matches_reference(&dense);
        }

        // All 256 byte values both unescaped and escaped.
        for b in 0..=255u8 {
            let mut line = vec![b'Z'; 40];
            line[15] = b'=';
            line[16] = b;
            line[31] = b'=';
            line[32] = b;
            assert_decode_line_matches_reference(&line);
        }
    }

    #[test]
    fn decode_part_preallocates_without_overshooting_malformed_ypart() {
        // Normal part: single allocation with no final-line doubling.
        let data = random_data(716_800);
        let mut article = Vec::new();
        encode_part(&data, &hdr("prealloc.bin", data.len()), &mut article).unwrap();
        let decoded = decode_part(&article).unwrap();
        assert_eq!(decoded.data, data);
        assert!(
            decoded.data.capacity() <= data.len() + 256,
            "unexpected growth: cap={} len={}",
            decoded.data.capacity(),
            data.len()
        );

        // Hostile huge `=ypart end=` must be clamped to `body.len()` (no OOM).
        let hostile = b"=ybegin part=1 total=1 line=128 size=4 name=bad.bin\r\n=ypart begin=1 end=999999999999\r\nABCD\r\n=yend size=4 part=1\r\n";
        let decoded = decode_part(hostile).unwrap();
        assert_eq!(decoded.data.len(), 4);
        assert!(decoded.data.capacity() <= hostile.len());
    }
}
