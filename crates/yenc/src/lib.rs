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

/// Realistic initial capacity for `encode_part`: typical binary payloads expand
/// by ~3–4% (escaped bytes + CRLFs + headers). `Vec` still grows automatically
/// if an adversarial payload escapes many bytes, avoiding 2× worst-case
/// over-allocation on every segment.
fn estimated_encoded_len(n: usize, line_len: usize) -> usize {
    let line_len = line_len.max(1);
    n + n / 16 + (n / line_len + 1) * 2 + 512
}

/// Encodes one part, appending the complete article body (headers, data,
/// trailer, CRLF line endings) to `out`. Returns the CRC32 of `data`.
pub fn encode_part(data: &[u8], h: &PartHeader<'_>, out: &mut Vec<u8>) -> Result<u32, YencError> {
    validate_name(h.name)?;
    if h.part == 0 || h.total == 0 || h.part > h.total {
        return Err(YencError::MalformedHeader("part/total"));
    }
    let line_len = if h.line_len == 0 {
        DEFAULT_LINE_LEN
    } else {
        h.line_len
    };
    let crc = crc32fast::hash(data);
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
    Ok(crc)
}

fn encode_data(data: &[u8], line_len: usize, out: &mut Vec<u8>) {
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
/// yEnc encoder. `body` must already be dot-unstuffed by the NNTP layer
/// (a leading `..` is nevertheless tolerated and treated as `.`).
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
    let mut data = Vec::new();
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

    let end_line = loop {
        let l = match lines.next() {
            Some(l) => l,
            None => return Err(YencError::MissingEnd),
        };
        if l.starts_with(b"=yend") {
            break String::from_utf8_lossy(l).into_owned();
        }
        let l = if l.starts_with(b"..") { &l[1..] } else { l };
        let mut it = l.iter();
        while let Some(&c) = it.next() {
            if c == b'=' {
                let n = it.next().ok_or(YencError::DanglingEscape)?;
                data.push(n.wrapping_sub(64).wrapping_sub(42));
            } else {
                data.push(c.wrapping_sub(42));
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn tolerates_dot_stuffed_lines() {
        // Byte 4 encodes to '.', which we escape at line start, but a foreign
        // encoder may not: simulate a dot-stuffed line "..".
        let body = b"=ybegin line=128 size=1 name=d\r\n..\r\n=yend size=1\r\n";
        let d = decode_part(body).unwrap();
        assert_eq!(d.data, vec![b'.'.wrapping_sub(42)]);
    }

    #[test]
    fn empty_part() {
        let mut out = Vec::new();
        encode_part(&[], &hdr("e", 0), &mut out).unwrap();
        assert_eq!(decode_part(&out).unwrap().data, Vec::<u8>::new());
    }

    #[test]
    fn realistic_initial_capacity_and_all_escaped_roundtrip() {
        // Typical binary payload does not over-allocate 2x.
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
        // No line in encoded output ever begins with '.' (NNTP dot-safe).
        assert_ne!(out2.first(), Some(&b'.'));
        assert!(!out2.windows(2).any(|w| w == b"\n."));
    }
}
