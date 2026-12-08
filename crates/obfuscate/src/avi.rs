//! Safe, exact-length, in-place streaming RIFF/AVI metadata sanitizer.
//!
//! Strips identifying container metadata (`LIST INFO`: `INAM`, `ISFT`, `ICMT`,
//! `IART`, `ICOP`, `ISRC`, `ITCH`, `IENC`, `IPRD`, `ISBJ`, `IKEY`, `IGNR`,
//! `ICRD`, etc.) that `ffprobe`, MediaInfo and header scanners read while
//! keeping **`LIST hdrl` (`avih`, `strh`, `strf`, `strn`, `odml`), `LIST movi`
//! payloads, `idx1` frame indices, and OpenDML `RIFF AVIX` extensions
//! bit-for-bit untouched**:
//!
//! * Rewrites any `LIST INFO` chunk (before `movi`, inside `hdrl`, or trailing
//!   after `movi`/`idx1`) **in-place** to an exact-length RIFF `JUNK` chunk
//!   with a zero-filled payload (preserving RIFF 2-byte word alignment padding).
//! * Works in **O(1) RAM** (~128 bytes) regardless of file size, streaming
//!   `movi` and `idx1` through [`AviSanitizer::try_advance_passthrough`] with
//!   zero copies.
//! * Total output byte length always equals total input byte length so every
//!   `idx1` and OpenDML `indx`/`ix00` byte offset stays valid and direct NNTP
//!   streaming works without remuxing or client-side decryption.
//! * Non-AVI files (including `RIFF WAVE`, `RIFF WEBP`) or malformed chunk
//!   structures fall back cleanly to passthrough without modifying a single byte.

/// Summary of what [`AviSanitizer`] touched while streaming a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AviSanitizeStats {
    pub detected_avi: bool,
    pub chunks_cleared: usize,
    pub bytes_cleared: u64,
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    /// Bytes remaining inside this `RIFF` or `LIST` container (including any
    /// trailing alignment pad belonging to child chunks inside it).
    remaining: u64,
    /// Whether the container itself is followed by a 1-byte RIFF pad when its
    /// declared size is odd.
    pad: u64,
}

enum State {
    /// Reading the leading 12-byte `RIFF <size> <form>` header.
    DetectRiff { hdr: Vec<u8> },
    /// Reading the 8-byte chunk header (`fourcc` + `u32 LE size`), extended to
    /// 12 bytes for `LIST` / `RIFF` chunks so we can inspect the 4-byte list/form type.
    ReadHeader { hdr: Vec<u8> },
    /// Passing through unmodified bytes (e.g. `movi`, `idx1`, `avih`, `strl`).
    /// Eligible for zero-copy [`AviSanitizer::try_advance_passthrough`].
    SkipBytes { remaining: u64 },
    /// Zero-filling a scrubbed `LIST INFO` payload rewritten as `JUNK`.
    ZeroBytes { remaining: u64 },
    /// Unmodified passthrough until EOF.
    Passthrough,
}

/// Streaming, exact-length RIFF/AVI metadata sanitizer.
///
/// Feed bytes in arbitrary chunk sizes via [`push`](Self::push) and flush any
/// trailing buffered header bytes with [`finish`](Self::finish). The total
/// output length is guaranteed to equal the total input length.
pub struct AviSanitizer {
    stack: Vec<Frame>,
    state: State,
    stats: AviSanitizeStats,
}

impl Default for AviSanitizer {
    fn default() -> Self {
        Self::new()
    }
}

impl AviSanitizer {
    pub fn new() -> Self {
        Self {
            stack: Vec::with_capacity(4),
            state: State::DetectRiff {
                hdr: Vec::with_capacity(12),
            },
            stats: AviSanitizeStats::default(),
        }
    }

    pub fn stats(&self) -> AviSanitizeStats {
        self.stats
    }

    /// Zero-copy fast path for callers holding a chunk of `len` bytes.
    ///
    /// Returns `true` when the entire `len`-byte chunk is guaranteed to pass
    /// through unmodified (e.g. inside `movi`, `idx1`, or non-AVI passthrough),
    /// advancing internal state with zero allocations or copies.
    pub fn try_advance_passthrough(&mut self, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        match &mut self.state {
            State::Passthrough => true,
            State::SkipBytes { remaining } if len as u64 <= *remaining => {
                *remaining -= len as u64;
                if *remaining == 0 {
                    self.after_chunk_finished();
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
                State::SkipBytes { remaining } => {
                    let take = (*remaining).min(input.len() as u64) as usize;
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.after_chunk_finished();
                    }
                }
                State::ZeroBytes { remaining } => {
                    let take = (*remaining).min(input.len() as u64) as usize;
                    out.resize(out.len() + take, 0);
                    input = &input[take..];
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.after_chunk_finished();
                    }
                }
                State::DetectRiff { hdr } => {
                    let need = 12usize.saturating_sub(hdr.len()).min(input.len());
                    hdr.extend_from_slice(&input[..need]);
                    input = &input[need..];
                    if hdr.len() < 12 {
                        return;
                    }
                    let buf = std::mem::take(hdr);
                    out.extend_from_slice(&buf);
                    let riff_size = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64;
                    if &buf[0..4] != b"RIFF" || &buf[8..12] != b"AVI " || riff_size < 4 {
                        self.state = State::Passthrough;
                        continue;
                    }
                    self.stats.detected_avi = true;
                    let pad = riff_size & 1;
                    self.stack.push(Frame {
                        remaining: riff_size - 4,
                        pad,
                    });
                    self.state = State::ReadHeader {
                        hdr: Vec::with_capacity(12),
                    };
                    self.pop_completed_frames();
                }
                State::ReadHeader { hdr } => {
                    // Top-level after `RIFF AVI ` finishes: only descend into
                    // OpenDML `RIFF AVIX` chunks (12-byte header).
                    let at_root = self.stack.is_empty();
                    let min_hdr = if at_root { 12 } else { 8 };
                    if hdr.len() < min_hdr {
                        let need = (min_hdr - hdr.len()).min(input.len());
                        hdr.extend_from_slice(&input[..need]);
                        input = &input[need..];
                        if hdr.len() < min_hdr {
                            return;
                        }
                    }

                    if at_root {
                        let buf = std::mem::take(hdr);
                        out.extend_from_slice(&buf);
                        let sz = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64;
                        if &buf[0..4] == b"RIFF" && &buf[8..12] == b"AVIX" && sz >= 4 {
                            self.stack.push(Frame {
                                remaining: sz - 4,
                                pad: sz & 1,
                            });
                            self.state = State::ReadHeader {
                                hdr: Vec::with_capacity(12),
                            };
                            self.pop_completed_frames();
                        } else {
                            self.state = State::Passthrough;
                        }
                        continue;
                    }

                    // Inside a `RIFF` or `LIST` container: if fewer than 8 bytes
                    // remain in the parent, pass trailing padding/slack through.
                    let parent_rem = self.stack.last().unwrap().remaining;
                    if parent_rem < 8 {
                        let buf = std::mem::take(hdr);
                        out.extend_from_slice(&buf);
                        self.state = State::Passthrough;
                        continue;
                    }

                    // For `LIST` chunks we need 4 extra bytes to read the list type.
                    if &hdr[0..4] == b"LIST" && hdr.len() < 12 {
                        let need = (12 - hdr.len()).min(input.len());
                        hdr.extend_from_slice(&input[..need]);
                        input = &input[need..];
                        if hdr.len() < 12 {
                            return;
                        }
                    }

                    let buf = std::mem::take(hdr);
                    let fourcc = [buf[0], buf[1], buf[2], buf[3]];
                    let chunk_size = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64;
                    let padded_size = chunk_size.saturating_add(chunk_size & 1);
                    let total_on_wire = 8u64.saturating_add(padded_size);

                    // Guard against corrupt chunk sizes overflowing the parent
                    // (except allow a missing final 1-byte pad at the very end
                    // of a container when `8 + chunk_size == parent_rem`).
                    let exact_fit_no_pad = 8u64.saturating_add(chunk_size) == parent_rem;
                    let consume_from_parent = if total_on_wire <= parent_rem {
                        total_on_wire
                    } else if exact_fit_no_pad {
                        parent_rem
                    } else {
                        out.extend_from_slice(&buf);
                        self.state = State::Passthrough;
                        continue;
                    };

                    if &fourcc == b"LIST" {
                        if chunk_size < 4 {
                            out.extend_from_slice(&buf);
                            self.state = State::Passthrough;
                            continue;
                        }
                        let list_type = [buf[8], buf[9], buf[10], buf[11]];
                        let body_after_type = consume_from_parent - 12;
                        self.stack.last_mut().unwrap().remaining -= consume_from_parent;

                        if &list_type == b"INFO" {
                            // Rewrite `LIST <size> INFO ...` in-place to
                            // `JUNK <size> 0x00...` of the exact same byte length!
                            out.extend_from_slice(b"JUNK");
                            out.extend_from_slice(&buf[4..8]);
                            out.extend_from_slice(&[0u8; 4]);
                            self.stats.chunks_cleared += 1;
                            self.stats.bytes_cleared += chunk_size;
                            if body_after_type == 0 {
                                self.after_chunk_finished();
                            } else {
                                self.state = State::ZeroBytes {
                                    remaining: body_after_type,
                                };
                            }
                        } else if &list_type == b"hdrl" {
                            // Descend into `hdrl` in case a tool placed a nested
                            // `LIST INFO` inside the header list.
                            out.extend_from_slice(&buf);
                            let pad = consume_from_parent - (8 + chunk_size);
                            self.stack.push(Frame {
                                remaining: chunk_size - 4,
                                pad,
                            });
                            self.state = State::ReadHeader {
                                hdr: Vec::with_capacity(12),
                            };
                            self.pop_completed_frames();
                        } else {
                            // `movi`, `strl`, `odml`, etc.: emit header verbatim
                            // and zero-copy passthrough the entire body.
                            out.extend_from_slice(&buf);
                            if body_after_type == 0 {
                                self.after_chunk_finished();
                            } else {
                                self.state = State::SkipBytes {
                                    remaining: body_after_type,
                                };
                            }
                        }
                    } else {
                        let body_bytes = consume_from_parent - 8;
                        self.stack.last_mut().unwrap().remaining -= consume_from_parent;
                        out.extend_from_slice(&buf);
                        if body_bytes == 0 {
                            self.after_chunk_finished();
                        } else {
                            self.state = State::SkipBytes {
                                remaining: body_bytes,
                            };
                        }
                    }
                }
            }
        }
    }

    /// Flushes any trailing buffered header bytes at EOF.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        match &mut self.state {
            State::DetectRiff { hdr } | State::ReadHeader { hdr } => {
                out.extend_from_slice(hdr);
                hdr.clear();
            }
            State::SkipBytes { .. } | State::ZeroBytes { .. } | State::Passthrough => {}
        }
        self.state = State::Passthrough;
    }

    fn after_chunk_finished(&mut self) {
        self.pop_completed_frames();
        if matches!(
            self.state,
            State::SkipBytes { .. } | State::ZeroBytes { .. }
        ) {
            self.state = State::ReadHeader {
                hdr: Vec::with_capacity(12),
            };
        }
    }

    fn pop_completed_frames(&mut self) {
        while let Some(top) = self.stack.last().copied() {
            if top.remaining == 0 {
                self.stack.pop();
                if top.pad > 0 {
                    // Emit trailing odd-length container alignment byte verbatim.
                    self.state = State::SkipBytes { remaining: top.pad };
                    return;
                }
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len() + (payload.len() & 1));
        out.extend_from_slice(fourcc);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() & 1 == 1 {
            out.push(0);
        }
        out
    }

    fn list(list_type: &[u8; 4], children: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + children.len());
        body.extend_from_slice(list_type);
        body.extend_from_slice(children);
        chunk(b"LIST", &body)
    }

    fn riff(form: &[u8; 4], children: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + children.len());
        body.extend_from_slice(form);
        body.extend_from_slice(children);
        chunk(b"RIFF", &body)
    }

    fn run_chunked(input: &[u8], chunk_size: usize) -> (Vec<u8>, AviSanitizeStats) {
        let mut san = AviSanitizer::new();
        let mut out = Vec::with_capacity(input.len());
        for part in input.chunks(chunk_size) {
            if san.try_advance_passthrough(part.len()) {
                out.extend_from_slice(part);
            } else {
                san.push(part, &mut out);
            }
        }
        san.finish(&mut out);
        assert_eq!(out.len(), input.len(), "output length must match input");
        (out, san.stats())
    }

    fn sample_avi(info_after_movi: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let avih = chunk(b"avih", &[0x11u8; 56]);
        let strh = chunk(b"strh", b"vidsXVID\x00\x00\x00\x00\x00\x00\x00\x00");
        let strn = chunk(b"strn", b"Spanish AC3\0");
        let hdrl = list(
            b"hdrl",
            &[avih, list(b"strl", &[strh, strn].concat())].concat(),
        );

        let mut info_items = Vec::new();
        // Odd-length INAM + ISFT + ICMT to exercise RIFF word-alignment padding.
        info_items.extend(chunk(b"INAM", b"Secret.Release.2026-UPLOADER"));
        info_items.extend(chunk(b"ISFT", b"Lavf60.16.100\0"));
        info_items.extend(chunk(b"ICMT", b"Downloaded from private tracker"));
        let info = list(b"INFO", &info_items);

        let movi_payload = vec![0x5Au8; 64 * 1024];
        let movi = list(b"movi", &chunk(b"00dc", &movi_payload));
        let idx1 = chunk(b"idx1", &[0xCCu8; 64]);

        let body = if info_after_movi {
            [hdrl, movi.clone(), idx1.clone(), info].concat()
        } else {
            [hdrl, info, movi.clone(), idx1.clone()].concat()
        };
        (riff(b"AVI ", &body), movi, idx1)
    }

    #[test]
    fn scrubs_list_info_before_and_after_movi_across_chunk_sizes() {
        for info_after in [false, true] {
            let (avi, movi, idx1) = sample_avi(info_after);
            let (baseline, stats) = run_chunked(&avi, avi.len());
            assert!(stats.detected_avi);
            assert_eq!(stats.chunks_cleared, 1);
            assert!(stats.bytes_cleared > 0);

            let text = String::from_utf8_lossy(&baseline);
            assert!(!text.contains("Secret.Release.2026-UPLOADER"));
            assert!(!text.contains("Lavf60.16.100"));
            assert!(!text.contains("private tracker"));
            // Header stream name, movi, and idx1 remain untouched.
            assert!(text.contains("Spanish AC3"));
            assert!(baseline.windows(movi.len()).any(|w| w == movi.as_slice()));
            assert!(baseline.windows(idx1.len()).any(|w| w == idx1.as_slice()));
            assert!(baseline.windows(4).any(|w| w == b"JUNK"));

            for sz in [1usize, 3, 7, 13, 64, 4096] {
                let (streamed, st) = run_chunked(&avi, sz);
                assert_eq!(streamed, baseline, "mismatch at chunk size {sz}");
                assert_eq!(st, stats);
            }
        }
    }

    #[test]
    fn scrubs_list_info_inside_opendml_avix_extension() {
        let (avi1, _, _) = sample_avi(false);
        let avix_info = list(b"INFO", &chunk(b"ICMT", b"Trailing AVIX Tag\0"));
        let avix_movi = list(b"movi", &chunk(b"00dc", &[0x33u8; 4096]));
        let avix = riff(b"AVIX", &[avix_movi.clone(), avix_info].concat());
        let full = [avi1, avix].concat();

        let (out, stats) = run_chunked(&full, 17);
        assert!(stats.detected_avi);
        assert_eq!(stats.chunks_cleared, 2);
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("Secret.Release.2026-UPLOADER"));
        assert!(!text.contains("Trailing AVIX Tag"));
        assert!(
            out.windows(avix_movi.len())
                .any(|w| w == avix_movi.as_slice())
        );
    }

    #[test]
    fn non_avi_riff_and_corrupt_inputs_pass_through_unchanged() {
        let wav = riff(b"WAVE", &chunk(b"fmt ", &[0u8; 16]));
        let (out, stats) = run_chunked(&wav, 5);
        assert_eq!(out, wav);
        assert!(!stats.detected_avi);
        assert_eq!(stats.chunks_cleared, 0);

        let truncated = b"RIFF\x10\x00\x00\x00AVI LIST\xFF\xFF\xFF\x7FINFOabc";
        let (out2, _) = run_chunked(truncated, 3);
        assert_eq!(out2, truncated);
    }
}
