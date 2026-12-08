//! Container header probe (Matroska/WebM EBML + MP4/MOV ISO BMFF) and
//! MediaInfo snapshot normalization.
//!
//! Works in two modes with zero external dependencies:
//! * **File mode** (`probe_file`): seeks directly to `Info`/`Tracks` (including
//!   via `SeekHead`) or `moov`.
//! * **Streaming mode** (`StreamProbe`): inspects bytes as they pass through
//!   RAM with zero disk writes and bounded memory (<= 4 MiB), including
//!   non-faststart MP4s (`moov` after `mdat` by skipping `mdat` payload without
//!   buffering it!).

use crate::lang::parse_language_from_string;
use crate::{AudioTrack, MediaProbeInfo, ProbeSource, SubtitleTrack};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

const MAX_HEADER: u64 = 64 * 1024 * 1024;
const MAX_STREAM_CAPTURE: usize = 4 * 1024 * 1024;
/// Larger cap for MP4 `moov` boxes (a 2–3 hour multi-track remux can have a
/// 4–12 MiB `moov` due to `stsz`/`stco` sample tables). Freed immediately once
/// parsed.
const MAX_MP4_MOOV_CAPTURE: usize = 16 * 1024 * 1024;
/// Cap for AVI `LIST INFO` chunks when probing metadata.
const MAX_AVI_INFO_CAPTURE: usize = 256 * 1024;

// ------------------------------------------------ magic-byte video sniff --

/// Sniffs a video container's canonical extension from the first 12+ bytes of
/// a file (used for extensionless files like `a8f9k2m1p9q7`).
pub fn sniff_video_ext_bytes(magic: &[u8]) -> Option<&'static str> {
    if magic.len() < 12 {
        return None;
    }
    if magic[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        // Distinguish WebM vs Matroska if DocType appears in initial bytes
        if magic.windows(4).any(|w| w == b"webm") {
            return Some("webm");
        }
        return Some("mkv");
    }
    if matches!(
        &magic[4..8],
        b"ftyp" | b"moov" | b"mdat" | b"free" | b"wide" | b"skip"
    ) {
        if &magic[4..8] == b"ftyp" && magic.get(8..12) == Some(b"qt  ") {
            return Some("mov");
        }
        return Some("mp4");
    }
    if &magic[..4] == b"RIFF" && &magic[8..12] == b"AVI " {
        return Some("avi");
    }
    if &magic[..4] == b"OggS" {
        return Some("ogm");
    }
    if &magic[..4] == b"FLV\x01" {
        return Some("flv");
    }
    None
}

/// Sniffs a video container's extension by reading the first 64 bytes of `path`.
pub fn sniff_video_ext(path: &Path) -> Option<&'static str> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 64];
    let n = f.read(&mut buf).ok()?;
    sniff_video_ext_bytes(&buf[..n])
}

// -------------------------------------------------- MediaInfo snapshot --

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    General,
    Video,
    Audio,
    Text,
    Other,
    Image,
    Menu,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::General,
        Kind::Video,
        Kind::Audio,
        Kind::Text,
        Kind::Other,
        Kind::Image,
        Kind::Menu,
    ];

    pub fn from_name(name: &str) -> Option<Kind> {
        Some(match name {
            "General" => Kind::General,
            "Video" => Kind::Video,
            "Audio" => Kind::Audio,
            "Text" => Kind::Text,
            "Other" => Kind::Other,
            "Image" => Kind::Image,
            "Menu" => Kind::Menu,
            _ => return None,
        })
    }
}

pub type Track = Vec<(String, String)>;

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    streams: HashMap<Kind, Vec<Track>>,
    /// Normalized key → last non-empty value per track (built once in `push`,
    /// avoiding a `HashMap` allocation on every `get` call).
    normalized: HashMap<Kind, Vec<HashMap<String, String>>>,
}

pub fn normalize_key(key: &str) -> String {
    key.replace(['(', ')'], "")
        .replace(['/', '*', ':', '.'], "_")
        .to_lowercase()
}

fn strip_punct(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_punctuation()).collect()
}

fn first_entry(s: &str) -> String {
    s.split_whitespace().next().unwrap_or("").to_string()
}

fn parse_int(s: &str) -> i64 {
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(0)
}

/// Parses MediaInfo `Duration` (milliseconds, e.g. `"8880320"` or `"8880320.000"`,
/// or `Duration_Seconds`) into whole seconds.
fn parse_duration_ms_to_secs(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ms: f64 = trimmed.split('/').next()?.trim().parse().ok()?;
    if ms <= 0.0 || !ms.is_finite() {
        return None;
    }
    // MediaInfo reports milliseconds (or seconds if small float with `.`? Standard
    // MediaInfo General/Duration is always milliseconds, e.g. 120000 for 2 min).
    let secs = (ms / 1000.0).round() as u64;
    (secs > 0).then_some(secs)
}

impl Snapshot {
    pub fn push(&mut self, kind: Kind, track: Track) {
        let mut norm = HashMap::with_capacity(track.len());
        for (k, v) in &track {
            norm.insert(normalize_key(k), v.clone());
        }
        self.streams.entry(kind).or_default().push(track);
        self.normalized.entry(kind).or_default().push(norm);
    }

    pub fn count(&self, kind: Kind) -> usize {
        self.streams.get(&kind).map_or(0, Vec::len)
    }

    pub fn is_empty(&self) -> bool {
        self.streams.values().all(Vec::is_empty)
    }

    pub fn get(&self, kind: Kind, n: usize, keys: &[&str]) -> String {
        let Some(norm) = self.normalized.get(&kind).and_then(|s| s.get(n)) else {
            return String::new();
        };
        for key in keys {
            if let Some(v) = norm.get(&normalize_key(key))
                && !v.trim().is_empty()
            {
                return v.clone();
            }
        }
        String::new()
    }

    fn contains(&self, kind: Kind, n: usize, search: &str, keys: &[&str]) -> String {
        let Some(track) = self.streams.get(&kind).and_then(|s| s.get(n)) else {
            return String::new();
        };
        let needle = search.to_lowercase();
        for key in keys {
            if let Some((_, v)) = track.iter().rev().find(|(k, _)| k == key)
                && !v.trim().is_empty()
                && v.to_lowercase().contains(&needle)
            {
                return search.to_string();
            }
        }
        String::new()
    }
}

pub fn parse_channels(channels: &str) -> i64 {
    let mut highest = 0;
    for part in channels.split('/') {
        if part.to_lowercase().contains("object") {
            continue;
        }
        let p: String = part.chars().filter(|c| !c.is_ascii_alphabetic()).collect();
        let mut ch: i64 = 0;
        for s in p.split(|c: char| !c.is_ascii_digit()) {
            if !s.is_empty() {
                match s.parse::<i32>() {
                    Ok(v) => ch += i64::from(v),
                    Err(_) => return 0,
                }
            }
        }
        highest = highest.max(ch);
    }
    highest
}

/// Converts a MediaInfo/native [`Snapshot`] into normalized [`MediaProbeInfo`].
pub fn gather(
    snapshot: &Snapshot,
    basename: &str,
    is_disc_file: bool,
    source: ProbeSource,
) -> MediaProbeInfo {
    let mut d = MediaProbeInfo {
        source,
        ..Default::default()
    };

    // ---- general (title & duration)
    let raw_title = snapshot.get(Kind::General, 0, &["Movie", "Title", "Track"]);
    d.container_title = raw_title.trim().to_string();
    let dur_ms = snapshot.get(Kind::General, 0, &["Duration"]);
    d.duration_secs = parse_duration_ms_to_secs(&dur_ms).or_else(|| {
        let v_dur = snapshot.get(Kind::Video, 0, &["Duration"]);
        parse_duration_ms_to_secs(&v_dur)
    });

    // ---- video
    let mut height = parse_int(&snapshot.get(Kind::Video, 0, &["Height"]));
    let mut width = parse_int(&snapshot.get(Kind::Video, 0, &["Width"]));
    let mvc = snapshot.get(Kind::Video, 0, &["MultiView_Count"]);
    if mvc == "2" && width > 0 && height > 0 {
        let aspect = width as f32 / height as f32;
        if aspect > 3.0 {
            width /= 2;
        } else if aspect < 1.5 {
            height /= 2;
        }
    }
    d.width = width;
    d.height = height;

    let codec_id = snapshot.get(Kind::Video, 0, &["CodecID"]);
    let mut video_codec = snapshot.get(Kind::Video, 0, &["CodecID/Hint", "Format"]);
    if video_codec.to_lowercase().contains("microsoft") {
        video_codec = snapshot.get(Kind::Video, 0, &["Format"]);
    }
    if codec_id.eq_ignore_ascii_case("XVID") {
        video_codec = "XVID".to_string();
    }
    if video_codec.to_lowercase().contains("mpeg") {
        let version: String = snapshot
            .get(Kind::Video, 0, &["Format_Version"])
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if let Ok(v) = version.parse::<i32>() {
            video_codec = format!("MPEG-{v}");
        }
    }
    let mut vc = first_entry(&video_codec);
    if vc.eq_ignore_ascii_case("avc") || vc.eq_ignore_ascii_case("x264") {
        vc = "h264".to_string();
    }
    if vc.eq_ignore_ascii_case("hevc") || vc.eq_ignore_ascii_case("x265") {
        vc = "h265".to_string();
    }
    d.video_codec = vc;
    d.hdr_format = snapshot.get(
        Kind::Video,
        0,
        &[
            "HDR_Format_Commercial",
            "HDR_Format_Compatibility",
            "HDR_Format",
        ],
    );

    // ---- audio
    let mut audio_count = parse_int(&snapshot.get(Kind::General, 0, &["AudioCount"])) as usize;
    if audio_count == 0 {
        audio_count = snapshot.count(Kind::Audio);
    }
    let ac_search = [
        "Format",
        "Format_Profile",
        "Format_Commercial",
        "Format_Commercial_IfAny",
        "CodecID",
        "Codec",
    ];
    for i in 0..audio_count.min(snapshot.count(Kind::Audio)) {
        let mut codec = snapshot.contains(Kind::Audio, i, "TrueHD", &ac_search);
        if codec.is_empty() {
            codec = snapshot.contains(Kind::Audio, i, "Atmos", &ac_search);
        }
        if codec.is_empty() {
            codec = snapshot.contains(Kind::Audio, i, "DTS", &ac_search);
        }
        if codec.is_empty() {
            codec = strip_punct(&snapshot.get(Kind::Audio, i, &["Format"]));
        }

        let add = snapshot.get(Kind::Audio, i, &["Format_AdditionalFeatures"]);
        if !add.is_empty() {
            if codec.eq_ignore_ascii_case("dts") {
                if add.starts_with("XLL") {
                    codec = if add.ends_with('X') {
                        "DTS-X"
                    } else {
                        "DTSHD-MA"
                    }
                    .to_string();
                }
                if add == "ES" {
                    codec = "DTS-ES".to_string();
                }
                if add == "XBR" {
                    codec = "DTSHD-HRA".to_string();
                }
            }
            if codec.eq_ignore_ascii_case("TrueHD") && add.eq_ignore_ascii_case("16-ch") {
                codec = "Atmos".to_string();
            }
        }

        let profile = snapshot.get(Kind::Audio, i, &["Format_Profile", "Format_profile"]);
        if !profile.is_empty() {
            if codec.eq_ignore_ascii_case("dts") {
                if profile.contains("ES") {
                    codec = "DTS-ES".to_string();
                }
                if profile.contains("HRA") {
                    codec = "DTSHD-HRA".to_string();
                }
                if profile.contains("MA") {
                    codec = "DTSHD-MA".to_string();
                }
                if profile.contains('X') {
                    codec = "DTS-X".to_string();
                }
            }
            if codec.eq_ignore_ascii_case("TrueHD") && profile.contains("Atmos") {
                codec = "Atmos".to_string();
            }
            if codec.eq_ignore_ascii_case("MPEG Audio") {
                let cid = snapshot.get(Kind::Audio, i, &["CodecID"]);
                if cid == "55"
                    || cid.eq_ignore_ascii_case("A_MPEG/L3")
                    || profile.eq_ignore_ascii_case("Layer 3")
                {
                    codec = "MP3".to_string();
                } else if cid.eq_ignore_ascii_case("A_MPEG/L2")
                    || profile.eq_ignore_ascii_case("Layer 2")
                {
                    codec = "MP2".to_string();
                }
            }
        }

        if codec.eq_ignore_ascii_case("ac3")
            || codec.eq_ignore_ascii_case("dts")
            || codec.eq_ignore_ascii_case("TrueHD")
        {
            let comm = snapshot
                .get(
                    Kind::Audio,
                    i,
                    &["Format_Commercial", "Format_Commercial_IfAny"],
                )
                .to_lowercase();
            if !comm.is_empty() {
                if comm.contains("master audio") {
                    codec = "DTSHD-MA".to_string();
                }
                if comm.contains("high resolution audio") {
                    codec = "DTSHD-HRA".to_string();
                }
                if comm.contains("extended")
                    || comm.contains("es matrix")
                    || comm.contains("es discrete")
                {
                    codec = "DTS-ES".to_string();
                }
                if comm.contains("atmos") {
                    codec = "Atmos".to_string();
                }
                if comm.contains("ex audio") {
                    codec = "AC3EX".to_string();
                }
            }
        }

        let mut ch = parse_channels(&snapshot.get(Kind::Audio, i, &["Channel(s)"]));
        let ch2 = parse_channels(&snapshot.get(Kind::Audio, i, &["Channel(s)_Original"]));
        if ch2 > ch {
            ch = ch2;
        }

        let lang = snapshot.get(Kind::Audio, i, &["Language", "Language/String"]);
        let language = if lang.is_empty() {
            if is_disc_file || basename.is_empty() {
                String::new()
            } else {
                parse_language_from_string(&basename.to_lowercase())
            }
        } else {
            parse_language_from_string(&lang)
        };
        d.audio.push(AudioTrack {
            codec,
            channels: ch,
            language,
        });
    }

    // ---- embedded subtitles
    let text_count = parse_int(&snapshot.get(Kind::General, 0, &["TextCount"])) as usize;
    let stream_count = parse_int(&snapshot.get(Kind::Text, 0, &["StreamCount"])) as usize;
    let subs = if text_count > 0 {
        text_count
    } else {
        stream_count
    };
    for i in 0..subs.min(snapshot.count(Kind::Text)) {
        let lang = snapshot.get(Kind::Text, i, &["Language", "Language/String"]);
        let forced = snapshot.get(Kind::Text, i, &["Forced"]);
        d.subtitles.push(SubtitleTrack {
            language: parse_language_from_string(&lang),
            forced: forced.eq_ignore_ascii_case("true") || forced.eq_ignore_ascii_case("yes"),
        });
    }
    // ---- container extension fallback from General Format
    let gen_fmt = snapshot.get(Kind::General, 0, &["Format"]).to_lowercase();
    d.container_ext = if gen_fmt.contains("webm") {
        "webm".into()
    } else if gen_fmt.contains("matroska") {
        "mkv".into()
    } else if gen_fmt.contains("quicktime") {
        "mov".into()
    } else if gen_fmt.contains("mpeg-4") {
        "mp4".into()
    } else if gen_fmt.contains("avi") {
        "avi".into()
    } else {
        String::new()
    };
    d
}

/// `MediaFile.isDiscFile` for optical disc structures the renamer skips.
pub fn is_disc_file(file_name: &str) -> bool {
    let l = file_name.to_lowercase();
    l == "video_ts.ifo"
        || l == "index.bdmv"
        || l == "hv000i01.ifo"
        || (l.starts_with("vts_") && (l.ends_with(".ifo") || l.ends_with(".vob")))
}

/// External subtitle file language + forced flag from its stem.
pub fn external_subtitle(basename: &str) -> SubtitleTrack {
    let mut short = basename.to_lowercase();
    let mut forced = false;
    if short.contains("forced") {
        forced = true;
        short = super::cached_regex(r"[!-/:-@\[-`{-~]*forced")
            .replace_all(&short, "")
            .into_owned();
    }
    SubtitleTrack {
        language: parse_language_from_string(&short),
        forced,
    }
}

// --------------------------------------------------- Native MKV & MP4 --

fn kv(track: &mut Track, k: &str, v: impl Into<String>) {
    let v = v.into();
    if !v.is_empty() {
        track.push((k.to_string(), v));
    }
}

fn language(tag: &str) -> String {
    let t = tag.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("und") {
        return String::new();
    }
    if t.eq_ignore_ascii_case("pt-br") {
        return t.to_string();
    }
    t.split(['-', '_']).next().unwrap_or(t).to_string()
}

const EBML: u32 = 0x1A45_DFA3;
const SEGMENT: u32 = 0x1853_8067;
const SEEK_HEAD: u32 = 0x114D_9B74;
const SEEK: u32 = 0x4DBB;
const SEEK_ID: u32 = 0x53AB;
const SEEK_POSITION: u32 = 0x53AC;
const INFO: u32 = 0x1549_A966;
const TIMESTAMP_SCALE: u32 = 0x2A_D7B1;
const DURATION: u32 = 0x4489;
const TITLE: u32 = 0x7BA9;
const TRACKS: u32 = 0x1654_AE6B;
const CLUSTER: u32 = 0x1F43_B675;
const TRACK_ENTRY: u32 = 0xAE;
const TRACK_TYPE: u32 = 0x83;
const CODEC_ID: u32 = 0x86;
const CODEC_PRIVATE: u32 = 0x63A2;
const LANGUAGE: u32 = 0x22_B59C;
const LANGUAGE_BCP47: u32 = 0x22_B59D;
const FLAG_DEFAULT: u32 = 0x88;
const FLAG_FORCED: u32 = 0x55AA;
const VIDEO: u32 = 0xE0;
const PIXEL_WIDTH: u32 = 0xB0;
const PIXEL_HEIGHT: u32 = 0xBA;
const STEREO_MODE: u32 = 0x53B8;
const COLOUR: u32 = 0x55B0;
const TRANSFER: u32 = 0x55BA;
const MASTERING: u32 = 0x55D0;
const AUDIO: u32 = 0xE1;
const CHANNELS: u32 = 0x9F;
const BLOCK_ADDITION_MAPPING: u32 = 0x41E4;
const BLOCK_ADD_ID_TYPE: u32 = 0x41E7;

fn ebml_id(b: &[u8]) -> Option<(u32, usize)> {
    let first = *b.first()?;
    let len = first.leading_zeros() as usize + 1;
    if len > 4 || b.len() < len {
        return None;
    }
    Some((
        b[..len].iter().fold(0u32, |a, x| (a << 8) | u32::from(*x)),
        len,
    ))
}

fn ebml_size(b: &[u8]) -> Option<(Option<u64>, usize)> {
    let first = *b.first()?;
    let len = first.leading_zeros() as usize + 1;
    if len > 8 || b.len() < len {
        return None;
    }
    let mask = if len == 8 { 0 } else { 0xFFu8 >> len };
    let mut v = u64::from(first & mask);
    let mut all_ones = (first & mask) == mask;
    for x in &b[1..len] {
        v = (v << 8) | u64::from(*x);
        all_ones &= *x == 0xFF;
    }
    Some((if all_ones { None } else { Some(v) }, len))
}

fn ebml_children(mut b: &[u8]) -> Vec<(u32, &[u8])> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let Some((id, il)) = ebml_id(b) else { break };
        let Some((size, sl)) = ebml_size(&b[il..]) else {
            break;
        };
        let start = il + sl;
        let end = match size {
            Some(s) => start
                .saturating_add(usize::try_from(s).unwrap_or(usize::MAX))
                .min(b.len()),
            None => b.len(),
        };
        out.push((id, &b[start..end]));
        b = &b[end..];
    }
    out
}

fn uint(b: &[u8]) -> u64 {
    b.iter().take(8).fold(0u64, |a, x| (a << 8) | u64::from(*x))
}

fn ebml_float(b: &[u8]) -> Option<f64> {
    match b.len() {
        4 => Some(f64::from(f32::from_be_bytes(b.try_into().ok()?))),
        8 => Some(f64::from_be_bytes(b.try_into().ok()?)),
        _ => None,
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .trim_end_matches('\0')
        .to_string()
}

fn read_header<R: Read + Seek>(f: &mut R) -> Option<(u32, Option<u64>, u64)> {
    let mut buf = [0u8; 12];
    let pos = f.stream_position().ok()?;
    let n = f.read(&mut buf).ok()?;
    let (id, il) = ebml_id(&buf[..n])?;
    let (size, sl) = ebml_size(&buf[il..n])?;
    let body = pos + (il + sl) as u64;
    f.seek(SeekFrom::Start(body)).ok()?;
    Some((id, size, body))
}

fn read_body<R: Read>(f: &mut R, size: u64) -> Option<Vec<u8>> {
    if size > MAX_HEADER {
        return None;
    }
    let mut v = vec![0u8; usize::try_from(size).ok()?];
    f.read_exact(&mut v).ok()?;
    Some(v)
}

#[derive(Default)]
struct MkvInfo {
    title: String,
    duration_ms: Option<u64>,
}

fn parse_mkv_info(data: &[u8]) -> MkvInfo {
    let mut info = MkvInfo::default();
    let mut scale_ns: u64 = 1_000_000;
    let mut raw_dur: Option<f64> = None;
    for (id, body) in ebml_children(data) {
        match id {
            TITLE => info.title = text(body).trim().to_string(),
            TIMESTAMP_SCALE => {
                let s = uint(body);
                if s > 0 {
                    scale_ns = s;
                }
            }
            DURATION => raw_dur = ebml_float(body),
            _ => {}
        }
    }
    if let Some(d) = raw_dur
        && d > 0.0
        && d.is_finite()
    {
        let ms = (d * (scale_ns as f64) / 1_000_000.0).round();
        if ms > 0.0 && ms < (u64::MAX as f64) {
            info.duration_ms = Some(ms as u64);
        }
    }
    info
}

fn matroska<R: Read + Seek>(f: &mut R) -> Option<Snapshot> {
    let (id, size, body) = read_header(f)?;
    if id != EBML {
        return None;
    }
    f.seek(SeekFrom::Start(body + size?)).ok()?;
    let (id, seg_size, seg_start) = read_header(f)?;
    if id != SEGMENT {
        return None;
    }
    let seg_end = seg_size.map(|s| seg_start.saturating_add(s));
    let mut tracks_pos: Option<u64> = None;
    let mut info_pos: Option<u64> = None;
    let mut tracks_bytes: Option<Vec<u8>> = None;
    let mut mkv_info: Option<MkvInfo> = None;
    let mut pos = seg_start;

    for _ in 0..10_000 {
        if seg_end.is_some_and(|e| pos >= e) {
            break;
        }
        if tracks_bytes.is_some() && mkv_info.is_some() {
            break;
        }
        if f.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let Some((id, size, body)) = read_header(f) else {
            break;
        };
        match id {
            INFO => {
                if let Some(sz) = size
                    && let Some(data) = read_body(f, sz)
                {
                    mkv_info = Some(parse_mkv_info(&data));
                }
            }
            TRACKS => {
                if let Some(sz) = size {
                    tracks_bytes = read_body(f, sz);
                }
            }
            SEEK_HEAD => {
                if let Some(sz) = size
                    && let Some(data) = read_body(f, sz)
                {
                    for (cid, seek) in ebml_children(&data) {
                        if cid != SEEK {
                            continue;
                        }
                        let fields = ebml_children(seek);
                        let target = fields
                            .iter()
                            .find(|(i, _)| *i == SEEK_ID)
                            .map(|(_, v)| uint(v));
                        let at = fields
                            .iter()
                            .find(|(i, _)| *i == SEEK_POSITION)
                            .map(|(_, v)| uint(v));
                        if let Some(at) = at {
                            if target == Some(u64::from(TRACKS)) {
                                tracks_pos = Some(seg_start.saturating_add(at));
                            } else if target == Some(u64::from(INFO)) {
                                info_pos = Some(seg_start.saturating_add(at));
                            }
                        }
                    }
                }
            }
            CLUSTER => break,
            _ => {}
        }
        match size {
            Some(s) => pos = body.saturating_add(s),
            None => break,
        }
    }

    if mkv_info.is_none()
        && let Some(at) = info_pos
        && f.seek(SeekFrom::Start(at)).is_ok()
        && let Some((INFO, Some(sz), _)) = read_header(f)
        && let Some(data) = read_body(f, sz)
    {
        mkv_info = Some(parse_mkv_info(&data));
    }
    if tracks_bytes.is_none()
        && let Some(at) = tracks_pos
        && f.seek(SeekFrom::Start(at)).is_ok()
        && let Some((TRACKS, Some(sz), _)) = read_header(f)
    {
        tracks_bytes = read_body(f, sz);
    }

    let tracks = tracks_bytes?;
    tracks_snapshot(&tracks, mkv_info.as_ref())
}

fn mkv_video_format(codec: &str, private: &[u8], t: &mut Track) {
    let (format, version) = match codec {
        "V_MPEG4/ISO/AVC" => ("AVC", ""),
        "V_MPEGH/ISO/HEVC" => ("HEVC", ""),
        "V_AV1" => ("AV1", ""),
        "V_VP9" => ("VP9", ""),
        "V_VP8" => ("VP8", ""),
        "V_MPEG4/ISO/ASP" | "V_MPEG4/ISO/SP" | "V_MPEG4/ISO/AP" => ("MPEG-4 Visual", ""),
        "V_MPEG1" => ("MPEG Video", "Version 1"),
        "V_MPEG2" => ("MPEG Video", "Version 2"),
        "V_THEORA" => ("Theora", ""),
        "V_PRORES" => ("ProRes", ""),
        "V_MS/VFW/FOURCC" if private.len() >= 20 => {
            let fourcc = text(&private[16..20]);
            kv(t, "CodecID", fourcc.clone());
            let f = match fourcc.to_uppercase().as_str() {
                "XVID" | "DIVX" | "DX50" | "FMP4" | "MP4V" => "MPEG-4 Visual",
                "WVC1" => "VC-1",
                "H264" | "AVC1" | "X264" => "AVC",
                _ => "",
            };
            kv(t, "Format", f);
            return;
        }
        _ => ("", ""),
    };
    kv(t, "CodecID", codec);
    kv(t, "Format", format);
    kv(t, "Format_Version", version);
}

fn mkv_audio_format(codec: &str, t: &mut Track) {
    let (format, profile, commercial) = match codec {
        "A_AC3" | "A_AC3/BSID9" | "A_AC3/BSID10" => ("AC-3", "", ""),
        "A_EAC3" => ("E-AC-3", "", ""),
        "A_DTS" | "A_DTS/EXPRESS" => ("DTS", "", ""),
        "A_DTS/LOSSLESS" => ("DTS", "MA / Core", ""),
        "A_TRUEHD" => ("MLP FBA", "", "Dolby TrueHD"),
        "A_MLP" => ("MLP", "", ""),
        "A_OPUS" => ("Opus", "", ""),
        "A_VORBIS" => ("Vorbis", "", ""),
        "A_FLAC" => ("FLAC", "", ""),
        "A_ALAC" => ("ALAC", "", ""),
        "A_MPEG/L3" => ("MPEG Audio", "Layer 3", ""),
        "A_MPEG/L2" => ("MPEG Audio", "Layer 2", ""),
        c if c.starts_with("A_AAC") => ("AAC", "", ""),
        c if c.starts_with("A_PCM") => ("PCM", "", ""),
        _ => ("", "", ""),
    };
    kv(t, "Format", format);
    kv(t, "Format_Profile", profile);
    kv(t, "Format_Commercial_IfAny", commercial);
    kv(t, "CodecID", codec);
}

fn tracks_snapshot(data: &[u8], info: Option<&MkvInfo>) -> Option<Snapshot> {
    let mut snap = Snapshot::default();
    let (mut audio, mut text_count) = (0, 0);
    let mut general: Track = vec![("Format".into(), "Matroska".into())];
    if let Some(info) = info {
        if !info.title.is_empty() {
            general.push(("Movie".into(), info.title.clone()));
            general.push(("Title".into(), info.title.clone()));
        }
        if let Some(ms) = info.duration_ms {
            general.push(("Duration".into(), ms.to_string()));
        }
    }
    for (id, entry) in ebml_children(data) {
        if id != TRACK_ENTRY {
            continue;
        }
        let fields = ebml_children(entry);
        let get = |want: u32| fields.iter().find(|(i, _)| *i == want).map(|(_, v)| *v);
        let ttype = get(TRACK_TYPE).map(uint).unwrap_or(0);
        let codec = get(CODEC_ID).map(text).unwrap_or_default();
        let lang = match (get(LANGUAGE_BCP47), get(LANGUAGE)) {
            (Some(b), _) => language(&text(b)),
            (None, Some(l)) => language(&text(l)),
            (None, None) => "en".to_string(), // Matroska default: "eng"
        };
        let mut t: Track = Vec::new();
        match ttype {
            1 => {
                mkv_video_format(&codec, get(CODEC_PRIVATE).unwrap_or(&[]), &mut t);
                if let Some(v) = get(VIDEO) {
                    let vf = ebml_children(v);
                    let vget = |want: u32| vf.iter().find(|(i, _)| *i == want).map(|(_, v)| *v);
                    kv(
                        &mut t,
                        "Width",
                        vget(PIXEL_WIDTH)
                            .map(|b| uint(b).to_string())
                            .unwrap_or_default(),
                    );
                    kv(
                        &mut t,
                        "Height",
                        vget(PIXEL_HEIGHT)
                            .map(|b| uint(b).to_string())
                            .unwrap_or_default(),
                    );
                    match vget(STEREO_MODE).map(uint) {
                        Some(1 | 11) => {
                            kv(&mut t, "MultiView_Count", "2");
                            kv(&mut t, "MultiView_Layout", "Side by Side");
                        }
                        Some(2 | 3) => {
                            kv(&mut t, "MultiView_Count", "2");
                            kv(&mut t, "MultiView_Layout", "Top-Bottom");
                        }
                        _ => {}
                    }
                    let (mut pq, mut mastering) = (false, false);
                    if let Some(colour) = vget(COLOUR) {
                        for (cid, cv) in ebml_children(colour) {
                            if cid == TRANSFER && uint(cv) == 16 {
                                pq = true;
                            }
                            if cid == MASTERING {
                                mastering = true;
                            }
                        }
                    }
                    let dolby_vision = fields
                        .iter()
                        .filter(|(i, _)| *i == BLOCK_ADDITION_MAPPING)
                        .any(|(_, m)| {
                            ebml_children(m).iter().any(|(i, v)| {
                                *i == BLOCK_ADD_ID_TYPE
                                    && matches!(uint(v), 0x6476_6343 | 0x6476_7643)
                            })
                        });
                    match (dolby_vision, pq) {
                        (true, true) => {
                            kv(&mut t, "HDR_Format", "Dolby Vision");
                            kv(&mut t, "HDR_Format_Compatibility", "HDR10");
                        }
                        (true, false) => kv(&mut t, "HDR_Format", "Dolby Vision"),
                        (false, true) => {
                            if mastering {
                                kv(&mut t, "HDR_Format", "SMPTE ST 2086");
                            }
                            kv(&mut t, "HDR_Format_Compatibility", "HDR10");
                        }
                        _ => {}
                    }
                }
                snap.push(Kind::Video, t);
            }
            2 => {
                audio += 1;
                mkv_audio_format(&codec, &mut t);
                if let Some(a) = get(AUDIO)
                    && let Some((_, ch)) =
                        ebml_children(a).into_iter().find(|(i, _)| *i == CHANNELS)
                {
                    kv(&mut t, "Channel(s)", uint(ch).to_string());
                }
                kv(&mut t, "Language", lang);
                kv(
                    &mut t,
                    "Default",
                    if get(FLAG_DEFAULT).map(uint).unwrap_or(1) == 1 {
                        "Yes"
                    } else {
                        "No"
                    },
                );
                snap.push(Kind::Audio, t);
            }
            17 => {
                text_count += 1;
                kv(&mut t, "CodecID", codec);
                kv(&mut t, "Language", lang);
                kv(
                    &mut t,
                    "Forced",
                    if get(FLAG_FORCED).map(uint).unwrap_or(0) == 1 {
                        "Yes"
                    } else {
                        "No"
                    },
                );
                snap.push(Kind::Text, t);
            }
            _ => {}
        }
    }
    general.push(("AudioCount".into(), audio.to_string()));
    general.push(("TextCount".into(), text_count.to_string()));
    snap.push(Kind::General, general);
    Some(snap)
}

// ------------------------------------------------------------------ MP4 --

fn mp4_boxes(mut b: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    while b.len() >= 8 {
        let size32 = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
        let typ = [b[4], b[5], b[6], b[7]];
        let (header, size) = match size32 {
            0 => (8usize, b.len() as u64),
            1 if b.len() >= 16 => (
                16usize,
                u64::from_be_bytes(b[8..16].try_into().unwrap_or([0; 8])),
            ),
            1 => break,
            s => (8usize, s),
        };
        let size = usize::try_from(size).unwrap_or(usize::MAX).min(b.len());
        if size < header {
            break;
        }
        out.push((typ, &b[header..size]));
        b = &b[size..];
    }
    out
}

fn find<'a>(b: &'a [u8], path: &[&[u8; 4]]) -> Option<&'a [u8]> {
    let (first, rest) = path.split_first()?;
    let (_, body) = mp4_boxes(b).into_iter().find(|(t, _)| t == *first)?;
    if rest.is_empty() {
        Some(body)
    } else {
        find(body, rest)
    }
}

fn be16(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 2)
        .map(|s| u64::from(u16::from_be_bytes([s[0], s[1]])))
        .unwrap_or(0)
}

fn be32(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 4)
        .map(|s| u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
        .unwrap_or(0)
}

fn be64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

fn mp4_mvhd_duration_ms(moov: &[u8]) -> Option<u64> {
    let mvhd = find(moov, &[b"mvhd"])?;
    let version = *mvhd.first()?;
    let (timescale, duration) = if version == 1 {
        if mvhd.len() < 32 {
            return None;
        }
        (be32(mvhd, 20), be64(mvhd, 24))
    } else {
        if mvhd.len() < 20 {
            return None;
        }
        (be32(mvhd, 12), be32(mvhd, 16))
    };
    if timescale == 0 || duration == 0 {
        return None;
    }
    Some(duration.saturating_mul(1000) / timescale)
}

/// Extracts MP4 iTunes title (`moov -> udta -> meta -> ilst -> ©nam -> data`).
fn mp4_title(moov: &[u8]) -> Option<String> {
    let udta = find(moov, &[b"udta"])?;
    let meta = find(udta, &[b"meta"])?;
    // `meta` is a FullBox (4 bytes version+flags) before child boxes, though
    // some muxers omit the 4-byte header: try both.
    let ilst = meta
        .get(4..)
        .and_then(|m| find(m, &[b"ilst"]))
        .or_else(|| find(meta, &[b"ilst"]))?;
    let nam = find(ilst, &[b"\xA9nam"])?;
    let data = find(nam, &[b"data"])?;
    // `data` box: 4 bytes type + 4 bytes locale + UTF-8 payload
    let payload = data.get(8..)?;
    let s = String::from_utf8_lossy(payload).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn mp4<R: Read + Seek>(f: &mut R) -> Option<Snapshot> {
    let len = f.seek(SeekFrom::End(0)).ok()?;
    let mut pos = 0u64;
    for _ in 0..1000 {
        let Some(min_end) = pos.checked_add(8) else {
            break;
        };
        if min_end > len {
            break;
        }
        f.seek(SeekFrom::Start(pos)).ok()?;
        let mut h = [0u8; 16];
        f.read_exact(&mut h[..8]).ok()?;
        let mut size = u64::from(u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
        let mut header = 8u64;
        if size == 1 {
            if pos.checked_add(16).is_none_or(|e| e > len) {
                break;
            }
            f.read_exact(&mut h[8..16]).ok()?;
            size = u64::from_be_bytes(h[8..16].try_into().ok()?);
            header = 16;
        } else if size == 0 {
            size = len - pos;
        }
        if size < header || size > len - pos {
            break;
        }
        if &h[4..8] == b"moov" {
            let body = read_body(f, size - header)?;
            return moov_snapshot(&body);
        }
        let Some(next) = pos.checked_add(size) else {
            break;
        };
        pos = next;
    }
    None
}

fn moov_snapshot(moov: &[u8]) -> Option<Snapshot> {
    let mut snap = Snapshot::default();
    let (mut audio, mut text_count) = (0, 0);
    let mut general: Track = vec![("Format".into(), "MPEG-4".into())];
    if let Some(title) = mp4_title(moov) {
        general.push(("Movie".into(), title.clone()));
        general.push(("Title".into(), title));
    }
    if let Some(ms) = mp4_mvhd_duration_ms(moov) {
        general.push(("Duration".into(), ms.to_string()));
    }
    for (typ, trak) in mp4_boxes(moov) {
        if &typ != b"trak" {
            continue;
        }
        let Some(mdia) = find(trak, &[b"mdia"]) else {
            continue;
        };
        let handler = find(mdia, &[b"hdlr"])
            .and_then(|h| h.get(8..12))
            .map(|s| [s[0], s[1], s[2], s[3]])
            .unwrap_or_default();
        let lang = find(mdia, &[b"mdhd"])
            .and_then(|m| {
                let at = if m.first() == Some(&1) { 32 } else { 20 };
                let packed = be16(m, at) as u16;
                let chars: String = [(packed >> 10) & 31, (packed >> 5) & 31, packed & 31]
                    .iter()
                    .map(|c| char::from(u8::try_from(c + 0x60).unwrap_or(b'?')))
                    .collect();
                chars
                    .chars()
                    .all(|c| c.is_ascii_lowercase())
                    .then_some(chars)
            })
            .map(|l| language(&l))
            .unwrap_or_default();
        let stsd = find(mdia, &[b"minf", b"stbl", b"stsd"]);
        let entry = stsd
            .and_then(|s| s.get(8..))
            .and_then(|s| mp4_boxes(s).into_iter().next());
        let mut t: Track = Vec::new();
        match &handler {
            b"vide" => {
                if let Some((fourcc, body)) = entry {
                    let code = String::from_utf8_lossy(&fourcc).to_string();
                    kv(&mut t, "CodecID", code);
                    let format = match &fourcc {
                        b"avc1" | b"avc3" => "AVC",
                        b"hvc1" | b"hev1" | b"dvh1" | b"dvhe" => "HEVC",
                        b"av01" => "AV1",
                        b"vp09" => "VP9",
                        b"mp4v" => "MPEG-4 Visual",
                        b"apcn" | b"apch" | b"apcs" | b"apco" | b"ap4h" => "ProRes",
                        _ => "",
                    };
                    kv(&mut t, "Format", format);
                    kv(&mut t, "Width", be16(body, 24).to_string());
                    kv(&mut t, "Height", be16(body, 26).to_string());
                    let children = body.get(78..).map(mp4_boxes).unwrap_or_default();
                    let dv = matches!(&fourcc, b"dvh1" | b"dvhe")
                        || children.iter().any(|(c, _)| c == b"dvcC" || c == b"dvvC");
                    let pq = children.iter().any(|(c, b)| {
                        c == b"colr" && b.get(..4) == Some(b"nclx") && be16(b, 6) == 16
                    });
                    let mastering = children.iter().any(|(c, _)| c == b"mdcv");
                    match (dv, pq) {
                        (true, true) => {
                            kv(&mut t, "HDR_Format", "Dolby Vision");
                            kv(&mut t, "HDR_Format_Compatibility", "HDR10");
                        }
                        (true, false) => kv(&mut t, "HDR_Format", "Dolby Vision"),
                        (false, true) => {
                            if mastering {
                                kv(&mut t, "HDR_Format", "SMPTE ST 2086");
                            }
                            kv(&mut t, "HDR_Format_Compatibility", "HDR10");
                        }
                        _ => {}
                    }
                }
                snap.push(Kind::Video, t);
            }
            b"soun" => {
                audio += 1;
                if let Some((fourcc, body)) = entry {
                    kv(
                        &mut t,
                        "CodecID",
                        String::from_utf8_lossy(&fourcc).to_string(),
                    );
                    let mut channels = be16(body, 16);
                    let children = body.get(28..).map(mp4_boxes).unwrap_or_default();
                    let (format, profile) = match &fourcc {
                        b"mp4a" => ("AAC", ""),
                        b"ac-3" => ("AC-3", ""),
                        b"ec-3" => ("E-AC-3", ""),
                        b"dtsc" | b"dtse" => ("DTS", ""),
                        b"dtsh" => ("DTS", "HRA / Core"),
                        b"dtsl" => ("DTS", "MA / Core"),
                        b"mlpa" => ("MLP FBA", ""),
                        b"Opus" => ("Opus", ""),
                        b"fLaC" => ("FLAC", ""),
                        b"alac" => ("ALAC", ""),
                        b".mp3" => ("MPEG Audio", "Layer 3"),
                        b"lpcm" | b"sowt" | b"twos" | b"ipcm" => ("PCM", ""),
                        _ => ("", ""),
                    };
                    kv(&mut t, "Format", format);
                    kv(&mut t, "Format_Profile", profile);
                    if &fourcc == b"mlpa" {
                        kv(&mut t, "Format_Commercial_IfAny", "Dolby TrueHD");
                    }
                    const ACMOD: [u64; 8] = [2, 1, 2, 3, 3, 4, 4, 5];
                    if let Some((_, dac3)) = children.iter().find(|(c, _)| c == b"dac3")
                        && dac3.len() >= 3
                    {
                        let bits = u32::from_be_bytes([0, dac3[0], dac3[1], dac3[2]]);
                        channels = ACMOD[((bits >> 11) & 7) as usize] + u64::from((bits >> 10) & 1);
                    }
                    if let Some((_, dec3)) = children.iter().find(|(c, _)| c == b"dec3")
                        && dec3.len() >= 5
                    {
                        let num_ind_sub = usize::from(dec3[1] & 7) + 1;
                        let bits = u32::from_be_bytes([dec3[2], dec3[3], dec3[4], 0]);
                        channels = ACMOD[((bits >> 17) & 7) as usize] + u64::from((bits >> 16) & 1);
                        let mut at = 2;
                        for _ in 0..num_ind_sub {
                            let num_dep = dec3.get(at + 2).map(|b| (b >> 1) & 15).unwrap_or(0);
                            at += if num_dep > 0 { 4 } else { 3 };
                        }
                        if dec3.get(at).is_some_and(|b| b & 1 == 1) {
                            kv(
                                &mut t,
                                "Format_Commercial_IfAny",
                                "Dolby Digital Plus with Dolby Atmos",
                            );
                        }
                    }
                    kv(&mut t, "Channel(s)", channels.to_string());
                }
                kv(&mut t, "Language", lang);
                snap.push(Kind::Audio, t);
            }
            b"sbtl" | b"subt" | b"text" | b"clcp" => {
                text_count += 1;
                kv(&mut t, "Language", lang);
                snap.push(Kind::Text, t);
            }
            _ => {}
        }
    }
    general.push(("AudioCount".into(), audio.to_string()));
    general.push(("TextCount".into(), text_count.to_string()));
    snap.push(Kind::General, general);
    Some(snap)
}

// ------------------------------------------------------------------ AVI --

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn avi_cstr(bytes: &[u8]) -> String {
    let trimmed = bytes.split(|&b| b == 0).next().unwrap_or(bytes);
    String::from_utf8_lossy(trimmed).trim().to_string()
}

fn avi_stream_language(name: &str) -> Option<String> {
    let direct = parse_language_from_string(name);
    if !direct.is_empty() {
        return Some(direct);
    }
    crate::lang::detect_filename_languages(name, &[])
        .into_iter()
        .next()
}

fn avi_iter_chunks(data: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= data.len() {
        let fourcc = [data[off], data[off + 1], data[off + 2], data[off + 3]];
        let size = le32(data, off + 4) as usize;
        let start = off + 8;
        let end = match start.checked_add(size) {
            Some(e) if e <= data.len() => e,
            _ => break,
        };
        out.push((fourcc, &data[start..end]));
        off = end.saturating_add(size & 1);
    }
    out
}

fn avi_info_title(info_body: &[u8]) -> Option<String> {
    for (fourcc, payload) in avi_iter_chunks(info_body) {
        if &fourcc == b"INAM" {
            let title = avi_cstr(payload);
            if !title.is_empty() {
                return Some(title);
            }
        }
    }
    None
}

fn avi_video_codec(fourcc: [u8; 4]) -> Option<(&'static str, &'static str, &'static str)> {
    let upper = fourcc.map(|b| b.to_ascii_uppercase());
    match &upper {
        b"XVID" => Some(("MPEG-4 Visual", "XVID", "")),
        b"DIVX" | b"DX50" | b"DIV3" | b"DIV4" | b"DIV5" | b"DIV6" => Some(("DivX", "DIVX", "")),
        b"H264" | b"X264" | b"AVC1" | b"DAVC" | b"VSSH" => Some(("AVC", "H264", "")),
        b"HEVC" | b"H265" | b"X265" | b"HVC1" | b"HEV1" => Some(("HEVC", "HEVC", "")),
        b"MP4V" | b"FMP4" | b"3IV2" | b"3IVX" | b"RMP4" => Some(("MPEG-4 Visual", "MP4V", "4")),
        b"MPG2" | b"MPEG" | b"EM2V" => Some(("MPEG Video", "MPG2", "2")),
        b"MPG1" => Some(("MPEG Video", "MPG1", "1")),
        b"MJPG" | b"JPEG" => Some(("M-JPEG", "MJPG", "")),
        b"WMV3" | b"WVC1" => Some(("VC-1", "WVC1", "")),
        b"VP80" => Some(("VP8", "VP80", "")),
        b"VP90" => Some(("VP9", "VP90", "")),
        b"AV01" => Some(("AV1", "AV01", "")),
        _ => None,
    }
}

fn avi_audio_format(tag: u16) -> (&'static str, &'static str, &'static str) {
    match tag {
        0x0055 => ("MPEG Audio", "Layer 3", "55"),
        0x0050 => ("MPEG Audio", "Layer 2", "50"),
        0x2000 => ("AC-3", "", "2000"),
        0x2001 => ("DTS", "", "2001"),
        0x00FF | 0x706D | 0x1600 | 0x1602 | 0x4143 => ("AAC", "", "FF"),
        0x0001 | 0x0003 => ("PCM", "", "1"),
        0x0160..=0x0163 => ("WMA", "", "161"),
        0x566F | 0x674F..=0x6771 => ("Vorbis", "", "674F"),
        0xF1AC => ("FLAC", "", "F1AC"),
        _ => ("", "", ""),
    }
}

fn avi_header_snapshot(hdrl_body: &[u8], info_body: Option<&[u8]>) -> Option<Snapshot> {
    let mut snap = Snapshot::default();
    let mut avih_us_per_frame = 0u64;
    let mut avih_total_frames = 0u64;
    let mut avih_width = 0u32;
    let mut avih_height = 0u32;
    let mut best_video_dur_ms: Option<u64> = None;
    let mut nested_title: Option<String> = None;
    let mut video_count = 0usize;
    let mut audio_count = 0usize;
    let mut text_count = 0usize;

    for (fourcc, payload) in avi_iter_chunks(hdrl_body) {
        if &fourcc == b"avih" && payload.len() >= 40 {
            avih_us_per_frame = u64::from(le32(payload, 0));
            avih_total_frames = u64::from(le32(payload, 16));
            avih_width = le32(payload, 32);
            avih_height = le32(payload, 36);
        } else if &fourcc == b"LIST" && payload.len() >= 4 {
            let ltype = &payload[..4];
            let children = &payload[4..];
            if ltype == b"INFO" && nested_title.is_none() {
                nested_title = avi_info_title(children);
            } else if ltype == b"strl" {
                let mut stream_type = [0u8; 4];
                let mut handler = [0u8; 4];
                let mut scale = 0u64;
                let mut rate = 0u64;
                let mut length = 0u64;
                let mut strf: Option<&[u8]> = None;
                let mut stream_name = String::new();

                for (sfcc, spay) in avi_iter_chunks(children) {
                    if &sfcc == b"strh" && spay.len() >= 40 {
                        stream_type.copy_from_slice(&spay[0..4]);
                        handler.copy_from_slice(&spay[4..8]);
                        scale = u64::from(le32(spay, 20));
                        rate = u64::from(le32(spay, 24));
                        length = u64::from(le32(spay, 32));
                    } else if &sfcc == b"strf" {
                        strf = Some(spay);
                    } else if &sfcc == b"strn" {
                        stream_name = avi_cstr(spay);
                    }
                }

                match &stream_type {
                    b"vids" => {
                        let mut t = Track::new();
                        let mut w = avih_width;
                        let mut h = avih_height;
                        let mut comp = handler;
                        if let Some(f) = strf
                            && f.len() >= 20
                        {
                            let bw = (le32(f, 4) as i32).unsigned_abs();
                            let bh = (le32(f, 8) as i32).unsigned_abs();
                            if bw > 0 {
                                w = bw;
                            }
                            if bh > 0 {
                                h = bh;
                            }
                            let c = [f[16], f[17], f[18], f[19]];
                            if c.iter().any(|&b| b.is_ascii_alphanumeric()) {
                                comp = c;
                            }
                        }
                        if w > 0 {
                            kv(&mut t, "Width", w.to_string());
                        }
                        if h > 0 {
                            kv(&mut t, "Height", h.to_string());
                        }
                        if let Some((fmt, cid, ver)) = avi_video_codec(comp) {
                            kv(&mut t, "Format", fmt);
                            if !cid.is_empty() {
                                kv(&mut t, "CodecID", cid);
                            }
                            if !ver.is_empty() {
                                kv(&mut t, "Format_Version", ver);
                            }
                        } else if comp.iter().all(|&b| b.is_ascii_graphic() || b == b' ') {
                            let s = std::str::from_utf8(&comp).unwrap_or("").trim();
                            if !s.is_empty() {
                                kv(&mut t, "Format", s);
                                kv(&mut t, "CodecID", s);
                            }
                        }
                        if rate > 0 && scale > 0 && length > 0 {
                            let dur_ms = ((u128::from(length) * u128::from(scale) * 1000)
                                / u128::from(rate)) as u64;
                            if dur_ms > 0 {
                                kv(&mut t, "Duration", dur_ms.to_string());
                                best_video_dur_ms =
                                    Some(best_video_dur_ms.map_or(dur_ms, |prev| prev.max(dur_ms)));
                            }
                        }
                        if !stream_name.is_empty() {
                            kv(&mut t, "Title", &stream_name);
                        }
                        snap.push(Kind::Video, t);
                        video_count += 1;
                    }
                    b"auds" => {
                        let mut t = Track::new();
                        if let Some(f) = strf
                            && f.len() >= 4
                        {
                            let mut tag = le16(f, 0);
                            let ch = le16(f, 2);
                            if tag == 0xFFFE && f.len() >= 26 {
                                tag = le16(f, 24);
                            }
                            let (fmt, prof, cid) = avi_audio_format(tag);
                            if !fmt.is_empty() {
                                kv(&mut t, "Format", fmt);
                            }
                            if !prof.is_empty() {
                                kv(&mut t, "Format_Profile", prof);
                            }
                            if !cid.is_empty() {
                                kv(&mut t, "CodecID", cid);
                            }
                            if ch > 0 {
                                kv(&mut t, "Channel(s)", ch.to_string());
                            }
                        }
                        if !stream_name.is_empty() {
                            kv(&mut t, "Title", &stream_name);
                            if let Some(lang) = avi_stream_language(&stream_name) {
                                kv(&mut t, "Language", lang);
                            }
                        }
                        snap.push(Kind::Audio, t);
                        audio_count += 1;
                    }
                    b"txts" => {
                        let mut t = Track::new();
                        if !stream_name.is_empty() {
                            kv(&mut t, "Title", &stream_name);
                            if let Some(lang) = avi_stream_language(&stream_name) {
                                kv(&mut t, "Language", lang);
                            }
                        }
                        snap.push(Kind::Text, t);
                        text_count += 1;
                    }
                    _ => {}
                }
            }
        }
    }

    if video_count == 0 && audio_count == 0 {
        return None;
    }

    let mut general = Track::new();
    kv(&mut general, "Format", "AVI");
    if let Some(title) = info_body.and_then(avi_info_title).or(nested_title) {
        kv(&mut general, "Title", title);
    }
    let dur_ms = best_video_dur_ms.or_else(|| {
        (avih_us_per_frame > 0 && avih_total_frames > 0).then(|| {
            ((u128::from(avih_total_frames) * u128::from(avih_us_per_frame)) / 1000) as u64
        })
    });
    if let Some(ms) = dur_ms
        && ms > 0
    {
        kv(&mut general, "Duration", ms.to_string());
    }
    kv(&mut general, "AudioCount", audio_count.to_string());
    kv(&mut general, "TextCount", text_count.to_string());
    snap.push(Kind::General, general);
    Some(snap)
}

fn avi<R: Read + Seek>(r: &mut R) -> Option<Snapshot> {
    let mut head = [0u8; 12];
    r.read_exact(&mut head).ok()?;
    if &head[0..4] != b"RIFF" || &head[8..12] != b"AVI " {
        return None;
    }
    let riff_size = u64::from(le32(&head, 4));
    if riff_size < 4 {
        return None;
    }
    let end = 8u64.saturating_add(riff_size);
    let mut hdrl: Option<Vec<u8>> = None;
    let mut info: Option<Vec<u8>> = None;

    for _ in 0..1024 {
        let pos = r.stream_position().ok()?;
        if pos + 8 > end {
            break;
        }
        let mut ch = [0u8; 8];
        if r.read_exact(&mut ch).is_err() {
            break;
        }
        let fourcc = [ch[0], ch[1], ch[2], ch[3]];
        let size = u64::from(le32(&ch, 4));
        let next = pos
            .checked_add(8)?
            .checked_add(size)?
            .checked_add(size & 1)?;
        if &fourcc == b"LIST" && size >= 4 {
            let mut ltype = [0u8; 4];
            if r.read_exact(&mut ltype).is_err() {
                break;
            }
            let body_len = size - 4;
            if &ltype == b"hdrl" && hdrl.is_none() && body_len <= MAX_STREAM_CAPTURE as u64 {
                let mut buf = vec![0u8; body_len as usize];
                r.read_exact(&mut buf).ok()?;
                hdrl = Some(buf);
            } else if &ltype == b"INFO" && info.is_none() && body_len <= MAX_AVI_INFO_CAPTURE as u64
            {
                let mut buf = vec![0u8; body_len as usize];
                if r.read_exact(&mut buf).is_ok() {
                    info = Some(buf);
                }
            }
        }
        if hdrl.is_some() && info.is_some() {
            break;
        }
        if next > end || r.seek(SeekFrom::Start(next)).is_err() {
            break;
        }
    }

    let hdrl = hdrl?;
    avi_header_snapshot(&hdrl, info.as_deref())
}

/// Reads a native [`Snapshot`] from a local Matroska/WebM, MP4/MOV, or AVI file.
pub fn native_snapshot(path: &Path) -> Option<Snapshot> {
    let mut f = File::open(path).ok()?;
    let mut magic = [0u8; 12];
    f.read_exact(&mut magic).ok()?;
    f.seek(SeekFrom::Start(0)).ok()?;
    if magic[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return matroska(&mut f);
    }
    if matches!(
        &magic[4..8],
        b"ftyp" | b"moov" | b"mdat" | b"free" | b"wide" | b"skip"
    ) {
        return mp4(&mut f);
    }
    if &magic[0..4] == b"RIFF" && &magic[8..12] == b"AVI " {
        return avi(&mut f);
    }
    None
}

/// Parses a Matroska/WebM stream into a MediaInfo [`Snapshot`].
pub fn mkv_snapshot<R: Read + Seek>(r: &mut R) -> Option<Snapshot> {
    matroska(r)
}

/// Parses an ISO BMFF (MP4/MOV) stream into a MediaInfo [`Snapshot`].
pub fn mp4_snapshot<R: Read + Seek>(r: &mut R) -> Option<Snapshot> {
    mp4(r)
}

/// Parses a RIFF/AVI stream into a MediaInfo [`Snapshot`].
pub fn avi_snapshot<R: Read + Seek>(r: &mut R) -> Option<Snapshot> {
    avi(r)
}

/// Alias for [`native_snapshot`] matching the desktop renamer module API.
pub fn snapshot(path: &Path) -> Option<Snapshot> {
    native_snapshot(path)
}

/// Probes a local Matroska/WebM or MP4/MOV file into [`MediaProbeInfo`].
pub fn probe_file(path: &Path) -> Option<MediaProbeInfo> {
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let basename = crate::parse::strip_media_extension(&file_name);
    let sniffed = sniff_video_ext(path);
    let snap = native_snapshot(path)?;
    let mut info = gather(&snap, basename, false, ProbeSource::Native);
    if let Some(ext) = sniffed {
        info.container_ext = ext.to_string();
    }
    Some(info)
}

// ---------------------------------------------- Zero-disk StreamProbe --

/// Checks whether a buffered Matroska prefix already contains a `Cluster`
/// element (`0x1F43B675`) or both complete `Info` + `Tracks` top-level
/// elements, without allocating a full `Snapshot` on every small chunk.
fn mkv_prefix_ready(buf: &[u8]) -> (bool, bool) {
    let mut cur = Cursor::new(buf);
    let len = buf.len() as u64;
    let Some((ebml_id, ebml_sz, _)) = read_header(&mut cur) else {
        return (false, false);
    };
    if ebml_id != EBML {
        return (false, false);
    }
    let Some(ebml_sz) = ebml_sz else {
        return (false, false);
    };
    let Some(seg_pos) = cur.position().checked_add(ebml_sz) else {
        return (false, false);
    };
    if seg_pos >= len {
        return (false, false);
    }
    cur.set_position(seg_pos);
    let Some((seg_id, _, _)) = read_header(&mut cur) else {
        return (false, false);
    };
    if seg_id != SEGMENT {
        return (false, false);
    }
    let mut has_info = false;
    let mut has_tracks = false;
    for _ in 0..512 {
        if cur.position() >= len {
            break;
        }
        let Some((id, sz, _)) = read_header(&mut cur) else {
            break;
        };
        if id == CLUSTER {
            return (true, true);
        }
        let Some(sz) = sz else {
            break;
        };
        let Some(end) = cur.position().checked_add(sz) else {
            break;
        };
        if end > len {
            // Incomplete top-level element: wait for more bytes.
            break;
        }
        if id == INFO {
            has_info = true;
        } else if id == TRACKS {
            has_tracks = true;
        }
        cur.set_position(end);
        if has_info && has_tracks {
            return (true, false);
        }
    }
    (false, false)
}

#[derive(Debug)]
enum AviCaptureKind {
    Hdrl,
    Info,
}

#[derive(Debug)]
enum StreamState {
    Detect(Vec<u8>),
    /// Buffering leading MKV bytes (up to `MAX_STREAM_CAPTURE`) until `Info` +
    /// `Tracks` or the first `Cluster` appear.
    Mkv(Vec<u8>),
    /// Streaming top-level MP4 boxes: skips huge `mdat` payloads with 0 RAM
    /// and captures `moov` (whether faststart or trailing at EOF!).
    Mp4 {
        hdr: Vec<u8>,
        skip_remaining: u64,
        capturing_moov: Option<(usize, Vec<u8>)>,
    },
    /// Streaming top-level RIFF/AVI chunks before `LIST movi`: captures
    /// `LIST hdrl` and any pre-`movi` `LIST INFO` with bounded RAM and frees
    /// everything as soon as `movi` begins.
    Avi {
        riff_remaining: u64,
        hdr: Vec<u8>,
        skip_remaining: u64,
        capturing: Option<(AviCaptureKind, usize, usize, Vec<u8>)>,
        hdrl: Option<Vec<u8>>,
        info: Option<Vec<u8>>,
    },
    Done(Option<Snapshot>),
}

/// Zero-disk, bounded-RAM streaming header inspector for MKV/WebM, MP4/MOV,
/// and RIFF/AVI.
///
/// Feed raw bytes BEFORE any container sanitizer strips `Title`; once parsed,
/// internal buffers are freed immediately and further `push` calls are no-ops.
pub struct StreamProbe {
    basename: String,
    sniffed_ext: Option<&'static str>,
    state: StreamState,
}

impl StreamProbe {
    pub fn new(basename: impl Into<String>) -> Self {
        Self {
            basename: basename.into(),
            sniffed_ext: None,
            state: StreamState::Detect(Vec::with_capacity(64)),
        }
    }

    /// True once container headers have been parsed (or determined unparseable)
    /// and internal buffers have been released.
    pub fn is_done(&self) -> bool {
        matches!(self.state, StreamState::Done(_))
    }

    /// Returns a cloned [`MediaProbeInfo`] if probing is already finished with
    /// valid container metadata, allowing callers to persist it early (before
    /// EOF) so mid-file retries/resumes never lose probe data.
    pub fn ready_info(&self) -> Option<MediaProbeInfo> {
        let StreamState::Done(Some(snap)) = &self.state else {
            return None;
        };
        let mut info = gather(snap, &self.basename, false, ProbeSource::Native);
        if let Some(ext) = self.sniffed_ext {
            info.container_ext = ext.to_string();
        }
        Some(info)
    }

    pub fn push(&mut self, mut chunk: &[u8]) {
        if chunk.is_empty() || matches!(self.state, StreamState::Done(_)) {
            return;
        }
        if let StreamState::Detect(buf) = &mut self.state {
            let need = 64usize.saturating_sub(buf.len());
            let take = need.min(chunk.len());
            buf.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
            if buf.len() < 12 {
                return;
            }
            let prefix = std::mem::take(buf);
            self.sniffed_ext = sniff_video_ext_bytes(&prefix);
            if prefix[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
                self.state = StreamState::Mkv(prefix);
            } else if matches!(
                &prefix[4..8],
                b"ftyp" | b"moov" | b"mdat" | b"free" | b"wide" | b"skip"
            ) {
                self.state = StreamState::Mp4 {
                    hdr: Vec::with_capacity(16),
                    skip_remaining: 0,
                    capturing_moov: None,
                };
                self.push_mp4(&prefix);
            } else if &prefix[0..4] == b"RIFF" && &prefix[8..12] == b"AVI " {
                let riff_size = u64::from(le32(&prefix, 4));
                if riff_size < 4 {
                    self.state = StreamState::Done(None);
                    return;
                }
                self.state = StreamState::Avi {
                    riff_remaining: riff_size - 4,
                    hdr: Vec::with_capacity(12),
                    skip_remaining: 0,
                    capturing: None,
                    hdrl: None,
                    info: None,
                };
                self.push_avi(&prefix[12..]);
            } else {
                self.state = StreamState::Done(None);
                return;
            }
        }
        match &mut self.state {
            StreamState::Mkv(_) => self.push_mkv(chunk),
            StreamState::Mp4 { .. } => self.push_mp4(chunk),
            StreamState::Avi { .. } => self.push_avi(chunk),
            StreamState::Detect(_) | StreamState::Done(_) => {}
        }
    }

    fn push_mkv(&mut self, chunk: &[u8]) {
        let StreamState::Mkv(buf) = &mut self.state else {
            return;
        };
        let room = MAX_STREAM_CAPTURE.saturating_sub(buf.len());
        let take = room.min(chunk.len());
        buf.extend_from_slice(&chunk[..take]);
        if self.sniffed_ext == Some("mkv")
            && buf.len() <= 256
            && buf.windows(4).any(|w| w == b"webm")
        {
            self.sniffed_ext = Some("webm");
        }
        let (ready, hit_cluster) = mkv_prefix_ready(buf);
        if ready || hit_cluster || buf.len() >= MAX_STREAM_CAPTURE {
            let snap = matroska(&mut Cursor::new(buf.as_slice()));
            self.state = StreamState::Done(snap);
        }
    }

    fn push_mp4(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            let StreamState::Mp4 {
                hdr,
                skip_remaining,
                capturing_moov,
            } = &mut self.state
            else {
                return;
            };
            if *skip_remaining > 0 {
                let drop_n = (*skip_remaining).min(chunk.len() as u64) as usize;
                *skip_remaining -= drop_n as u64;
                chunk = &chunk[drop_n..];
                continue;
            }
            if let Some((target, body)) = capturing_moov.as_mut() {
                let need = target.saturating_sub(body.len());
                let take = need.min(chunk.len());
                body.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
                if body.len() >= *target {
                    let moov = std::mem::take(body);
                    let snap = moov_snapshot(&moov);
                    self.state = StreamState::Done(snap);
                    return;
                }
                continue;
            }
            // Need box header (8 bytes, or 16 if extended 64-bit size == 1)
            let need_hdr =
                if hdr.len() >= 4 && u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) == 1 {
                    16
                } else {
                    8
                };
            if hdr.len() < need_hdr {
                let take = (need_hdr - hdr.len()).min(chunk.len());
                hdr.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
                if hdr.len() < 8 {
                    continue;
                }
                if u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) == 1 && hdr.len() < 16 {
                    continue;
                }
            }
            let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
            let typ = [hdr[4], hdr[5], hdr[6], hdr[7]];
            let (header_len, total_size) = if size32 == 1 {
                (16u64, be64(hdr, 8))
            } else {
                (8u64, size32)
            };
            hdr.clear();
            if total_size == 0 {
                // Box extends to EOF: only capture if it's `moov`
                if &typ == b"moov" {
                    *capturing_moov = Some((MAX_MP4_MOOV_CAPTURE, Vec::new()));
                } else {
                    self.state = StreamState::Done(None);
                    return;
                }
                continue;
            }
            if total_size < header_len {
                self.state = StreamState::Done(None);
                return;
            }
            let body_size = total_size - header_len;
            if &typ == b"moov" {
                if body_size > MAX_MP4_MOOV_CAPTURE as u64 {
                    self.state = StreamState::Done(None);
                    return;
                }
                let sz = body_size as usize;
                *capturing_moov = Some((sz, Vec::with_capacity(sz.min(256 * 1024))));
            } else {
                *skip_remaining = body_size;
            }
        }
    }

    fn push_avi(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            let StreamState::Avi {
                riff_remaining,
                hdr,
                skip_remaining,
                capturing,
                hdrl,
                info,
            } = &mut self.state
            else {
                return;
            };
            if *skip_remaining > 0 {
                let drop_n = (*skip_remaining).min(chunk.len() as u64) as usize;
                *skip_remaining -= drop_n as u64;
                chunk = &chunk[drop_n..];
                continue;
            }
            if let Some((kind, target, pad, body)) = capturing.as_mut() {
                let need = target.saturating_sub(body.len());
                let take = need.min(chunk.len());
                body.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
                if body.len() >= *target {
                    let done_body = std::mem::take(body);
                    let trailing_pad = *pad as u64;
                    match kind {
                        AviCaptureKind::Hdrl => *hdrl = Some(done_body),
                        AviCaptureKind::Info => *info = Some(done_body),
                    }
                    *capturing = None;
                    *skip_remaining = trailing_pad;
                    if hdrl.is_some() && info.is_some() {
                        let snap = avi_header_snapshot(hdrl.as_deref().unwrap(), info.as_deref());
                        self.state = StreamState::Done(snap);
                        return;
                    }
                }
                continue;
            }
            if *riff_remaining < 8 {
                let snap = hdrl
                    .as_deref()
                    .and_then(|h| avi_header_snapshot(h, info.as_deref()));
                self.state = StreamState::Done(snap);
                return;
            }
            if hdr.len() < 8 {
                let take = (8 - hdr.len()).min(chunk.len());
                hdr.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
                if hdr.len() < 8 {
                    continue;
                }
            }
            if &hdr[0..4] == b"LIST" && hdr.len() < 12 {
                let take = (12 - hdr.len()).min(chunk.len());
                hdr.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
                if hdr.len() < 12 {
                    continue;
                }
            }
            let fourcc = [hdr[0], hdr[1], hdr[2], hdr[3]];
            let size = u64::from(le32(hdr, 4));
            let pad = size & 1;
            let total = 8u64.saturating_add(size).saturating_add(pad);
            let list_type = if &fourcc == b"LIST" {
                Some([hdr[8], hdr[9], hdr[10], hdr[11]])
            } else {
                None
            };
            hdr.clear();

            if total > *riff_remaining && 8u64.saturating_add(size) != *riff_remaining {
                let snap = hdrl
                    .as_deref()
                    .and_then(|h| avi_header_snapshot(h, info.as_deref()));
                self.state = StreamState::Done(snap);
                return;
            }
            let consume = total.min(*riff_remaining);
            *riff_remaining -= consume;

            if let Some(ltype) = list_type {
                if size < 4 {
                    self.state = StreamState::Done(
                        hdrl.as_deref()
                            .and_then(|h| avi_header_snapshot(h, info.as_deref())),
                    );
                    return;
                }
                let body_len = size - 4;
                let actual_pad = consume.saturating_sub(8 + size) as usize;
                if &ltype == b"hdrl" && hdrl.is_none() && body_len <= MAX_STREAM_CAPTURE as u64 {
                    let sz = body_len as usize;
                    *capturing = Some((
                        AviCaptureKind::Hdrl,
                        sz,
                        actual_pad,
                        Vec::with_capacity(sz.min(64 * 1024)),
                    ));
                } else if &ltype == b"INFO"
                    && info.is_none()
                    && body_len <= MAX_AVI_INFO_CAPTURE as u64
                {
                    let sz = body_len as usize;
                    *capturing = Some((
                        AviCaptureKind::Info,
                        sz,
                        actual_pad,
                        Vec::with_capacity(sz.min(16 * 1024)),
                    ));
                } else if &ltype == b"movi" && hdrl.is_some() {
                    // `hdrl` already has video/audio codecs, dimensions, and
                    // duration: finalize immediately without buffering `movi`.
                    let snap = avi_header_snapshot(hdrl.as_deref().unwrap(), info.as_deref());
                    self.state = StreamState::Done(snap);
                    return;
                } else {
                    *skip_remaining = consume.saturating_sub(12);
                }
            } else {
                *skip_remaining = consume.saturating_sub(8);
            }
        }
    }

    pub fn finish(mut self) -> Option<MediaProbeInfo> {
        let snap = match std::mem::replace(&mut self.state, StreamState::Done(None)) {
            StreamState::Done(s) => s,
            StreamState::Mkv(buf) => matroska(&mut Cursor::new(buf.as_slice())),
            StreamState::Mp4 {
                capturing_moov: Some((_, body)),
                ..
            } => moov_snapshot(&body),
            StreamState::Avi {
                hdrl: Some(h),
                info,
                ..
            } => avi_header_snapshot(&h, info.as_deref()),
            StreamState::Detect(_) | StreamState::Mp4 { .. } | StreamState::Avi { .. } => None,
        }?;
        let mut info = gather(&snap, &self.basename, false, ProbeSource::Native);
        if let Some(ext) = self.sniffed_ext {
            info.container_ext = ext.to_string();
        }
        Some(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(id: u32, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        let idb = id.to_be_bytes();
        let skip = idb.iter().position(|b| *b != 0).unwrap_or(3);
        v.extend_from_slice(&idb[skip..]);
        v.push(0x01);
        v.extend_from_slice(&(body.len() as u64).to_be_bytes()[1..]);
        v.extend_from_slice(body);
        v
    }

    fn uel(id: u32, n: u64) -> Vec<u8> {
        el(id, &n.to_be_bytes())
    }

    fn sample_mkv_with_info() -> Vec<u8> {
        let mut info = el(TITLE, b"Inception (2010)");
        info.extend(uel(TIMESTAMP_SCALE, 1_000_000));
        info.extend(el(DURATION, &8_880_000.0f64.to_be_bytes()));

        let mut video = uel(PIXEL_WIDTH, 1920);
        video.extend(uel(PIXEL_HEIGHT, 1080));
        let mut v = uel(TRACK_TYPE, 1);
        v.extend(el(CODEC_ID, b"V_MPEGH/ISO/HEVC"));
        v.extend(el(VIDEO, &video));

        let mut a = uel(TRACK_TYPE, 2);
        a.extend(el(CODEC_ID, b"A_EAC3"));
        a.extend(el(LANGUAGE, b"spa"));
        a.extend(el(AUDIO, &uel(CHANNELS, 6)));

        let mut tracks = el(TRACK_ENTRY, &v);
        tracks.extend(el(TRACK_ENTRY, &a));

        let mut segment = el(INFO, &info);
        segment.extend(el(TRACKS, &tracks));
        segment.extend(el(CLUSTER, &[0u8; 64]));

        let mut file = el(EBML, &el(0x4282, b"matroska"));
        file.extend(el(SEGMENT, &segment));
        file
    }

    fn mbox(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(typ);
        v.extend_from_slice(body);
        v
    }

    fn sample_mp4_trailing_moov() -> Vec<u8> {
        // mvhd v0: timescale=1000, duration=5_400_000 (90 min)
        let mut mvhd = vec![0u8; 24];
        mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd[16..20].copy_from_slice(&5_400_000u32.to_be_bytes());
        // udta -> meta(v0) -> ilst -> ©nam -> data
        let mut data_body = vec![0u8; 8];
        data_body.extend_from_slice(b"Interstellar (2014)");
        let ilst = mbox(b"ilst", &mbox(b"\xA9nam", &mbox(b"data", &data_body)));
        let mut meta_body = vec![0u8; 4];
        meta_body.extend_from_slice(&ilst);
        let udta = mbox(b"udta", &mbox(b"meta", &meta_body));

        let mut vse = vec![0u8; 78];
        vse[24..26].copy_from_slice(&1920u16.to_be_bytes());
        vse[26..28].copy_from_slice(&1080u16.to_be_bytes());
        let vstsd = [vec![0u8; 8], mbox(b"avc1", &vse)].concat();
        let vtrak = mbox(
            b"trak",
            &mbox(
                b"mdia",
                &[
                    mbox(b"hdlr", &[0, 0, 0, 0, 0, 0, 0, 0, b'v', b'i', b'd', b'e']),
                    mbox(b"minf", &mbox(b"stbl", &mbox(b"stsd", &vstsd))),
                ]
                .concat(),
            ),
        );
        let moov = mbox(b"moov", &[mbox(b"mvhd", &mvhd), udta, vtrak].concat());
        [
            mbox(b"ftyp", b"isom"),
            mbox(b"mdat", &vec![0u8; 8192]),
            moov,
        ]
        .concat()
    }

    #[test]
    fn malformed_mp4_u64_max_size_does_not_panic() {
        let mut bad = Vec::new();
        bad.extend_from_slice(&1u32.to_be_bytes());
        bad.extend_from_slice(b"free");
        bad.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(mp4_snapshot(&mut Cursor::new(bad)).is_none());
    }

    #[test]
    fn stream_probe_reads_mkv_title_duration_and_tracks() {
        let mkv = sample_mkv_with_info();
        assert_eq!(sniff_video_ext_bytes(&mkv), Some("mkv"));
        let mut probe = StreamProbe::new("a8f9k2m1p9q7");
        for chunk in mkv.chunks(37) {
            probe.push(chunk);
        }
        let info = probe.finish().expect("probed");
        assert_eq!(info.container_title, "Inception (2010)");
        assert_eq!(info.duration_secs, Some(8880));
        assert_eq!(info.video_format(), "1080p");
        assert_eq!(info.video_codec, "h265");
        assert_eq!(info.audio_language_list(), vec!["spa"]);
        assert_eq!(info.audio_codec_list(), vec!["EAC3"]);
    }

    #[test]
    fn stream_probe_reads_trailing_mp4_moov_skipping_mdat() {
        let mp4 = sample_mp4_trailing_moov();
        assert_eq!(sniff_video_ext_bytes(&mp4), Some("mp4"));
        let mut probe = StreamProbe::new("random_no_ext");
        for chunk in mp4.chunks(113) {
            probe.push(chunk);
        }
        let info = probe.finish().expect("probed trailing moov");
        assert_eq!(info.container_title, "Interstellar (2014)");
        assert_eq!(info.duration_secs, Some(5400));
        assert_eq!(info.video_format(), "1080p");
        assert_eq!(info.video_codec, "h264");
    }

    fn avi_chunk(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len() + (payload.len() & 1));
        out.extend_from_slice(fourcc);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() & 1 == 1 {
            out.push(0);
        }
        out
    }

    fn avi_list(ltype: &[u8; 4], children: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + children.len());
        body.extend_from_slice(ltype);
        body.extend_from_slice(children);
        avi_chunk(b"LIST", &body)
    }

    fn sample_avi(info_after_movi: bool) -> Vec<u8> {
        // avih: 25 fps (40_000 us/frame), 150_000 frames (6000s), 1280x720
        let mut avih = vec![0u8; 56];
        avih[0..4].copy_from_slice(&40_000u32.to_le_bytes());
        avih[16..20].copy_from_slice(&150_000u32.to_le_bytes());
        avih[32..36].copy_from_slice(&1280u32.to_le_bytes());
        avih[36..40].copy_from_slice(&720u32.to_le_bytes());

        // Video strl: XVID 1280x720, scale=1, rate=25, length=150_000 -> 6000s
        let mut v_strh = vec![0u8; 56];
        v_strh[0..4].copy_from_slice(b"vids");
        v_strh[4..8].copy_from_slice(b"XVID");
        v_strh[20..24].copy_from_slice(&1u32.to_le_bytes());
        v_strh[24..28].copy_from_slice(&25u32.to_le_bytes());
        v_strh[32..36].copy_from_slice(&150_000u32.to_le_bytes());

        let mut v_strf = vec![0u8; 40];
        v_strf[0..4].copy_from_slice(&40u32.to_le_bytes());
        v_strf[4..8].copy_from_slice(&1280i32.to_le_bytes());
        v_strf[8..12].copy_from_slice(&720i32.to_le_bytes());
        v_strf[16..20].copy_from_slice(b"XVID");
        let v_strl = avi_list(
            b"strl",
            &[avi_chunk(b"strh", &v_strh), avi_chunk(b"strf", &v_strf)].concat(),
        );

        // Audio 1: AC-3 5.1 Spanish
        let mut a1_strh = vec![0u8; 56];
        a1_strh[0..4].copy_from_slice(b"auds");
        let mut a1_strf = vec![0u8; 18];
        a1_strf[0..2].copy_from_slice(&0x2000u16.to_le_bytes());
        a1_strf[2..4].copy_from_slice(&6u16.to_le_bytes());
        let a1_strl = avi_list(
            b"strl",
            &[
                avi_chunk(b"strh", &a1_strh),
                avi_chunk(b"strf", &a1_strf),
                avi_chunk(b"strn", b"Castellano AC3\0"),
            ]
            .concat(),
        );

        // Audio 2: MP3 stereo English
        let mut a2_strh = vec![0u8; 56];
        a2_strh[0..4].copy_from_slice(b"auds");
        let mut a2_strf = vec![0u8; 18];
        a2_strf[0..2].copy_from_slice(&0x0055u16.to_le_bytes());
        a2_strf[2..4].copy_from_slice(&2u16.to_le_bytes());
        let a2_strl = avi_list(
            b"strl",
            &[
                avi_chunk(b"strh", &a2_strh),
                avi_chunk(b"strf", &a2_strf),
                avi_chunk(b"strn", b"English MP3\0"),
            ]
            .concat(),
        );

        let hdrl = avi_list(
            b"hdrl",
            &[avi_chunk(b"avih", &avih), v_strl, a1_strl, a2_strl].concat(),
        );
        let info = avi_list(b"INFO", &avi_chunk(b"INAM", b"El Laberinto (2006)\0"));
        let movi = avi_list(b"movi", &avi_chunk(b"00dc", &vec![0x5Au8; 64 * 1024]));
        let idx1 = avi_chunk(b"idx1", &[0u8; 32]);

        let body = if info_after_movi {
            [hdrl, movi, idx1, info].concat()
        } else {
            [hdrl, info, movi, idx1].concat()
        };
        let mut riff_body = Vec::with_capacity(4 + body.len());
        riff_body.extend_from_slice(b"AVI ");
        riff_body.extend_from_slice(&body);
        avi_chunk(b"RIFF", &riff_body)
    }

    #[test]
    fn stream_probe_and_file_probe_read_avi_metadata() {
        let avi = sample_avi(false);
        assert_eq!(sniff_video_ext_bytes(&avi), Some("avi"));
        let mut probe = StreamProbe::new("obf_avi_name");
        for chunk in avi.chunks(29) {
            probe.push(chunk);
        }
        assert!(probe.is_done());
        let info = probe.finish().expect("probed avi stream");
        assert_eq!(info.container_ext, "avi");
        assert_eq!(info.container_title, "El Laberinto (2006)");
        assert_eq!(info.duration_secs, Some(6000));
        assert_eq!(info.width, 1280);
        assert_eq!(info.height, 720);
        assert_eq!(info.video_codec, "XVID");
        assert_eq!(info.audio_codec_list(), vec!["AC3", "MP3"]);
        assert_eq!(info.audio_language_list(), vec!["spa", "eng"]);
        assert_eq!(info.audio[0].channels, 6);
        assert_eq!(info.audio[1].channels, 2);

        // File-mode probe also recovers trailing `LIST INFO` placed after `movi`/`idx1`.
        let avi_trailing = sample_avi(true);
        let snap = avi_snapshot(&mut Cursor::new(&avi_trailing)).expect("file avi snapshot");
        let file_info = gather(&snap, "movie", false, ProbeSource::Native);
        assert_eq!(file_info.container_title, "El Laberinto (2006)");
        assert_eq!(file_info.duration_secs, Some(6000));
        assert_eq!(file_info.video_codec, "XVID");
        assert_eq!(file_info.audio_codec_list(), vec!["AC3", "MP3"]);
    }
}
