//! Built-in Matroska / MP4 container reader, delegated to [`reborn_media::probe`].

#[allow(unused_imports)]
pub use reborn_media::probe::{mkv_snapshot as matroska, mp4_snapshot as mp4, snapshot};

#[cfg(test)]
pub(crate) mod tests {
    const EBML: u32 = 0x1A45_DFA3;
    const SEGMENT: u32 = 0x1853_8067;
    const TRACKS: u32 = 0x1654_AE6B;
    const CLUSTER: u32 = 0x1F43_B675;
    const TRACK_ENTRY: u32 = 0xAE;
    const TRACK_TYPE: u32 = 0x83;
    const FLAG_FORCED: u32 = 0x55AA;
    const LANGUAGE: u32 = 0x22_B59C;
    const LANGUAGE_BCP47: u32 = 0x22_B59D;
    const CODEC_ID: u32 = 0x86;
    const VIDEO: u32 = 0xE0;
    const PIXEL_WIDTH: u32 = 0xB0;
    const PIXEL_HEIGHT: u32 = 0xBA;
    const COLOUR: u32 = 0x55B0;
    const TRANSFER: u32 = 0x55BA;
    const MASTERING: u32 = 0x55D0;
    const AUDIO: u32 = 0xE1;
    const CHANNELS: u32 = 0x9F;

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

    /// A minimal Matroska header used by [`super::super::ffi::tests`].
    pub(crate) fn sample_mkv() -> Vec<u8> {
        let mut colour = uel(TRANSFER, 16);
        colour.extend(el(MASTERING, &[]));
        let mut video = uel(PIXEL_WIDTH, 3840);
        video.extend(uel(PIXEL_HEIGHT, 1600));
        video.extend(el(COLOUR, &colour));
        let mut v = uel(TRACK_TYPE, 1);
        v.extend(el(CODEC_ID, b"V_MPEGH/ISO/HEVC"));
        v.extend(el(VIDEO, &video));
        let mut a1 = uel(TRACK_TYPE, 2);
        a1.extend(el(CODEC_ID, b"A_EAC3"));
        a1.extend(el(LANGUAGE, b"spa"));
        a1.extend(el(AUDIO, &uel(CHANNELS, 6)));
        let mut a2 = uel(TRACK_TYPE, 2);
        a2.extend(el(CODEC_ID, b"A_DTS/LOSSLESS"));
        a2.extend(el(LANGUAGE_BCP47, b"en-US"));
        a2.extend(el(AUDIO, &uel(CHANNELS, 8)));
        let mut s = uel(TRACK_TYPE, 17);
        s.extend(el(CODEC_ID, b"S_HDMV/PGS"));
        s.extend(el(LANGUAGE, b"spa"));
        s.extend(uel(FLAG_FORCED, 1));
        let mut tracks = el(TRACK_ENTRY, &v);
        tracks.extend(el(TRACK_ENTRY, &a1));
        tracks.extend(el(TRACK_ENTRY, &a2));
        tracks.extend(el(TRACK_ENTRY, &s));
        let mut segment = el(0xEC, &[0; 16]);
        segment.extend(el(TRACKS, &tracks));
        segment.extend(el(CLUSTER, &[0; 32]));
        let mut file = el(EBML, &el(0x4282, b"matroska"));
        file.extend(el(SEGMENT, &segment));
        file
    }
}
