//! Technical details of a video file, gathered the way tinyMediaManager
//! 3.1.18 does it (`MediaFileHelper.gather*Information`) from a MediaInfo
//! snapshot.
//!
//! Where the snapshot comes from, in order:
//! 1. `<basename>-mediainfo.xml` next to the file (tmm reads it too);
//! 2. libmediainfo, loaded at run time ([`ffi`]); no Java, no tmm;
//! 3. the built-in Matroska / MP4 container reader in [`reborn_media::probe`].

pub mod ffi;
pub mod native;
pub mod xml;

#[allow(unused_imports)]
pub use reborn_media::probe::{
    Kind, Snapshot, Track, external_subtitle, gather, is_disc_file, normalize_key, parse_channels,
};
#[allow(unused_imports)]
pub use reborn_media::{
    AudioTrack as AudioStream, MediaProbeInfo as MediaDetails, ProbeSource as MiSource,
    SubtitleTrack as SubtitleStream,
};

use std::path::Path;

/// Reads the technical details of `path` (see the module docs for the
/// order of sources).
pub fn analyze(path: &Path) -> MediaDetails {
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let basename = reborn_media::parse::strip_media_extension(&file_name);
    let is_disc = is_disc_file(&file_name);

    let xml_path = path.with_file_name(format!("{basename}-mediainfo.xml"));
    if let Some(snapshot) = xml::read(&xml_path, &file_name) {
        return gather(&snapshot, basename, is_disc, MiSource::Xml);
    }
    if let Some(snapshot) = ffi::snapshot(path) {
        return gather(&snapshot, basename, is_disc, MiSource::Library);
    }
    if let Some(snapshot) = native::snapshot(path) {
        return gather(&snapshot, basename, is_disc, MiSource::Native);
    }
    MediaDetails {
        source: MiSource::None,
        ..Default::default()
    }
}
