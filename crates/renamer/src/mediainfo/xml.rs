//! `<basename>-mediainfo.xml` (MediaInfo's XML output), read into the same
//! snapshot libmediainfo gives, as tmm's `MediaInfoXMLParser` does: one
//! entry per `<track type="...">` child element, its own text as the value,
//! repeated names stored as `name/String`, `name/String1`... and a few old
//! tag names mapped to the library's.

use super::{Kind, Snapshot, Track};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::path::Path;

/// Larger sidecars are not MediaInfo output.
const MAX_XML: u64 = 16 * 1024 * 1024;

/// `MediaInfoXMLParser.getMappedKey`.
fn mapped_key(key: &str) -> &str {
    match key {
        "Codec_String" | "Codec/String" => "CodecID/Hint",
        "Count_of_audio_streams" => "AudioCount",
        "Count_of_text_streams" => "TextCount",
        "Count_of_video_streams" => "VideoCount",
        "Count_of_menu_streams" => "MenuCount",
        "Channel_s_" | "Channels" => "Channel(s)",
        "Bit_rate" => "BitRate",
        "File_size" => "FileSize",
        "Overall_bit_rate" => "OverallBitRate",
        "Count_of_stream_of_this_kind" => "StreamCount",
        "Codec_Extensions_usually_used" => "Codec/Extensions",
        "Scan_type" => "ScanType",
        other => other,
    }
}

struct FileTracks {
    reference: String,
    tracks: Vec<(Kind, Track)>,
}

/// Parses MediaInfo XML text. `file_name` picks the `<media ref>` entry
/// when the XML describes several files.
pub fn parse(text: &str, file_name: &str) -> Option<Snapshot> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut files: Vec<FileTracks> = Vec::new();
    let mut in_root = false;
    let mut file: Option<FileTracks> = None;
    let mut track: Option<(Option<Kind>, Track, usize)> = None; // kind (None = unknown, skipped), values, depth
    let mut field: Option<(String, String)> = None; // name, own text
    let mut depth = 0usize;

    loop {
        match reader.read_event().ok()? {
            Event::Start(e) => {
                depth += 1;
                let name = e.local_name().as_ref().to_string();
                let lname = name.to_lowercase();
                if !in_root {
                    in_root = lname == "mediainfo";
                    continue;
                }
                if let Some((_, _, tdepth)) = &track {
                    // deeper elements (e.g. <extra>) are not fields; their
                    // text is not the field's own text either
                    if depth == tdepth + 1 {
                        field = Some((name, String::new()));
                    }
                } else if lname == "track" && file.is_some() {
                    let kind = e
                        .try_get_attribute("type")
                        .ok()
                        .flatten()
                        .and_then(|a| {
                            a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                .ok()
                                .map(|v| v.into_owned())
                        })
                        .and_then(|t| Kind::from_name(&t));
                    track = Some((kind, Vec::new(), depth));
                } else if (lname == "media" || lname == "file") && file.is_none() {
                    let reference = e
                        .try_get_attribute("ref")
                        .ok()
                        .flatten()
                        .and_then(|a| {
                            a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                .ok()
                                .map(|v| v.into_owned())
                        })
                        .unwrap_or_default();
                    file = Some(FileTracks {
                        reference,
                        tracks: Vec::new(),
                    });
                }
            }
            Event::Empty(_) => {}
            Event::Text(t) => {
                if let (Some((_, own)), Some((_, _, tdepth))) = (&mut field, &track)
                    && depth == tdepth + 1
                {
                    own.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                if let (Some((_, own)), Some((_, _, tdepth))) = (&mut field, &track)
                    && depth == tdepth + 1
                {
                    if let Ok(Some(c)) = r.resolve_char_ref() {
                        own.push(c);
                    } else {
                        own.push_str(match r.xml10_content().as_ref() {
                            "amp" => "&",
                            "lt" => "<",
                            "gt" => ">",
                            "quot" => "\"",
                            "apos" => "'",
                            _ => "",
                        });
                    }
                }
            }
            Event::End(_) => {
                if let Some((_, values, tdepth)) = &mut track {
                    if depth == *tdepth + 1 {
                        if let Some((ename, mut value)) = field.take() {
                            value = value.trim().to_string();
                            let mut key = mapped_key(&ename).to_string();
                            let mut i = 0;
                            while values.iter().any(|(k, _)| *k == key) {
                                key = format!("{ename}/String");
                                if i > 0 {
                                    key.push_str(&i.to_string());
                                }
                                i += 1;
                            }
                            if !value.is_empty() {
                                if key == "Width" || key == "Height" {
                                    value = value
                                        .replace("pixels", "")
                                        .replace(' ', "")
                                        .trim()
                                        .to_string();
                                }
                                values.push((key, value));
                            }
                        }
                    } else if depth == *tdepth
                        && let Some((Some(kind), values, _)) = track.take()
                        && let Some(f) = &mut file
                    {
                        f.tracks.push((kind, values));
                    }
                } else if depth <= 2
                    && let Some(f) = file.take()
                {
                    files.push(f);
                }
                depth = depth.saturating_sub(1);
            }
            Event::Eof => break,
            _ => {}
        }
    }

    let chosen = files
        .iter()
        .position(|f| {
            let r = f.reference.rsplit(['/', '\\']).next().unwrap_or("");
            !r.is_empty() && r == file_name
        })
        .unwrap_or(0);
    let f = files.into_iter().nth(chosen)?;
    let mut snapshot = Snapshot::default();
    for (kind, values) in f.tracks {
        snapshot.push(kind, values);
    }
    (!snapshot.is_empty()).then_some(snapshot)
}

/// Reads `path` if it exists and parses it.
pub fn read(path: &Path, file_name: &str) -> Option<Snapshot> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_XML {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    parse(&text, file_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEW_STYLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<MediaInfo xmlns="https://mediaarea.net/mediainfo" version="2.0">
<creatingLibrary version="23.04">MediaInfoLib</creatingLibrary>
<media ref="/data/Movie (2020).mkv">
<track type="General"><AudioCount>2</AudioCount><TextCount>1</TextCount><Format>Matroska</Format></track>
<track type="Video"><Format>HEVC</Format><Width>3840</Width><Height>1600</Height>
<HDR_Format>SMPTE ST 2086</HDR_Format><HDR_Format_Compatibility>HDR10</HDR_Format_Compatibility></track>
<track type="Audio" typeorder="1"><Format>E-AC-3</Format><Format_Commercial_IfAny>Dolby Digital Plus</Format_Commercial_IfAny><Channels>6</Channels><Language>es</Language>
<extra><Something>x</Something></extra></track>
<track type="Audio" typeorder="2"><Format>DTS</Format><Format_AdditionalFeatures>XLL</Format_AdditionalFeatures><Channels>8</Channels><Language>en</Language></track>
<track type="Text"><Language>es</Language><Forced>Yes</Forced></track>
</media>
</MediaInfo>"#;

    const OLD_STYLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Mediainfo version="0.7.58">
<File>
<track type="General"><Format>Matroska</Format></track>
<track type="Video"><Format>AVC</Format><Width>1 920 pixels</Width><Height>1 080 pixels</Height></track>
<track type="Audio"><Format>AC-3</Format><Channel_s_>6 channels</Channel_s_><Language>Spanish</Language><Language>es</Language></track>
</File>
</Mediainfo>"#;

    #[test]
    fn new_style_xml() {
        let s = parse(NEW_STYLE, "Movie (2020).mkv").expect("snapshot");
        let d = super::super::gather(&s, "Movie (2020)", false, super::super::MiSource::Xml);
        assert_eq!(d.video_format(), "2160p");
        assert_eq!(d.video_codec, "h265");
        assert_eq!(d.hdr_format, "HDR10");
        assert_eq!(d.audio_codec_list(), vec!["EAC3", "DTSHD-MA"]);
        assert_eq!(d.audio_channel_list(), vec!["6ch", "8ch"]);
        assert_eq!(d.audio_language_list(), vec!["spa", "eng"]);
        assert_eq!(d.subtitles.len(), 1);
    }

    #[test]
    fn old_style_xml() {
        let s = parse(OLD_STYLE, "x.mkv").expect("snapshot");
        assert_eq!(s.get(Kind::Audio, 0, &["Language/String"]), "es");
        let d = super::super::gather(&s, "x", false, super::super::MiSource::Xml);
        assert_eq!((d.width, d.height), (1920, 1080));
        assert_eq!(d.audio_codec_list(), vec!["AC3"]);
        assert_eq!(d.audio_channel_list(), vec!["6ch"]);
        assert_eq!(d.audio_language_list(), vec!["spa"]);
    }

    #[test]
    fn garbage_is_ignored() {
        assert!(parse("<html><body>nope</body></html>", "x").is_none());
        assert!(parse("not xml at all <<<", "x").is_none());
    }
}
