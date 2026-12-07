//! The renamer's working set: files found in what the user picked, what
//! was parsed and identified for each, the proposed names, conflicts and
//! the journal of the last batch (for undo).

use super::fsops::{self, NameProblem};
use super::history::{self, HistoryEntry};
use super::jmte::Value;
use super::mediainfo::{self, MediaDetails, MiSource};
use super::naming::{self, Values};
use super::parse::{self, VideoRole};
use super::providers::{self, Candidate, Client, EpisodeList, MediaKind, Provider, ProviderError};
use reborn_media::{lang, probe, score};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Palantir's `tmm.json` → `videoFileType`.
pub const VIDEO_EXTENSIONS: &[&str] = &[
    "3gp", "asf", "asx", "avc", "avi", "bdmv", "bin", "bivx", "braw", "dat", "disc", "divx", "dv",
    "dvr-ms", "evo", "fli", "flv", "h264", "ifo", "img", "iso", "m2ts", "m2v", "m4v", "mk3d",
    "mkv", "mov", "mp4", "mpeg", "mpg", "mt2s", "mts", "nrg", "nsv", "nuv", "ogm", "pva", "qt",
    "rm", "rmvb", "strm", "svq3", "ts", "ty", "viv", "vob", "vp3", "webm", "wmv", "xvid",
];
/// Palantir's `tmm.json` → `subtitleFileType`.
pub const SUBTITLE_EXTENSIONS: &[&str] = &[
    "aqt", "ass", "cvd", "dks", "jss", "mpl", "pgs", "pjs", "psb", "rt", "smi", "srt", "ssa",
    "ssf", "sub", "sup", "svcd", "ttxt", "usf", "vobsub",
];

const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    #[default]
    Auto,
    Movies,
    Tv,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Options {
    /// TV episodes: move into `<root>/<show folder>/<season folder>/`
    /// (Palantir's folder patterns). Off: rename in place.
    pub tv_organize: bool,
    pub tv_root: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Part {
    pub path: PathBuf,
    pub stacking: u32,
    pub marker: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct Sub {
    pub path: PathBuf,
    pub language: String,
    pub forced: bool,
    pub stacking: u32,
    pub marker: String,
}

#[derive(Debug, Clone)]
pub struct Item {
    pub id: u32,
    pub parts: Vec<Part>,
    pub subs: Vec<Sub>,
    pub kind: MediaKind,
    /// Movie title / TV show name parsed from the names, and its year.
    pub title: String,
    pub year: i32,
    pub imdb: String,
    pub tmdb_id: String,
    pub tvdb_id: String,
    pub edition: String,
    pub season: i32,
    pub episodes: Vec<i32>,
    pub date: Option<String>,
    pub details: MediaDetails,
    pub candidates: Vec<Candidate>,
    pub chosen: Option<Candidate>,
    pub auto_chosen: bool,
    pub match_source: String,
    pub warnings: Vec<String>,
    pub episode_titles: HashMap<(i32, i32), String>,
    pub episode_dates: HashMap<(i32, i32), String>,
    pub error: Option<String>,
    pub renamed: bool,
}

impl Item {
    fn group_key(&self) -> (MediaKind, String, i32) {
        if !self.tmdb_id.is_empty() {
            return (self.kind, format!("tmdb:{}", self.tmdb_id), self.year);
        }
        if !self.tvdb_id.is_empty() {
            return (self.kind, format!("tvdb:{}", self.tvdb_id), self.year);
        }
        (self.kind, self.title.to_lowercase(), self.year)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileMove {
    pub from: String,
    pub to: String,
    pub from_name: String,
    pub to_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioView {
    pub codec: String,
    pub channels: String,
    pub language: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetailsView {
    pub source: MiSource,
    pub video_format: String,
    pub resolution: String,
    pub video_codec: String,
    pub hdr: String,
    pub audio: Vec<AudioView>,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub container_title: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Not identified yet (or nothing was found).
    Unidentified,
    /// Results found but tmm's rules do not pick one: the user chooses.
    NeedsChoice,
    Ready,
    /// The proposed name is the current one.
    Unchanged,
    Conflict,
    Error,
    Renamed,
}

#[derive(Debug, Clone, Serialize)]
pub struct ItemView {
    pub id: u32,
    pub kind: MediaKind,
    pub folder: String,
    pub original: String,
    pub proposed: Option<String>,
    pub moves: Vec<FileMove>,
    pub title: String,
    pub year: i32,
    pub season: i32,
    pub episodes: Vec<i32>,
    pub details: DetailsView,
    pub candidates: Vec<Candidate>,
    pub chosen: Option<Candidate>,
    pub auto_chosen: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub match_source: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub status: Status,
    /// Machine-readable reason (`exists`, `duplicate`, `name_reserved`,
    /// `episode_unknown`, `missing_key:TMDB`, ...), translated by the UI.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenameReport {
    pub renamed: usize,
    pub skipped: usize,
    pub failed: Vec<(u32, String)>,
}

#[derive(Default)]
pub struct Session {
    pub items: Vec<Item>,
    pub options: Options,
    next_id: u32,
    /// Moves of the last batch, in the order they were done.
    journal: Vec<(u32, PathBuf, PathBuf)>,
    /// Optional persistent JSONL history file (used by the desktop app).
    history_path: Option<PathBuf>,
}

/// Non-video extensions skipped immediately without opening the file to sniff
/// magic bytes.
const NON_VIDEO_EXTENSIONS: &[&str] = &[
    "txt", "nfo", "xml", "jpg", "jpeg", "png", "webp", "gif", "svg", "bmp", "ico", "json", "yaml",
    "yml", "toml", "ini", "cfg", "log", "md", "pdf", "html", "htm", "css", "js", "ts", "nzb",
    "par2", "sfv", "md5", "sha256", "zip", "rar", "7z", "tar", "gz", "xz", "bz2", "db", "sqlite",
    "url", "lnk", "exe", "dll", "so", "dylib", "ds_store",
];

fn ext_of(p: &Path) -> String {
    p.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn name_of(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn stem_of(p: &Path) -> String {
    let ext = ext_of(p);
    if VIDEO_EXTENSIONS.contains(&ext.as_str()) || SUBTITLE_EXTENSIONS.contains(&ext.as_str()) {
        p.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        name_of(p)
    }
}

/// Extension to use for the renamed file: keeps known video extensions verbatim
/// and sniffs container magic bytes (`mkv`/`mp4`/`webm`/...) for extensionless
/// files (or files whose only dot is e.g. `.1979`).
fn effective_ext(p: &Path) -> String {
    let raw = p
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !raw.is_empty() && VIDEO_EXTENSIONS.contains(&raw.to_lowercase().as_str()) {
        return raw;
    }
    if let Some(sniffed) = probe::sniff_video_ext(p) {
        return sniffed.to_string();
    }
    raw
}

fn is_video(p: &Path) -> bool {
    let ext = ext_of(p);
    if VIDEO_EXTENSIONS.contains(&ext.as_str()) {
        return true;
    }
    if SUBTITLE_EXTENSIONS.contains(&ext.as_str()) || NON_VIDEO_EXTENSIONS.contains(&ext.as_str()) {
        return false;
    }
    // Skip empty or tiny non-media files before opening to sniff container magic bytes.
    if std::fs::metadata(p).is_ok_and(|m| m.len() < 64) {
        return false;
    }
    probe::sniff_video_ext(p).is_some()
}

fn is_subtitle(p: &Path) -> bool {
    SUBTITLE_EXTENSIONS.contains(&ext_of(p).as_str())
}

fn is_disc_folder(name: &str) -> bool {
    matches!(
        name.to_uppercase().as_str(),
        "VIDEO_TS" | "BDMV" | "HVDVD_TS" | "CERTIFICATE"
    )
}

/// Walks `root` collecting video and subtitle files per folder.
fn walk(root: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH || out.len() >= MAX_FILES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.starts_with("@ea") || name == "$RECYCLE.BIN" {
            continue;
        }
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = e.path();
        if ft.is_dir() {
            // disc structures keep their names (tmm does not rename them)
            if !is_disc_folder(&name) {
                walk(&p, depth + 1, out);
            }
        } else if ft.is_file() && (is_video(&p) || is_subtitle(&p)) {
            out.push(p);
            if out.len() >= MAX_FILES {
                return;
            }
        }
    }
}

/// `smBasename.equals(basename) || smBasename.matches(quote(basename) + "[\\s.,_-].*")`.
fn belongs_to(sub_stem: &str, video_stem: &str) -> bool {
    let s = sub_stem.to_lowercase();
    let v = video_stem.to_lowercase();
    s == v
        || (s.starts_with(&v)
            && s[v.len()..].starts_with(|c: char| c.is_whitespace() || ".,_-".contains(c)))
}

/// TV show name and year: the part of the file name before the episode
/// marker, else the nearest folder that is not a season folder.
fn guess_show(file: &Path, root: &Path) -> (String, i32) {
    let stem = stem_of(file);
    let marker = super::cached_regex(
        r"(?i)[ ._\-\[(]*([st]\d{1,4}[ ._\-]?e\d|\d{1,2}x\d{2,3}([^0-9]|$)|season[ ._\-]?\d|temporada[ ._\-]?\d|episode[ ._\-]?\d|episodio[ ._\-]?\d|cap\.?[ ._\-]?\d)",
    );
    if let Some(m) = marker.find(&stem) {
        let prefix = &stem[..m.start()];
        let (t, y) = parse::detect_clean_title_and_year(&format!("{prefix}.mkv"));
        if !t.trim().is_empty() && t != format!("{prefix}.mkv") {
            return (t, y.parse().unwrap_or(0));
        }
    }
    let mut dir = file.parent();
    while let Some(d) = dir {
        let n = name_of(d);
        if !n.is_empty()
            && parse::season_from_folder(&n).0.is_none()
            && !parse::is_generic_folder(&n)
            && !parse::is_collection_folder(&n)
        {
            let (t, y) = parse::detect_clean_title_and_year(&n);
            if !t.trim().is_empty() {
                return (t, y.parse().unwrap_or(0));
            }
        }
        if d == root {
            break;
        }
        dir = d.parent();
    }
    (String::new(), 0)
}

fn relative(file: &Path, root: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .into_owned()
}

/// One pending lookup: item id, kind, title, year, IMDb id, TMDB id, TVDB id,
/// embedded container title, duration (secs) and the show/movie key items share.
struct Lookup {
    id: u32,
    kind: MediaKind,
    title: String,
    year: i32,
    imdb: String,
    tmdb_id: String,
    tvdb_id: String,
    container_title: String,
    duration_secs: Option<u64>,
    key: (MediaKind, String, i32),
}

impl Session {
    pub fn with_history(path: PathBuf) -> Self {
        Self {
            history_path: Some(path),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub fn history(&self, limit: usize) -> Vec<HistoryEntry> {
        match &self.history_path {
            Some(p) => history::read_recent(p, limit),
            None => Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.journal.clear();
    }

    /// Adds what is under `paths` (files or folders). Files already in the
    /// list are skipped. Reads MediaInfo for every new video (blocking).
    pub fn scan(&mut self, paths: &[PathBuf], mode: ScanMode) -> usize {
        let known: HashSet<PathBuf> = self
            .items
            .iter()
            .flat_map(|i| i.parts.iter().map(|p| p.path.clone()))
            .collect();
        // (folder) -> (root, files)
        let mut folders: HashMap<PathBuf, (PathBuf, Vec<PathBuf>, HashSet<PathBuf>)> =
            HashMap::new();
        for p in paths {
            let Ok(meta) = std::fs::symlink_metadata(p) else {
                continue;
            };
            if meta.is_dir() {
                let mut files = Vec::new();
                walk(p, 0, &mut files);
                for f in files {
                    let folder = f.parent().map(Path::to_path_buf).unwrap_or_default();
                    let e = folders
                        .entry(folder)
                        .or_insert_with(|| (p.clone(), Vec::new(), HashSet::new()));
                    if !e.1.contains(&f) {
                        e.1.push(f.clone());
                    }
                    if is_video(&f) {
                        e.2.insert(f);
                    }
                }
            } else if meta.is_file() && is_video(p) {
                // a single file: bring its stack parts and subtitles along
                let folder = p.parent().map(Path::to_path_buf).unwrap_or_default();
                let root = folder
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| folder.clone());
                let e = folders
                    .entry(folder.clone())
                    .or_insert_with(|| (root, Vec::new(), HashSet::new()));
                e.2.insert(p.clone());
                if let Ok(rd) = std::fs::read_dir(&folder) {
                    for s in rd.flatten() {
                        let sp = s.path();
                        if sp.is_file() && (is_video(&sp) || is_subtitle(&sp)) && !e.1.contains(&sp)
                        {
                            e.1.push(sp);
                        }
                    }
                }
            }
        }

        let mut new_items: Vec<Item> = Vec::new();
        let mut keys: Vec<_> = folders.keys().cloned().collect();
        keys.sort();
        for folder in keys {
            let (root, mut files, selected) = folders.remove(&folder).unwrap_or_default();
            files.sort();
            let folder_name = name_of(&folder);
            let mut videos: Vec<PathBuf> = files
                .iter()
                .filter(|f| is_video(f) && !mediainfo::is_disc_file(&name_of(f)))
                .filter(|f| parse::video_role(&stem_of(f), &folder_name) == VideoRole::Main)
                .cloned()
                .collect();
            let subs: Vec<PathBuf> = files.iter().filter(|f| is_subtitle(f)).cloned().collect();
            videos.sort();

            // stacking groups (`Utils.cleanStackingMarkers`), re-evaluated
            // like tmm: a lone "part" is not stacked
            let mut groups: Vec<(String, Vec<PathBuf>)> = Vec::new();
            for v in videos {
                let name = name_of(&v);
                let key = if parse::stacking_number(&name) > 0 {
                    parse::clean_stacking_markers(&name).to_lowercase()
                } else {
                    name.to_lowercase()
                };
                match groups.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, g)) => g.push(v),
                    None => groups.push((key, vec![v])),
                }
            }
            // a single selected file only brings its own group
            groups.retain(|(_, g)| {
                g.iter().any(|v| selected.contains(v)) && !g.iter().any(|v| known.contains(v))
            });

            let kind_of = |g: &[PathBuf]| match mode {
                ScanMode::Movies => MediaKind::Movie,
                ScanMode::Tv => MediaKind::Tv,
                ScanMode::Auto => {
                    if parse::looks_like_episode(&relative(&g[0], &root)) {
                        MediaKind::Tv
                    } else {
                        MediaKind::Movie
                    }
                }
            };
            let movie_groups = groups
                .iter()
                .filter(|(_, g)| kind_of(g) == MediaKind::Movie)
                .count();
            let all_videos_in_folder = files.iter().filter(|f| is_video(f)).count();

            for (_, group) in &groups {
                let kind = kind_of(group);
                let stacked = group.len() > 1;
                let mut parts: Vec<Part> = group
                    .iter()
                    .map(|p| {
                        let n = name_of(p);
                        Part {
                            path: p.clone(),
                            stacking: if stacked {
                                parse::stacking_number(&n)
                            } else {
                                0
                            },
                            marker: if stacked {
                                parse::stacking_marker(&n)
                            } else {
                                String::new()
                            },
                            size: std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
                        }
                    })
                    .collect();
                parts.sort_by_key(|p| p.stacking);
                let parts_first = parts[0].path.clone();
                let base_stem = stem_of(Path::new(&parse::clean_stacking_markers(&name_of(
                    &parts_first,
                ))));
                let single_movie_dir = kind == MediaKind::Movie
                    && movie_groups == 1
                    && groups.len() == 1
                    && all_videos_in_folder == group.len();

                let item_subs: Vec<Sub> = subs
                    .iter()
                    .filter(|s| {
                        let st = stem_of(s);
                        if single_movie_dir {
                            return true;
                        }
                        group.iter().any(|v| belongs_to(&st, &stem_of(v)))
                            || belongs_to(&st, &base_stem)
                    })
                    .map(|s| {
                        let n = name_of(s);
                        let info = mediainfo::external_subtitle(&stem_of(s));
                        Sub {
                            path: s.clone(),
                            language: info.language,
                            forced: info.forced,
                            stacking: if stacked {
                                parse::stacking_number(&n)
                            } else {
                                0
                            },
                            marker: if stacked {
                                parse::stacking_marker(&n)
                            } else {
                                String::new()
                            },
                        }
                    })
                    .collect();

                let full_path_str = group[0].to_string_lossy();
                let mut parent_dirs: Vec<String> = Vec::new();
                {
                    let mut d = group[0].parent();
                    while let Some(dir) = d {
                        let n = name_of(dir);
                        if !n.is_empty() {
                            parent_dirs.push(n);
                        }
                        if dir == root || parent_dirs.len() >= 4 {
                            break;
                        }
                        d = dir.parent();
                    }
                }
                let parent_refs: Vec<&str> = parent_dirs.iter().map(String::as_str).collect();
                let folder_ctx = parse::analyze_parent_folders(&parent_refs, kind == MediaKind::Tv);
                let mut item = Item {
                    id: 0,
                    parts,
                    subs: item_subs,
                    kind,
                    title: String::new(),
                    year: 0,
                    imdb: parse::detect_imdb_id(&full_path_str),
                    tmdb_id: parse::detect_tmdb_id(&full_path_str),
                    tvdb_id: parse::detect_tvdb_id(&full_path_str),
                    edition: String::new(),
                    season: -1,
                    episodes: Vec::new(),
                    date: None,
                    details: MediaDetails::default(),
                    candidates: Vec::new(),
                    chosen: None,
                    auto_chosen: false,
                    match_source: String::new(),
                    warnings: Vec::new(),
                    episode_titles: HashMap::new(),
                    episode_dates: HashMap::new(),
                    error: None,
                    renamed: false,
                };
                match kind {
                    MediaKind::Movie => {
                        // MovieUpdateDatasourceTask: a folder with one movie is
                        // named after the folder (unless generic/collection);
                        // otherwise after the file.
                        let (ft, fy) = parse::detect_clean_title_and_year(&folder_name);
                        if single_movie_dir
                            && !parse::is_generic_folder(&folder_name)
                            && !parse::is_collection_folder(&folder_name)
                            && !fy.is_empty()
                            && !ft.is_empty()
                        {
                            item.title = ft;
                            item.year = fy.parse().unwrap_or(0);
                            item.edition = parse::movie_edition(&folder_name);
                            item.match_source = "folder".into();
                        } else {
                            let (t, y) = parse::detect_clean_title_and_year(
                                &parse::clean_stacking_markers(&name_of(&parts_first)),
                            );
                            if !parse::looks_like_random_name(&t) {
                                item.title = t;
                                item.year = y.parse().unwrap_or(0);
                                item.match_source = "filename".into();
                            } else if let Some(first_folder) = folder_ctx.folders.first() {
                                let (ft, fy) = parse::detect_clean_title_and_year(first_folder);
                                item.title = ft;
                                item.year = fy.parse().unwrap_or(0);
                                item.match_source = "folder".into();
                            } else {
                                item.title = t;
                                item.year = y.parse().unwrap_or(0);
                            }
                            item.edition = parse::movie_edition(&base_stem);
                        }
                    }
                    MediaKind::Tv => {
                        let (show, show_year) = guess_show(&group[0], &root);
                        item.title = show;
                        item.year = show_year;
                        let ep = parse::detect_episode(&relative(&group[0], &root), &item.title);
                        item.season = if ep.season >= 0 {
                            ep.season
                        } else {
                            folder_ctx.season.unwrap_or(-1)
                        };
                        item.episodes = ep.episodes;
                        item.date = ep.date;
                        if !item.title.is_empty() {
                            item.match_source = "filename".into();
                        }
                    }
                }
                new_items.push(item);
            }
        }

        // MediaInfo, a few files at a time
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(4))
            .unwrap_or(2);
        let chunk = new_items.len().div_ceil(workers).max(1);
        std::thread::scope(|s| {
            for items in new_items.chunks_mut(chunk) {
                s.spawn(move || {
                    for it in items {
                        it.details = mediainfo::analyze(&it.parts[0].path);
                        // Cross-check container audio tracks against filename language tokens.
                        let fname = name_of(&it.parts[0].path);
                        let header_langs: Vec<String> = it
                            .details
                            .audio
                            .iter()
                            .map(|a| a.language.clone())
                            .collect();
                        let known_titles: Vec<&str> = if it.title.trim().is_empty() {
                            Vec::new()
                        } else {
                            vec![it.title.as_str()]
                        };
                        let fname_langs = lang::detect_filename_languages(&fname, &known_titles);
                        let check = lang::cross_check_languages(&header_langs, &fname_langs);
                        // Fill any unlabelled (`und`/empty) audio tracks from merged languages.
                        let mut extra_iter = check
                            .languages
                            .iter()
                            .filter(|l| !header_langs.iter().any(|h| h == *l));
                        for track in &mut it.details.audio {
                            if track.language.trim().is_empty()
                                && let Some(fill) = extra_iter.next()
                            {
                                track.language = fill.clone();
                            }
                        }
                        if check.mismatch {
                            it.warnings.push("audio_mismatch".into());
                        }
                        if check.latino_hint {
                            it.warnings.push("latino_audio".into());
                        }
                        // Fallback to embedded MKV/MP4 Title when filename is random/empty.
                        if (it.title.trim().is_empty() || parse::looks_like_random_name(&it.title))
                            && !it.details.container_title.trim().is_empty()
                            && !parse::looks_like_random_name(&it.details.container_title)
                        {
                            let (ct, cy) =
                                parse::detect_clean_title_and_year(&it.details.container_title);
                            if !ct.trim().is_empty() {
                                it.title = ct;
                                if let Ok(y) = cy.parse::<i32>()
                                    && y > 0
                                {
                                    it.year = y;
                                }
                                it.match_source = "container_title".into();
                            }
                        }
                    }
                });
            }
        });

        let added = new_items.len();
        for mut it in new_items {
            it.id = self.next_id;
            self.next_id += 1;
            self.items.push(it);
        }
        added
    }

    pub fn item_mut(&mut self, id: u32) -> Option<&mut Item> {
        self.items.iter_mut().find(|i| i.id == id)
    }

    pub fn remove(&mut self, ids: &[u32]) {
        self.items.retain(|i| !ids.contains(&i.id));
    }

    // --------------------------------------------------------- planning --

    fn movie_values(it: &Item, c: &Candidate) -> Values {
        let d = &it.details;
        let mut v = Values::movie();
        v.set("movie.title", Value::Str(c.title.clone()))
            .set("movie.originalTitle", Value::Str(c.original_title.clone()))
            .set("movie.year", Value::Int(i64::from(c.year)))
            .set(
                "movie.releaseDate",
                if c.release_date.is_empty() {
                    Value::Null
                } else {
                    Value::Date(c.release_date.clone())
                },
            )
            .set("movie.edition", Value::Str(it.edition.clone()))
            .set("movie.tmdbId", Value::Int(c.tmdb_id.parse().unwrap_or(0)))
            .set("movie.imdbId", Value::Str(it.imdb.clone()))
            .set("movie.mediaInfoVideoFormat", Value::Str(d.video_format()))
            .set(
                "movie.mediaInfoVideoCodec",
                Value::Str(d.video_codec.clone()),
            )
            .set("movie.videoHDRFormat", Value::Str(d.hdr_format.clone()))
            .set(
                "movie.mediaInfoAudioCodecList",
                Value::List(d.audio_codec_list()),
            )
            .set(
                "movie.mediaInfoAudioChannelList",
                Value::List(d.audio_channel_list()),
            )
            .set(
                "movie.mediaInfoAudioLanguageList",
                Value::List(d.audio_language_list()),
            )
            .set(
                "movie.videoFilesize",
                Value::Int(it.parts.iter().map(|p| p.size as i64).sum()),
            );
        v
    }

    fn show_values(c: &Candidate) -> Values {
        let mut v = Values::tv();
        v.set("tvShow.title", Value::Str(c.title.clone()))
            .set("tvShow.originalTitle", Value::Str(c.original_title.clone()))
            .set("tvShow.year", Value::Int(i64::from(c.year)))
            .set("tvShow.tvdbId", Value::Str(c.tvdb_id.clone()))
            .set("tvShow.tmdbId", Value::Int(c.tmdb_id.parse().unwrap_or(0)));
        v
    }

    fn episode_values(it: &Item, show: &Values, episode: i32, title: &str) -> Values {
        let d = &it.details;
        let mut v = Values::tv();
        let aired = it.episode_dates.get(&(it.season, episode)).cloned();
        v.set("episode.firstAired", aired.map_or(Value::Null, Value::Date))
            .set("episode.season", Value::Int(i64::from(it.season)))
            .set("episode.episode", Value::Int(i64::from(episode)))
            .set("episode.title", Value::Str(title.to_string()))
            .set("episode.mediaInfoVideoFormat", Value::Str(d.video_format()))
            .set(
                "episode.mediaInfoVideoCodec",
                Value::Str(d.video_codec.clone()),
            )
            .set("episode.videoHDRFormat", Value::Str(d.hdr_format.clone()))
            .set(
                "episode.mediaInfoAudioCodecList",
                Value::List(d.audio_codec_list()),
            )
            .set(
                "episode.mediaInfoAudioChannelList",
                Value::List(d.audio_channel_list()),
            )
            .set(
                "episode.mediaInfoAudioLanguageList",
                Value::List(d.audio_language_list()),
            )
            .set(
                "episode.videoFilesize",
                Value::Int(it.parts.iter().map(|p| p.size as i64).sum()),
            );
        show.merged(&v)
    }

    /// New paths for every file of `it`, or why there are none.
    pub fn plan(&self, it: &Item) -> Result<Vec<(PathBuf, PathBuf)>, String> {
        let Some(c) = &it.chosen else {
            return Err(String::new());
        };
        let folder = it.parts[0]
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let stacked = it.parts.len() > 1;
        let mut moves = Vec::new();
        match it.kind {
            MediaKind::Movie => {
                let base = naming::movie_destination(
                    naming::MOVIE_FILENAME,
                    &Self::movie_values(it, c),
                    true,
                );
                if base.is_empty() {
                    return Err("name_empty".into());
                }
                // MovieRenamer.getStackingString: " " + marker, or " CD<n>"
                let stacking = |n: u32, marker: &str| {
                    if !stacked {
                        String::new()
                    } else if !marker.is_empty() {
                        format!(" {marker}")
                    } else if n != 0 {
                        format!(" CD{n}")
                    } else {
                        String::new()
                    }
                };
                for p in &it.parts {
                    let ext = effective_ext(&p.path);
                    let name = if ext.is_empty() {
                        format!("{base}{}", stacking(p.stacking, &p.marker))
                    } else {
                        format!("{base}{}.{ext}", stacking(p.stacking, &p.marker))
                    };
                    moves.push((p.path.clone(), p.path.with_file_name(name)));
                }
                for s in &it.subs {
                    let mut name = format!("{base}{}", stacking(s.stacking, &s.marker));
                    if !s.language.is_empty() {
                        name.push('.');
                        name.push_str(&s.language);
                    }
                    if s.forced {
                        name.push_str(".forced");
                    }
                    name.push('.');
                    name.push_str(
                        &s.path
                            .extension()
                            .map(|e| e.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    );
                    moves.push((s.path.clone(), s.path.with_file_name(name)));
                }
            }
            MediaKind::Tv => {
                if it.season < 0 || it.episodes.is_empty() {
                    return Err("episode_unknown".into());
                }
                let show = Self::show_values(c);
                let eps: Vec<Values> = it
                    .episodes
                    .iter()
                    .map(|e| {
                        // TvShowEpisodeAndSeasonParser.cleanEpisodeTitle: the
                        // title tmm parsed from the file stays when the
                        // provider has none
                        let title = it
                            .episode_titles
                            .get(&(it.season, *e))
                            .cloned()
                            .unwrap_or_else(|| {
                                parse::clean_episode_title(&name_of(&it.parts[0].path), &it.title)
                            });
                        Self::episode_values(it, &show, *e, &title)
                    })
                    .collect();
                let base = naming::tv_episode_filename(naming::TV_FILENAME, &eps);
                if base.is_empty() {
                    return Err("name_empty".into());
                }
                let target_dir = if self.options.tv_organize {
                    let root = self
                        .options
                        .tv_root
                        .as_ref()
                        .filter(|r| !r.trim().is_empty())
                        .ok_or_else(|| "no_tv_root".to_string())?;
                    let show_folder = naming::tv_show_folder(naming::TV_SHOW_FOLDER, &show);
                    let season_folder = naming::tv_season_folder(
                        naming::TV_SEASON_FOLDER,
                        naming::TV_FILENAME,
                        i64::from(it.season),
                        &eps[0],
                    );
                    for comp in [&show_folder, &season_folder] {
                        if let Err(p) = fsops::check_component(comp) {
                            return Err(problem_code(p).into());
                        }
                    }
                    PathBuf::from(root).join(show_folder).join(season_folder)
                } else {
                    folder.clone()
                };
                // TvShowRenamer.getStackingString: "." + marker / ".CD<n>"
                let stacking = |n: u32, marker: &str| {
                    if !stacked {
                        String::new()
                    } else if !marker.is_empty() {
                        format!(".{marker}")
                    } else if n != 0 {
                        format!(".CD{n}")
                    } else {
                        String::new()
                    }
                };
                for p in &it.parts {
                    let ext = effective_ext(&p.path);
                    let name = if ext.is_empty() {
                        format!("{base}{}", stacking(p.stacking, &p.marker))
                    } else {
                        format!("{base}{}.{ext}", stacking(p.stacking, &p.marker))
                    };
                    moves.push((p.path.clone(), target_dir.join(name)));
                }
                for s in &it.subs {
                    // TvShowRenamer: "<name>.<lang>", or "<name>.forced"
                    let mut name = base.clone();
                    if s.forced {
                        name.push_str(".forced");
                    } else if !s.language.is_empty() {
                        name.push('.');
                        name.push_str(&s.language);
                    }
                    name.push('.');
                    name.push_str(
                        &s.path
                            .extension()
                            .map(|e| e.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    );
                    moves.push((s.path.clone(), target_dir.join(name)));
                }
            }
        }
        for (_, to) in &moves {
            if let Err(p) = fsops::check_component(&name_of(to)) {
                return Err(problem_code(p).into());
            }
        }
        Ok(moves)
    }

    /// Every item with its proposal and status; conflicts are checked
    /// across the whole list and against the disk.
    pub fn views(&self) -> Vec<ItemView> {
        let plans: Vec<Result<Vec<(PathBuf, PathBuf)>, String>> =
            self.items.iter().map(|it| self.plan(it)).collect();
        // targets claimed by more than one file
        let mut claims: HashMap<String, usize> = HashMap::new();
        for p in plans.iter().flatten() {
            for (from, to) in p {
                if fsops::compare_key(from) != fsops::compare_key(to) {
                    *claims.entry(fsops::compare_key(to)).or_default() += 1;
                }
            }
        }
        self.items
            .iter()
            .zip(plans)
            .map(|(it, plan)| self.view(it, plan, &claims))
            .collect()
    }

    fn view(
        &self,
        it: &Item,
        plan: Result<Vec<(PathBuf, PathBuf)>, String>,
        claims: &HashMap<String, usize>,
    ) -> ItemView {
        let first = &it.parts[0].path;
        let d = &it.details;
        let details = DetailsView {
            source: d.source,
            video_format: d.video_format(),
            resolution: if d.width > 0 {
                format!("{}x{}", d.width, d.height)
            } else {
                String::new()
            },
            video_codec: d.video_codec.clone(),
            hdr: d.hdr_format.clone(),
            audio: d
                .audio
                .iter()
                .map(|a| AudioView {
                    codec: a.codec.clone(),
                    channels: format!("{}ch", a.channels),
                    language: a.language.clone(),
                })
                .collect(),
            size: it.parts.iter().map(|p| p.size).sum(),
            duration_secs: d.duration_secs,
            container_title: d.container_title.clone(),
        };
        let mut status;
        let mut problem = it.error.clone();
        let mut moves = Vec::new();
        let mut proposed = None;
        match plan {
            Err(code) => {
                status = if it.chosen.is_some() {
                    Status::Error
                } else if !it.candidates.is_empty() {
                    Status::NeedsChoice
                } else {
                    Status::Unidentified
                };
                if !code.is_empty() {
                    problem = Some(code);
                }
            }
            Ok(list) => {
                status = Status::Ready;
                let unchanged = list.iter().all(|(f, t)| f == t);
                for (from, to) in &list {
                    if from == to {
                        continue;
                    }
                    if claims.get(&fsops::compare_key(to)).copied().unwrap_or(0) > 1 {
                        status = Status::Conflict;
                        problem = Some("duplicate".into());
                    } else if to.symlink_metadata().is_ok() && !fsops::same_file(from, to) {
                        status = Status::Conflict;
                        problem = Some("exists".into());
                    }
                }
                if unchanged {
                    status = Status::Unchanged;
                }
                proposed = list.first().map(|(_, t)| name_of(t));
                moves = list
                    .iter()
                    .map(|(f, t)| FileMove {
                        from: f.display().to_string(),
                        to: t.display().to_string(),
                        from_name: name_of(f),
                        to_name: name_of(t),
                    })
                    .collect();
            }
        }
        if it.renamed && status == Status::Unchanged {
            status = Status::Renamed;
        }
        ItemView {
            id: it.id,
            kind: it.kind,
            folder: first
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            original: name_of(first),
            proposed,
            moves,
            title: it.title.clone(),
            year: it.year,
            season: it.season,
            episodes: it.episodes.clone(),
            details,
            candidates: it.candidates.clone(),
            chosen: it.chosen.clone(),
            auto_chosen: it.auto_chosen,
            match_source: it.match_source.clone(),
            warnings: it.warnings.clone(),
            status,
            problem,
        }
    }

    // --------------------------------------------------------- renaming --

    /// Renames the given items (those ready and without conflicts). Each
    /// item's files move together: if one fails, the item is put back.
    pub fn rename(&mut self, ids: &[u32]) -> RenameReport {
        let views: HashMap<u32, ItemView> = self.views().into_iter().map(|v| (v.id, v)).collect();
        let mut report = RenameReport {
            renamed: 0,
            skipped: 0,
            failed: Vec::new(),
        };
        let mut journal = Vec::new();
        let mut hist_entries = Vec::new();
        let now = reborn_core::now_unix();
        for id in ids {
            let Some(view) = views.get(id) else { continue };
            if view.status != Status::Ready {
                report.skipped += 1;
                continue;
            }
            let Some(idx) = self.items.iter().position(|i| i.id == *id) else {
                continue;
            };
            let Ok(plan) = self.plan(&self.items[idx]) else {
                report.skipped += 1;
                continue;
            };
            let mut done: Vec<(PathBuf, PathBuf)> = Vec::new();
            let mut failure = None;
            for (from, to) in &plan {
                if from == to {
                    continue;
                }
                if let Some(dir) = to.parent()
                    && !dir.exists()
                    && let Err(e) = std::fs::create_dir_all(dir)
                {
                    failure = Some(e.to_string());
                    break;
                }
                match fsops::rename_no_replace(from, to) {
                    Ok(()) => done.push((from.clone(), to.clone())),
                    Err(e) => {
                        failure = Some(if e.kind() == std::io::ErrorKind::AlreadyExists {
                            "exists".into()
                        } else {
                            e.to_string()
                        });
                        break;
                    }
                }
            }
            if let Some(err) = failure {
                for (from, to) in done.iter().rev() {
                    let _ = fsops::rename_no_replace(to, from);
                }
                report.failed.push((*id, err));
                continue;
            }
            let item = &mut self.items[idx];
            let kind_str = match item.kind {
                MediaKind::Movie => "movie",
                MediaKind::Tv => "tv",
            };
            let tmdb_id = item
                .chosen
                .as_ref()
                .map(|c| c.tmdb_id.clone())
                .filter(|s| !s.is_empty());
            let tvdb_id = item
                .chosen
                .as_ref()
                .map(|c| c.tvdb_id.clone())
                .filter(|s| !s.is_empty());
            let match_source = (!item.match_source.is_empty()).then(|| item.match_source.clone());
            for (from, to) in &done {
                if let Some(p) = item.parts.iter_mut().find(|p| &p.path == from) {
                    p.path = to.clone();
                }
                if let Some(s) = item.subs.iter_mut().find(|s| &s.path == from) {
                    s.path = to.clone();
                }
                journal.push((*id, from.clone(), to.clone()));
                hist_entries.push(HistoryEntry {
                    timestamp: now,
                    action: "rename".into(),
                    kind: kind_str.into(),
                    from: from.display().to_string(),
                    to: to.display().to_string(),
                    tmdb_id: tmdb_id.clone(),
                    tvdb_id: tvdb_id.clone(),
                    match_source: match_source.clone(),
                    warnings: item.warnings.clone(),
                });
            }
            item.renamed = true;
            report.renamed += 1;
        }
        if !journal.is_empty() {
            self.journal = journal;
            if let Some(path) = &self.history_path {
                let _ = history::append(path, &hist_entries);
            }
        }
        report
    }

    pub fn can_undo(&self) -> bool {
        !self.journal.is_empty()
    }

    /// Puts the files of the last batch back where they were.
    pub fn undo(&mut self) -> RenameReport {
        let mut report = RenameReport {
            renamed: 0,
            skipped: 0,
            failed: Vec::new(),
        };
        let journal = std::mem::take(&mut self.journal);
        let mut hist_entries = Vec::new();
        let now = reborn_core::now_unix();
        for (id, from, to) in journal.iter().rev() {
            match fsops::rename_no_replace(to, from) {
                Ok(()) => {
                    report.renamed += 1;
                    let mut kind_str = "movie".to_string();
                    let mut tmdb_id = None;
                    let mut tvdb_id = None;
                    if let Some(item) = self.items.iter_mut().find(|i| i.id == *id) {
                        kind_str = match item.kind {
                            MediaKind::Movie => "movie".into(),
                            MediaKind::Tv => "tv".into(),
                        };
                        tmdb_id = item
                            .chosen
                            .as_ref()
                            .map(|c| c.tmdb_id.clone())
                            .filter(|s| !s.is_empty());
                        tvdb_id = item
                            .chosen
                            .as_ref()
                            .map(|c| c.tvdb_id.clone())
                            .filter(|s| !s.is_empty());
                        if let Some(p) = item.parts.iter_mut().find(|p| &p.path == to) {
                            p.path = from.clone();
                        }
                        if let Some(s) = item.subs.iter_mut().find(|s| &s.path == to) {
                            s.path = from.clone();
                        }
                        item.renamed = false;
                    }
                    hist_entries.push(HistoryEntry {
                        timestamp: now,
                        action: "undo".into(),
                        kind: kind_str,
                        from: to.display().to_string(),
                        to: from.display().to_string(),
                        tmdb_id,
                        tvdb_id,
                        match_source: None,
                        warnings: Vec::new(),
                    });
                    // remove folders the batch created and left empty
                    let mut dir = to.parent();
                    for _ in 0..2 {
                        match dir {
                            Some(d) if std::fs::remove_dir(d).is_ok() => dir = d.parent(),
                            _ => break,
                        }
                    }
                }
                Err(e) => report.failed.push((*id, e.to_string())),
            }
        }
        if let Some(path) = &self.history_path {
            let _ = history::append(path, &hist_entries);
        }
        report
    }

    // ----------------------------------------------------- identification --

    /// Searches every unidentified item (TV shows once per show) and picks
    /// a match with tmm's automatic rules, enriched with ID-tag priority,
    /// container-title fallback and duration tie-breaking/verification.
    pub async fn identify(
        session: &tokio::sync::Mutex<Session>,
        client: &Client,
        ids: &[u32],
    ) -> Result<(), ProviderError> {
        // what to look up, outside the lock
        let todo: Vec<Lookup> = {
            let s = session.lock().await;
            s.items
                .iter()
                .filter(|i| {
                    ids.contains(&i.id)
                        && i.chosen.is_none()
                        && (!i.title.trim().is_empty()
                            || !i.tmdb_id.is_empty()
                            || !i.tvdb_id.is_empty()
                            || !i.imdb.is_empty()
                            || !i.details.container_title.trim().is_empty())
                })
                .map(|i| Lookup {
                    id: i.id,
                    kind: i.kind,
                    title: i.title.clone(),
                    year: i.year,
                    imdb: i.imdb.clone(),
                    tmdb_id: i.tmdb_id.clone(),
                    tvdb_id: i.tvdb_id.clone(),
                    container_title: i.details.container_title.clone(),
                    duration_secs: i.details.duration_secs,
                    key: i.group_key(),
                })
                .collect()
        };
        type GroupKey = (MediaKind, String, i32);
        type SearchOutcome = (Result<Vec<Candidate>, ProviderError>, Option<&'static str>);
        let mut searched: HashMap<GroupKey, SearchOutcome> = HashMap::new();
        for item in &todo {
            if searched.contains_key(&item.key) {
                continue;
            }
            let mut used_source: Option<&'static str> = None;
            let mut r = match item.kind {
                MediaKind::Movie => {
                    if !item.tmdb_id.is_empty() || !item.imdb.is_empty() {
                        used_source = Some("id_tag");
                    }
                    client
                        .search_movie(&item.title, item.year, &item.imdb, &item.tmdb_id)
                        .await
                }
                MediaKind::Tv => {
                    if !item.tvdb_id.is_empty() && client.has_tvdb() {
                        used_source = Some("id_tag");
                        client.tvdb_by_id(&item.tvdb_id).await.map(|c| vec![c])
                    } else {
                        if !item.imdb.is_empty() {
                            used_source = Some("id_tag");
                        }
                        client.search_tv(&item.title, item.year, &item.imdb).await
                    }
                }
            };
            if let Err(e @ (ProviderError::MissingKey(_) | ProviderError::InvalidKey(_))) = &r {
                return Err(e.clone());
            }
            // Fallback to embedded MKV/MP4 Title when filename search yielded nothing.
            if r.as_ref().is_ok_and(Vec::is_empty)
                && !item.container_title.trim().is_empty()
                && !parse::looks_like_random_name(&item.container_title)
            {
                let (ct, cy) = parse::detect_clean_title_and_year(&item.container_title);
                if !ct.trim().is_empty() && !ct.eq_ignore_ascii_case(&item.title) {
                    let cy_num = cy.parse().unwrap_or(0);
                    let fallback = match item.kind {
                        MediaKind::Movie => client.search_movie(&ct, cy_num, "", "").await,
                        MediaKind::Tv => client.search_tv(&ct, cy_num, "").await,
                    };
                    if let Err(e @ (ProviderError::MissingKey(_) | ProviderError::InvalidKey(_))) =
                        &fallback
                    {
                        return Err(e.clone());
                    }
                    if fallback.as_ref().is_ok_and(|v| !v.is_empty()) {
                        r = fallback;
                        used_source = Some("container_title");
                    }
                }
            }
            searched.insert(item.key.clone(), (r, used_source));
        }

        // Duration tie-break / verification for Movies (outside the session lock).
        let mut movie_picks: HashMap<u32, (Option<usize>, bool)> = HashMap::new();
        for item in &todo {
            if item.kind != MediaKind::Movie {
                continue;
            }
            let Some((Ok(list), _)) = searched.get(&item.key) else {
                continue;
            };
            let mut pick = providers::auto_pick_movie(list);
            let mut duration_mismatch = false;
            if let Some(dur) = item.duration_secs.filter(|&d| d >= 60) {
                if pick.is_none() && list.len() > 1 && list[0].score == 1.0 && list[1].score == 1.0
                {
                    // Tied 100% candidates (e.g. remakes without year): check TMDB runtimes.
                    let mut matching: Vec<usize> = Vec::new();
                    for (idx, c) in list.iter().enumerate().take(4) {
                        if c.score < 1.0 {
                            break;
                        }
                        let rt = match c.runtime_mins {
                            Some(rt) => Some(u64::from(rt)),
                            None => client
                                .movie_runtime(&c.tmdb_id)
                                .await
                                .ok()
                                .flatten()
                                .map(u64::from),
                        };
                        if rt.is_some() && !score::duration_check(Some(dur), rt).1 {
                            matching.push(idx);
                        }
                    }
                    if matching.len() == 1 {
                        pick = Some(matching[0]);
                    }
                } else if let Some(idx) = pick {
                    let c = &list[idx];
                    let rt = match c.runtime_mins {
                        Some(rt) => Some(u64::from(rt)),
                        None => client
                            .movie_runtime(&c.tmdb_id)
                            .await
                            .ok()
                            .flatten()
                            .map(u64::from),
                    };
                    if score::duration_check(Some(dur), rt).1 {
                        duration_mismatch = true;
                    }
                }
            }
            movie_picks.insert(item.id, (pick, duration_mismatch));
        }

        let mut chosen_shows: HashMap<(MediaKind, String, i32), Candidate> = HashMap::new();
        {
            let mut s = session.lock().await;
            for item_req in &todo {
                let Some(item) = s.item_mut(item_req.id) else {
                    continue;
                };
                match searched.get(&item_req.key) {
                    Some((Ok(list), src)) => {
                        item.candidates = list.iter().take(20).cloned().collect();
                        let (pick, dur_mismatch) = match item_req.kind {
                            MediaKind::Movie => movie_picks
                                .get(&item_req.id)
                                .copied()
                                .unwrap_or((providers::auto_pick_movie(list), false)),
                            MediaKind::Tv => (providers::auto_pick_tv(list), false),
                        };
                        item.error = if list.is_empty() {
                            Some("no_results".into())
                        } else {
                            None
                        };
                        if let Some(s_name) = src {
                            item.match_source = (*s_name).into();
                        }
                        if dur_mismatch && !item.warnings.iter().any(|w| w == "duration_mismatch") {
                            item.warnings.push("duration_mismatch".into());
                        }
                        if let Some(i) = pick {
                            item.chosen = Some(list[i].clone());
                            item.auto_chosen = true;
                            if item_req.kind == MediaKind::Tv {
                                chosen_shows.insert(item_req.key.clone(), list[i].clone());
                            }
                        }
                    }
                    Some((Err(e), _)) => item.error = Some(e.to_string()),
                    None => {}
                }
            }
        }
        for (key, show) in chosen_shows {
            Self::load_episodes(session, client, &key, show).await?;
        }
        Ok(())
    }

    /// Completes the chosen show and fills in the episode titles of every
    /// item of that show (also resolving date-named, absolute-numbered and
    /// episode-title-only files against the catalog).
    async fn load_episodes(
        session: &tokio::sync::Mutex<Session>,
        client: &Client,
        key: &(MediaKind, String, i32),
        mut show: Candidate,
    ) -> Result<(), ProviderError> {
        let (mut seasons, needs_full_catalog): (Vec<i32>, bool) = {
            let s = session.lock().await;
            let mut v: Vec<i32> = Vec::new();
            let mut needs_full = false;
            for i in s.items.iter().filter(|i| &i.group_key() == key) {
                if i.date.is_some() || i.season < 0 || i.episodes.is_empty() || i.season > 1900 {
                    needs_full = true;
                }
                if i.season >= 0 && i.season <= 200 {
                    v.push(i.season);
                }
            }
            if v.is_empty() {
                v.push(1);
            }
            v.sort_unstable();
            v.dedup();
            (v, needs_full)
        };
        let completed = client.complete_tv(&mut show).await;
        if needs_full_catalog && show.provider == Provider::Tmdb && show.seasons_count > 1 {
            seasons = (1..=show.seasons_count.min(30) as i32).collect();
        }
        let list: Result<EpisodeList, ProviderError> = client.episodes(&show, &seasons).await;
        // Build the catalog once per show outside the item loop (avoids O(items * episodes) cloning).
        let catalog: Vec<parse::CatalogEpisode> = match &list {
            Ok(l) => l
                .titles
                .iter()
                .map(|(&(season, episode), title)| parse::CatalogEpisode {
                    season,
                    episode,
                    title: title.clone(),
                    aired_date: l.dates.get(&(season, episode)).cloned().unwrap_or_default(),
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        let mut s = session.lock().await;
        for item in s.items.iter_mut().filter(|i| &i.group_key() == key) {
            if item
                .chosen
                .as_ref()
                .is_some_and(|c| c.id == show.id && c.provider == show.provider)
            {
                item.chosen = Some(show.clone());
            }
            match &list {
                Ok(l) => {
                    let fname = name_of(&item.parts[0].path);
                    let needs_resolve = item.date.is_some()
                        || item.season < 0
                        || item.episodes.is_empty()
                        || (item.episodes.len() == 1
                            && !l.titles.contains_key(&(item.season, item.episodes[0])));
                    if needs_resolve {
                        let cleaned = parse::clean_episode_title(&fname, &item.title);
                        if let Some((season, eps)) = parse::resolve_episode_against_catalog(
                            item.season,
                            &item.episodes,
                            item.date.as_deref(),
                            &cleaned,
                            &catalog,
                        ) {
                            item.season = season;
                            item.episodes = eps;
                        }
                    }
                    item.episode_titles = l.titles.clone();
                    item.episode_dates = l.dates.clone();
                }
                Err(e) => item.error = Some(e.to_string()),
            }
            if let Err(e) = &completed {
                item.error = Some(e.to_string());
            }
        }
        Ok(())
    }

    /// Manual search for one item. `query` may also be `tmdb:<id>`,
    /// `tvdb:<id>` or an IMDb id.
    pub async fn search(
        session: &tokio::sync::Mutex<Session>,
        client: &Client,
        id: u32,
        kind: MediaKind,
        query: &str,
        year: i32,
    ) -> Result<Vec<Candidate>, ProviderError> {
        let q = query.trim();
        let lower = q.to_lowercase();
        let list = if let Some(n) = lower.strip_prefix("tmdb:") {
            match kind {
                MediaKind::Movie => client.search_movie("", 0, "", n.trim()).await?,
                MediaKind::Tv => {
                    let mut c = Candidate {
                        provider: Provider::Tmdb,
                        kind: MediaKind::Tv,
                        id: n.trim().to_string(),
                        title: String::new(),
                        original_title: String::new(),
                        year: 0,
                        overview: String::new(),
                        has_poster: true,
                        score: 1.0,
                        tmdb_id: n.trim().to_string(),
                        tvdb_id: String::new(),
                        release_date: String::new(),
                        runtime_mins: None,
                        seasons_count: 0,
                    };
                    client.complete_tv(&mut c).await?;
                    vec![c]
                }
            }
        } else if let Some(n) = lower.strip_prefix("tvdb:") {
            vec![client.tvdb_by_id(n.trim()).await?]
        } else {
            match kind {
                MediaKind::Movie => client.search_movie(q, year, "", "").await?,
                MediaKind::Tv => client.search_tv(q, year, "").await?,
            }
        };
        let mut s = session.lock().await;
        if let Some(item) = s.item_mut(id) {
            item.candidates = list.iter().take(20).cloned().collect();
            item.error = if list.is_empty() {
                Some("no_results".into())
            } else {
                None
            };
        }
        Ok(list)
    }

    /// The user's choice for `ids` (and, for TV, its episode titles).
    pub async fn choose(
        session: &tokio::sync::Mutex<Session>,
        client: &Client,
        ids: &[u32],
        candidate: Candidate,
    ) -> Result<(), ProviderError> {
        let keys: HashSet<(MediaKind, String, i32)> = {
            let mut s = session.lock().await;
            let mut keys = HashSet::new();
            for id in ids {
                if let Some(item) = s.item_mut(*id) {
                    item.kind = candidate.kind;
                    item.chosen = Some(candidate.clone());
                    item.auto_chosen = false;
                    item.error = None;
                    if !item
                        .candidates
                        .iter()
                        .any(|c| c.id == candidate.id && c.provider == candidate.provider)
                    {
                        item.candidates.insert(0, candidate.clone());
                    }
                    keys.insert(item.group_key());
                }
            }
            keys
        };
        if candidate.kind == MediaKind::Tv {
            // episodes for the items just chosen (grouped by their show key)
            for key in keys {
                // only items of this key that now carry this candidate
                Self::load_episodes(session, client, &key, candidate.clone()).await?;
            }
        }
        Ok(())
    }

    /// Manual season/episode correction.
    pub fn set_episode(&mut self, id: u32, season: i32, episodes: Vec<i32>) {
        if let Some(item) = self.item_mut(id) {
            item.season = season;
            let mut e: Vec<i32> = episodes.into_iter().filter(|n| *n >= 0).collect();
            e.sort_unstable();
            e.dedup();
            item.episodes = e;
            item.date = None;
        }
    }

    /// Manual movie/TV switch; clears the identification.
    pub fn set_kind(&mut self, id: u32, kind: MediaKind) {
        let Some(item) = self.item_mut(id) else {
            return;
        };
        if item.kind == kind {
            return;
        }
        item.kind = kind;
        item.chosen = None;
        item.candidates.clear();
        item.auto_chosen = false;
        item.error = None;
        let root = item.parts[0]
            .path
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let file = item.parts[0].path.clone();
        match kind {
            MediaKind::Movie => {
                let (t, y) = parse::detect_clean_title_and_year(&parse::clean_stacking_markers(
                    &name_of(&file),
                ));
                item.title = t;
                item.year = y.parse().unwrap_or(0);
                item.season = -1;
                item.episodes.clear();
            }
            MediaKind::Tv => {
                let (show, year) = guess_show(&file, &root);
                item.title = show;
                item.year = year;
                let ep = parse::detect_episode(&relative(&file, &root), &item.title);
                item.season = ep.season;
                item.episodes = ep.episodes;
                item.date = ep.date;
            }
        }
    }
}

fn problem_code(p: NameProblem) -> &'static str {
    match p {
        NameProblem::Empty => "name_empty",
        NameProblem::TooLong => "name_too_long",
        NameProblem::Reserved => "name_reserved",
        NameProblem::BadCharacter => "name_invalid",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, bytes).expect("write");
    }

    fn movie(title: &str, year: i32, id: &str) -> Candidate {
        Candidate {
            provider: Provider::Tmdb,
            kind: MediaKind::Movie,
            id: id.into(),
            title: title.into(),
            original_title: title.into(),
            year,
            overview: String::new(),
            has_poster: true,
            score: 1.0,
            tmdb_id: id.into(),
            tvdb_id: String::new(),
            release_date: String::new(),
            runtime_mins: None,
            seasons_count: 0,
        }
    }

    #[test]
    fn scan_groups_parts_and_subtitles() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        write(&root.join("Movies/Alien.1979.CD1.avi"), b"1");
        write(&root.join("Movies/Alien.1979.CD2.avi"), b"22");
        write(&root.join("Movies/Alien.1979.CD1.spa.srt"), b"s");
        write(&root.join("Movies/Heat.1995.1080p.mkv"), b"333");
        write(
            &root.join("Movies/Heat.1995.1080p.english.forced.srt"),
            b"s",
        );
        write(&root.join("Movies/Heat.1995.1080p-sample.mkv"), b"s");
        write(&root.join("Shows/The.Office.S02E03.720p.mkv"), b"e");
        write(&root.join("Shows/The.Office.S02E03.720p.spa.srt"), b"s");
        let mut s = Session::default();
        let n = s.scan(&[root.to_path_buf()], ScanMode::Auto);
        assert_eq!(n, 3);
        let alien = s.items.iter().find(|i| i.title == "Alien").expect("alien");
        assert_eq!(
            (alien.kind, alien.year, alien.parts.len(), alien.subs.len()),
            (MediaKind::Movie, 1979, 2, 1)
        );
        assert_eq!(alien.parts.iter().map(|p| p.size).sum::<u64>(), 3);
        let heat = s.items.iter().find(|i| i.title == "Heat").expect("heat");
        assert_eq!(heat.subs.len(), 1);
        assert!(heat.subs[0].forced);
        assert_eq!(heat.subs[0].language, "eng");
        let office = s
            .items
            .iter()
            .find(|i| i.kind == MediaKind::Tv)
            .expect("office");
        assert_eq!(
            (
                office.title.as_str(),
                office.season,
                office.episodes.clone()
            ),
            ("The Office", 2, vec![3])
        );
        assert_eq!(office.subs.len(), 1);
        // scanning again adds nothing
        assert_eq!(s.scan(&[root.to_path_buf()], ScanMode::Auto), 0);
    }

    #[test]
    fn movie_plan_conflicts_rename_and_undo() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        write(&root.join("Alien.1979.CD1.avi"), b"1");
        write(&root.join("Alien.1979.CD2.avi"), b"2");
        write(&root.join("Alien.1979.CD2.spa.srt"), b"s");
        let mut s = Session::default();
        s.scan(&[root.to_path_buf()], ScanMode::Movies);
        let id = s.items[0].id;
        s.items[0].chosen = Some(movie("Alien, el octavo pasajero", 1979, "348"));
        let v = &s.views()[0];
        assert_eq!(v.status, Status::Ready);
        let names: Vec<&str> = v.moves.iter().map(|m| m.to_name.as_str()).collect();
        // no MediaInfo for these fake files: those tokens are empty
        assert_eq!(
            names,
            vec![
                "Alien, el octavo pasajero (1979) [tmdbid=348] (0,00 G) CD1.avi",
                "Alien, el octavo pasajero (1979) [tmdbid=348] (0,00 G) CD2.avi",
                "Alien, el octavo pasajero (1979) [tmdbid=348] (0,00 G).spa.srt"
            ]
        );
        // as in tmm, "CD2.spa.srt" carries no stacking marker (it must sit
        // right before the extension), so the subtitle gets none either

        // an existing target blocks the item
        write(
            &root.join("Alien, el octavo pasajero (1979) [tmdbid=348] (0,00 G) CD2.avi"),
            b"other",
        );
        let v = &s.views()[0];
        assert_eq!(
            (v.status, v.problem.as_deref()),
            (Status::Conflict, Some("exists"))
        );
        let r = s.rename(&[id]);
        assert_eq!((r.renamed, r.skipped), (0, 1));
        std::fs::remove_file(
            root.join("Alien, el octavo pasajero (1979) [tmdbid=348] (0,00 G) CD2.avi"),
        )
        .expect("rm");

        let r = s.rename(&[id]);
        assert_eq!(r.renamed, 1);
        assert!(
            root.join("Alien, el octavo pasajero (1979) [tmdbid=348] (0,00 G) CD1.avi")
                .exists()
        );
        assert!(!root.join("Alien.1979.CD1.avi").exists());
        assert_eq!(s.views()[0].status, Status::Renamed);

        assert!(s.can_undo());
        let r = s.undo();
        assert_eq!(r.renamed, 3);
        assert!(root.join("Alien.1979.CD1.avi").exists());
        assert!(root.join("Alien.1979.CD2.spa.srt").exists());
    }

    #[test]
    fn duplicates_in_batch_are_conflicts() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        write(&root.join("a/Heat.1995.mkv"), b"1");
        write(&root.join("a/Heat (1995) copy.mkv"), b"1");
        let mut s = Session::default();
        s.scan(&[root.join("a")], ScanMode::Movies);
        assert_eq!(s.items.len(), 2);
        for it in &mut s.items {
            it.chosen = Some(movie("Heat", 1995, "949"));
        }
        let views = s.views();
        assert!(
            views
                .iter()
                .all(|v| v.status == Status::Conflict && v.problem.as_deref() == Some("duplicate"))
        );
        let ids: Vec<u32> = s.items.iter().map(|i| i.id).collect();
        assert_eq!(s.rename(&ids).renamed, 0);
    }

    #[test]
    fn tv_plan_in_place_and_organized() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        write(&root.join("in/Show.Name.S01E02E03.mkv"), b"1");
        write(&root.join("in/Show.Name.S01E02E03.forced.srt"), b"1");
        let mut s = Session::default();
        s.scan(&[root.join("in")], ScanMode::Auto);
        let it = &mut s.items[0];
        assert_eq!(
            (it.kind, it.season, it.episodes.clone()),
            (MediaKind::Tv, 1, vec![2, 3])
        );
        it.chosen = Some(Candidate {
            provider: Provider::Tvdb,
            kind: MediaKind::Tv,
            id: "81189".into(),
            title: "Show: Name".into(),
            original_title: String::new(),
            year: 2008,
            overview: String::new(),
            has_poster: true,
            score: 1.0,
            tmdb_id: String::new(),
            tvdb_id: "81189".into(),
            release_date: String::new(),
            runtime_mins: None,
            seasons_count: 0,
        });
        it.episode_titles.insert((1, 2), "Uno".into());
        it.episode_titles.insert((1, 3), "Dos".into());
        let v = &s.views()[0];
        assert_eq!(v.moves[0].to_name, "01x02 01x03 - Uno - Dos (0,00 G).mkv");
        assert_eq!(
            v.moves[1].to_name,
            "01x02 01x03 - Uno - Dos (0,00 G).forced.srt"
        );

        s.options = Options {
            tv_organize: true,
            tv_root: Some(root.join("out").display().to_string()),
        };
        let v = &s.views()[0];
        let to = PathBuf::from(&v.moves[0].to);
        assert_eq!(
            to.parent()
                .and_then(Path::file_name)
                .map(|n| n.to_string_lossy().into_owned())
                .as_deref(),
            Some("Temporada 1")
        );
        assert_eq!(
            to.parent()
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .map(|n| n.to_string_lossy().into_owned())
                .as_deref(),
            Some("Show Name (2008) [tvdbid=81189]")
        );
        let id = s.items[0].id;
        assert_eq!(s.rename(&[id]).renamed, 1);
        assert!(to.exists());
        s.undo();
        assert!(root.join("in/Show.Name.S01E02E03.mkv").exists());
        // the created show/season folders are gone again
        assert!(!root.join("out/Show Name (2008) [tvdbid=81189]").exists());
    }
}
