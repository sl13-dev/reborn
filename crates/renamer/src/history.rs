//! Persistent local JSONL audit log for desktop renames and undos.
//!
//! Each line in `renamer-history.jsonl` is an immutable JSON record of one
//! rename or undo operation, surviving app restarts and session clears.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub timestamp: i64,
    /// `"rename"` or `"undo"`.
    pub action: String,
    /// `"movie"` or `"tv"`.
    pub kind: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub tmdb_id: Option<String>,
    #[serde(default)]
    pub tvdb_id: Option<String>,
    #[serde(default)]
    pub match_source: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Appends `entries` to `path` as newline-delimited JSON. Creates parent
/// directories when needed; ignores I/O failures quietly after logging.
pub fn append(path: &Path, entries: &[HistoryEntry]) -> std::io::Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writeln!(file, "{line}")?;
    }
    Ok(())
}

/// Reads the most recent `limit` entries from `path`, newest first.
pub fn read_recent(path: &Path, limit: usize) -> Vec<HistoryEntry> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut all: Vec<HistoryEntry> = reader
        .lines()
        .map_while(Result::ok)
        .filter_map(|l| serde_json::from_str::<HistoryEntry>(&l).ok())
        .collect();
    all.reverse();
    all.truncate(limit);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_limit() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("renamer-history.jsonl");
        let e1 = HistoryEntry {
            timestamp: 100,
            action: "rename".into(),
            kind: "movie".into(),
            from: "/a/x.mkv".into(),
            to: "/a/Movie (2020) [tmdbid=1].mkv".into(),
            tmdb_id: Some("1".into()),
            tvdb_id: None,
            match_source: Some("filename".into()),
            warnings: vec![],
        };
        let e2 = HistoryEntry {
            timestamp: 200,
            action: "undo".into(),
            kind: "movie".into(),
            from: "/a/Movie (2020) [tmdbid=1].mkv".into(),
            to: "/a/x.mkv".into(),
            tmdb_id: Some("1".into()),
            tvdb_id: None,
            match_source: None,
            warnings: vec!["duration_mismatch".into()],
        };
        append(&p, &[e1.clone(), e2.clone()]).expect("append");
        let got = read_recent(&p, 10);
        assert_eq!(got, vec![e2.clone(), e1]);
        assert_eq!(read_recent(&p, 1), vec![e2]);
    }
}
