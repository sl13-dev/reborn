//! «Renombrador multimedia»: local movie / TV episode renaming that follows
//! tinyMediaManager 3.1.18 with Palantir's settings. Shared by the desktop
//! Tauri shell and `reborn web`.

pub mod fsops;
pub mod history;
pub mod jmte;
pub mod lang;
pub mod mediainfo;
#[cfg(test)]
mod mock_tests;
pub mod naming;
pub mod parse;
pub mod providers;
pub mod session;

pub(crate) use reborn_media::cached_regex;

use crate::history::HistoryEntry;
use crate::providers::{Candidate, Client, Endpoints, Keys, MediaKind};
use crate::session::{ItemView, Options, RenameReport, ScanMode, Session};
use reborn_core::Secret;
use reborn_worker::secrets::{LayeredStore, SecretStore};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

pub type Res<T> = Result<T, String>;

pub const SECRET_TMDB: &str = "media_renamer.tmdb_api_key";
pub const SECRET_TVDB: &str = "media_renamer.tvdb_api_key";
pub const SECRET_TVDB_PIN: &str = "media_renamer.tvdb_pin";

fn err<E: std::fmt::Display>(e: E) -> String {
    reborn_core::redact(&e.to_string())
}

fn absolute(p: &str) -> Res<PathBuf> {
    let path = PathBuf::from(p);
    if !path.is_absolute() {
        return Err("invalid_path".into());
    }
    Ok(path)
}

/// Which keys are configured (never the keys themselves).
#[derive(Serialize)]
pub struct KeysView {
    pub tmdb: bool,
    pub tvdb: bool,
    pub tvdb_pin: bool,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub items: Vec<ItemView>,
    pub options: Options,
    pub can_undo: bool,
    pub keys: KeysView,
    /// Where libmediainfo was loaded from; `None` = built-in reader only.
    pub mediainfo_library: Option<String>,
    /// e.g. `MediaInfoLib - v22.12`.
    pub mediainfo_version: Option<String>,
}

#[derive(Serialize)]
pub struct WithReport {
    pub report: RenameReport,
    pub state: Snapshot,
}

pub struct RenamerState {
    session: Arc<Mutex<Session>>,
    history_path: PathBuf,
    secrets: Arc<LayeredStore>,
    client: Mutex<Option<Arc<Client>>>,
    /// Which keys exist, cached (reading the keychain is not free).
    keys_cache: std::sync::Mutex<Option<(bool, bool, bool)>>,
}

impl RenamerState {
    pub fn new(secrets: Arc<LayeredStore>, history_path: PathBuf) -> Self {
        Self {
            session: Arc::new(Mutex::new(Session::with_history(history_path.clone()))),
            history_path,
            secrets,
            client: Mutex::new(None),
            keys_cache: std::sync::Mutex::new(None),
        }
    }

    fn secret(&self, name: &str) -> Option<Secret> {
        self.secrets
            .get(name)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
    }

    async fn client(&self) -> Res<Arc<Client>> {
        let mut c = self.client.lock().await;
        if let Some(c) = c.as_ref() {
            return Ok(Arc::clone(c));
        }
        let keys = Keys {
            tmdb: self.secret(SECRET_TMDB),
            tvdb: self.secret(SECRET_TVDB),
            tvdb_pin: self.secret(SECRET_TVDB_PIN),
        };
        let client = Arc::new(Client::new(Endpoints::default(), keys).map_err(err)?);
        *c = Some(Arc::clone(&client));
        Ok(client)
    }

    fn keys_view(&self) -> KeysView {
        let mut cache = self.keys_cache.lock().unwrap_or_else(|e| e.into_inner());
        let (tmdb, tvdb, tvdb_pin) = *cache.get_or_insert_with(|| {
            (
                self.secret(SECRET_TMDB).is_some(),
                self.secret(SECRET_TVDB).is_some(),
                self.secret(SECRET_TVDB_PIN).is_some(),
            )
        });
        KeysView {
            tmdb,
            tvdb,
            tvdb_pin,
        }
    }

    pub async fn snapshot(&self) -> Snapshot {
        let keys = self.keys_view();
        let s = self.session.lock().await;
        Snapshot {
            items: s.views(),
            options: s.options.clone(),
            can_undo: s.can_undo(),
            keys,
            mediainfo_library: mediainfo::ffi::library_path(),
            mediainfo_version: mediainfo::ffi::version(),
        }
    }

    pub async fn state(&self) -> Res<Snapshot> {
        Ok(self.snapshot().await)
    }

    pub async fn scan(&self, paths: Vec<String>, mode: ScanMode) -> Res<Snapshot> {
        let paths = paths.iter().map(|p| absolute(p)).collect::<Res<Vec<_>>>()?;
        let session = Arc::clone(&self.session);
        tokio::task::spawn_blocking(move || session.blocking_lock().scan(&paths, mode))
            .await
            .map_err(err)?;
        Ok(self.snapshot().await)
    }

    pub async fn clear(&self) -> Res<Snapshot> {
        self.session.lock().await.clear();
        Ok(self.snapshot().await)
    }

    pub async fn remove(&self, ids: Vec<u32>) -> Res<Snapshot> {
        self.session.lock().await.remove(&ids);
        Ok(self.snapshot().await)
    }

    pub async fn identify(&self, ids: Vec<u32>) -> Res<Snapshot> {
        let client = self.client().await?;
        Session::identify(&self.session, &client, &ids)
            .await
            .map_err(err)?;
        Ok(self.snapshot().await)
    }

    pub async fn search(
        &self,
        id: u32,
        kind: MediaKind,
        query: String,
        year: Option<i32>,
    ) -> Res<Snapshot> {
        let client = self.client().await?;
        Session::search(&self.session, &client, id, kind, &query, year.unwrap_or(0))
            .await
            .map_err(err)?;
        Ok(self.snapshot().await)
    }

    pub async fn choose(&self, ids: Vec<u32>, candidate: Candidate) -> Res<Snapshot> {
        let client = self.client().await?;
        Session::choose(&self.session, &client, &ids, candidate)
            .await
            .map_err(err)?;
        Ok(self.snapshot().await)
    }

    pub async fn set_episode(&self, id: u32, season: i32, episodes: Vec<i32>) -> Res<Snapshot> {
        self.session.lock().await.set_episode(id, season, episodes);
        Ok(self.snapshot().await)
    }

    pub async fn set_kind(&self, id: u32, kind: MediaKind) -> Res<Snapshot> {
        self.session.lock().await.set_kind(id, kind);
        Ok(self.snapshot().await)
    }

    pub async fn set_options(&self, options: Options) -> Res<Snapshot> {
        if let Some(root) = options.tv_root.as_deref().filter(|r| !r.trim().is_empty()) {
            absolute(root)?;
        }
        self.session.lock().await.options = options;
        Ok(self.snapshot().await)
    }

    pub async fn rename(&self, ids: Vec<u32>) -> Res<WithReport> {
        let session = Arc::clone(&self.session);
        let report = tokio::task::spawn_blocking(move || session.blocking_lock().rename(&ids))
            .await
            .map_err(err)?;
        Ok(WithReport {
            report,
            state: self.snapshot().await,
        })
    }

    pub async fn undo(&self) -> Res<WithReport> {
        let session = Arc::clone(&self.session);
        let report = tokio::task::spawn_blocking(move || session.blocking_lock().undo())
            .await
            .map_err(err)?;
        Ok(WithReport {
            report,
            state: self.snapshot().await,
        })
    }

    pub async fn history(&self, limit: Option<usize>) -> Res<Vec<HistoryEntry>> {
        let path = self.history_path.clone();
        let max = limit.unwrap_or(100).min(1000);
        tokio::task::spawn_blocking(move || history::read_recent(&path, max))
            .await
            .map_err(err)
    }

    pub async fn set_key(&self, kind: String, value: String) -> Res<Snapshot> {
        let (name, valid): (&str, fn(&str) -> bool) = match kind.as_str() {
            "tmdb" => (SECRET_TMDB, providers::valid_tmdb_key),
            "tvdb" => (SECRET_TVDB, providers::valid_tvdb_key),
            "tvdb_pin" => (SECRET_TVDB_PIN, |p: &str| {
                (1..=64).contains(&p.trim().len())
                    && p.trim().bytes().all(|b| b.is_ascii_alphanumeric())
            }),
            _ => return Err("invalid_kind".into()),
        };
        let value = Secret::new(value.trim());
        if value.is_empty() {
            self.secrets.delete(name).map_err(err)?;
        } else {
            if !valid(value.expose()) {
                return Err("invalid_key".into());
            }
            self.secrets.set(name, &value).map_err(err)?;
        }
        *self.client.lock().await = None;
        *self.keys_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(self.snapshot().await)
    }
}
