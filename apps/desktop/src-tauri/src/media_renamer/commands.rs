//! Tauri commands delegating to `reborn_renamer::RenamerState`.

pub use reborn_renamer::{
    KeysView, RenamerState, Res, SECRET_TMDB, SECRET_TVDB, SECRET_TVDB_PIN, Snapshot, WithReport,
};
use reborn_renamer::history::HistoryEntry;
use reborn_renamer::providers::{Candidate, MediaKind};
use reborn_renamer::session::{Options, ScanMode};
use tauri::State;

#[tauri::command]
pub async fn mr_state(st: State<'_, RenamerState>) -> Res<Snapshot> {
    st.state().await
}

#[tauri::command]
pub async fn mr_scan(
    st: State<'_, RenamerState>,
    paths: Vec<String>,
    mode: ScanMode,
) -> Res<Snapshot> {
    st.scan(paths, mode).await
}

#[tauri::command]
pub async fn mr_clear(st: State<'_, RenamerState>) -> Res<Snapshot> {
    st.clear().await
}

#[tauri::command]
pub async fn mr_remove(st: State<'_, RenamerState>, ids: Vec<u32>) -> Res<Snapshot> {
    st.remove(ids).await
}

#[tauri::command]
pub async fn mr_identify(st: State<'_, RenamerState>, ids: Vec<u32>) -> Res<Snapshot> {
    st.identify(ids).await
}

#[tauri::command]
pub async fn mr_search(
    st: State<'_, RenamerState>,
    id: u32,
    kind: MediaKind,
    query: String,
    year: Option<i32>,
) -> Res<Snapshot> {
    st.search(id, kind, query, year).await
}

#[tauri::command]
pub async fn mr_choose(
    st: State<'_, RenamerState>,
    ids: Vec<u32>,
    candidate: Candidate,
) -> Res<Snapshot> {
    st.choose(ids, candidate).await
}

#[tauri::command]
pub async fn mr_set_episode(
    st: State<'_, RenamerState>,
    id: u32,
    season: i32,
    episodes: Vec<i32>,
) -> Res<Snapshot> {
    st.set_episode(id, season, episodes).await
}

#[tauri::command]
pub async fn mr_set_kind(st: State<'_, RenamerState>, id: u32, kind: MediaKind) -> Res<Snapshot> {
    st.set_kind(id, kind).await
}

#[tauri::command]
pub async fn mr_set_options(st: State<'_, RenamerState>, options: Options) -> Res<Snapshot> {
    st.set_options(options).await
}

#[tauri::command]
pub async fn mr_rename(st: State<'_, RenamerState>, ids: Vec<u32>) -> Res<WithReport> {
    st.rename(ids).await
}

#[tauri::command]
pub async fn mr_undo(st: State<'_, RenamerState>) -> Res<WithReport> {
    st.undo().await
}

#[tauri::command]
pub async fn mr_history(
    st: State<'_, RenamerState>,
    limit: Option<usize>,
) -> Res<Vec<HistoryEntry>> {
    st.history(limit).await
}

#[tauri::command]
pub async fn mr_set_key(st: State<'_, RenamerState>, kind: String, value: String) -> Res<Snapshot> {
    st.set_key(kind, value).await
}
