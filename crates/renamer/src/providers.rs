//! Metadata providers as Palantir configures them: TMDB for movies
//! (`es-ES`, no adult results, no fallback scraper) and TheTVDB for TV
//! shows (Spanish, then English). TMDB is also used for TV shows when no
//! TheTVDB key is configured.
//!
//! Search and scoring follow tinyMediaManager 3.1.18
//! (`TmdbMovieMetadataProvider.search`, `TheTvDbMetadataProvider.search`,
//! `MediaSearchResult.calculateScore`, `MetadataUtil.calculateScore`,
//! `Similarity.compareStrings`). tmm talked to TheTVDB API v3, which is
//! gone; this talks to v4 with the same language preference.
//!
//! Keys are the user's (stored as secrets, never in the source). Every
//! request goes through [`net_guard`](reborn_providers::net_guard).

use super::parse;
use reborn_core::{Secret, redact};
use reborn_providers::net_guard::{NetPolicy, guarded_client};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::Mutex;

/// TMDB pages read per search (tmm reads all of them; 10 pages are 200
/// results, far past any useful match).
const MAX_PAGES: u64 = 10;
const MAX_TEXT: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Tmdb,
    Tvdb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Movie,
    Tv,
}

/// A search result as the UI shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    pub provider: Provider,
    pub kind: MediaKind,
    pub id: String,
    pub title: String,
    pub original_title: String,
    /// 0 = unknown.
    pub year: i32,
    pub overview: String,
    pub has_poster: bool,
    /// tmm's score (1.0 = perfect).
    pub score: f32,
    /// Ids known from the result (TV shows found on TMDB carry their TheTVDB id).
    #[serde(default)]
    pub tmdb_id: String,
    #[serde(default)]
    pub tvdb_id: String,
    /// `yyyy-MM-dd` when known (`${releaseDate}`).
    #[serde(default)]
    pub release_date: String,
    /// Movie runtime in minutes when fetched from TMDB details.
    #[serde(default)]
    pub runtime_mins: Option<u32>,
    /// Total seasons count when fetched from TMDB `/tv/{id}` details.
    #[serde(default)]
    pub seasons_count: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProviderError {
    MissingKey(Provider),
    InvalidKey(Provider),
    NotFound,
    Network(String),
    Rejected(String),
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = |p: &Provider| match p {
            Provider::Tmdb => "TMDB",
            Provider::Tvdb => "TheTVDB",
        };
        match self {
            ProviderError::MissingKey(p) => write!(f, "missing_key:{}", name(p)),
            ProviderError::InvalidKey(p) => write!(f, "invalid_key:{}", name(p)),
            ProviderError::NotFound => write!(f, "not_found"),
            ProviderError::Network(e) => write!(f, "network: {e}"),
            ProviderError::Rejected(e) => write!(f, "rejected: {e}"),
        }
    }
}

// ------------------------------------------------------------- scoring --

#[cfg(test)]
pub use reborn_media::score::compare_strings;
pub use reborn_media::score::{
    calculate_score, remove_non_search_characters, remove_sortable_name, year_penalty,
};

/// `MediaSearchResult.calculateScore`.
pub fn result_score(query: &str, year: i32, c: &Candidate) -> f32 {
    let mut score = calculate_score(query, &c.title).max(calculate_score(query, &c.original_title));
    score -= year_penalty(year, c.year);
    if !c.has_poster {
        score -= 0.01;
    }
    score
}

/// `MediaSearchResult.compareTo`: best score first, then older first.
pub fn sort_candidates(c: &mut [Candidate]) {
    c.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.year.cmp(&b.year))
    });
}

/// `MovieScrapeTask.searchForMovie` with Palantir's threshold (1.0).
pub fn auto_pick_movie(sorted: &[Candidate]) -> Option<usize> {
    const THRESHOLD: f32 = 1.0;
    let first = sorted.first()?;
    if sorted.len() > 1 && first.score == 1.0 && sorted[1].score == 1.0 {
        return None;
    }
    (first.score >= THRESHOLD).then_some(0)
}

/// `TvShowScrapeTask`: a single result is taken; with more, the best needs
/// 0.75 and must not tie at 100%.
pub fn auto_pick_tv(sorted: &[Candidate]) -> Option<usize> {
    let first = sorted.first()?;
    if sorted.len() > 1 {
        if first.score == 1.0 && sorted[1].score == 1.0 {
            return None;
        }
        if first.score < 0.75 {
            return None;
        }
    }
    Some(0)
}

fn year_of(date: &str) -> i32 {
    date.get(..4).and_then(|y| y.parse().ok()).unwrap_or(0)
}

fn clip(s: &str) -> String {
    let s = s.trim();
    match s.char_indices().nth(MAX_TEXT) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

fn jstr(v: &Json, key: &str) -> String {
    match v.get(key) {
        Some(Json::String(s)) => s.clone(),
        Some(Json::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------- HTTP --

#[derive(Debug, Clone)]
pub struct Endpoints {
    pub tmdb: String,
    pub tvdb: String,
    pub policy: NetPolicy,
    pub min_interval: Duration,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            tmdb: "https://api.themoviedb.org/3".into(),
            tvdb: "https://api4.thetvdb.com/v4".into(),
            policy: NetPolicy::STRICT,
            min_interval: Duration::from_millis(120),
        }
    }
}

#[derive(Default, Clone)]
pub struct Keys {
    pub tmdb: Option<Secret>,
    pub tvdb: Option<Secret>,
    pub tvdb_pin: Option<Secret>,
}

/// Episode titles of a show, by (season, episode), and aired dates.
#[derive(Debug, Clone, Default)]
pub struct EpisodeList {
    pub titles: HashMap<(i32, i32), String>,
    /// aired date -> episode, for date-named files
    pub aired: HashMap<String, (i32, i32)>,
    /// episode -> aired date (`${airedDate}`)
    pub dates: HashMap<(i32, i32), String>,
}

pub struct Client {
    http: reqwest::Client,
    ep: Endpoints,
    keys: Keys,
    tvdb_token: Mutex<Option<Secret>>,
    last: Mutex<Option<tokio::time::Instant>>,
    cache: Mutex<HashMap<String, Json>>,
}

/// A v3 API key (32 hex characters) or a v4 read access token (a JWT),
/// as the coordinator's TMDB settings accept them.
pub fn valid_tmdb_key(k: &str) -> bool {
    let k = k.trim();
    let v3 = k.len() == 32 && k.bytes().all(|b| b.is_ascii_hexdigit());
    let v4 = k.starts_with("eyJ")
        && k.len() > 40
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    v3 || v4
}

/// TheTVDB v4 keys are UUID-like; subscriber PINs are short codes.
pub fn valid_tvdb_key(k: &str) -> bool {
    let k = k.trim();
    (16..=64).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Client {
    pub fn new(ep: Endpoints, keys: Keys) -> Result<Self, ProviderError> {
        let http = guarded_client(ep.policy, reborn_providers::http::USER_AGENT)
            .map_err(|e| ProviderError::Network(e.to_string()))?;
        Ok(Self {
            http,
            ep,
            keys,
            tvdb_token: Mutex::new(None),
            last: Mutex::new(None),
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn has_tvdb(&self) -> bool {
        self.keys.tvdb.as_ref().is_some_and(|k| !k.is_empty())
    }

    async fn pace(&self) {
        let mut last = self.last.lock().await;
        if let Some(t) = *last {
            let next = t + self.ep.min_interval;
            if next > tokio::time::Instant::now() {
                tokio::time::sleep_until(next).await;
            }
        }
        *last = Some(tokio::time::Instant::now());
    }

    async fn send(
        &self,
        provider: Provider,
        req: reqwest::RequestBuilder,
    ) -> Result<Json, ProviderError> {
        let mut attempt = 0;
        loop {
            self.pace().await;
            let r = req
                .try_clone()
                .ok_or_else(|| ProviderError::Rejected("request".into()))?
                .timeout(Duration::from_secs(30))
                .send()
                .await
                .map_err(|e| ProviderError::Network(redact(&e.without_url().to_string())))?;
            match r.status().as_u16() {
                200 => {
                    return r
                        .json()
                        .await
                        .map_err(|e| ProviderError::Network(redact(&e.without_url().to_string())));
                }
                401 | 403 => return Err(ProviderError::InvalidKey(provider)),
                404 => return Err(ProviderError::NotFound),
                429 | 500..=599 if attempt < 2 => {
                    attempt += 1;
                    let wait = r
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(2)
                        .min(10);
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                }
                s => return Err(ProviderError::Rejected(format!("HTTP {s}"))),
            }
        }
    }

    async fn tmdb(&self, path: &str, params: &[(&str, &str)]) -> Result<Json, ProviderError> {
        let key = self
            .keys
            .tmdb
            .as_ref()
            .filter(|k| !k.is_empty())
            .ok_or(ProviderError::MissingKey(Provider::Tmdb))?;
        let k = key.expose().trim();
        let v4 = k.starts_with("eyJ");
        let mut query: Vec<(&str, &str)> = params.to_vec();
        if !v4 {
            query.push(("api_key", k));
        }
        let base = format!("{}{path}", self.ep.tmdb.trim_end_matches('/'));
        // cache key without the API key
        let cache_key = format!("tmdb:{path}?{params:?}");
        if let Some(v) = self.cache.lock().await.get(&cache_key) {
            return Ok(v.clone());
        }
        let url = reqwest::Url::parse_with_params(&base, &query)
            .map_err(|_| ProviderError::Rejected("url".into()))?;
        let mut req = self.http.get(url);
        if v4 {
            req = req.bearer_auth(k);
        }
        let v = self.send(Provider::Tmdb, req).await?;
        self.cache.lock().await.insert(cache_key, v.clone());
        Ok(v)
    }

    async fn tvdb_login(&self) -> Result<Secret, ProviderError> {
        if let Some(t) = self.tvdb_token.lock().await.clone() {
            return Ok(t);
        }
        let key = self
            .keys
            .tvdb
            .as_ref()
            .filter(|k| !k.is_empty())
            .ok_or(ProviderError::MissingKey(Provider::Tvdb))?;
        let mut body = serde_json::json!({ "apikey": key.expose().trim() });
        if let Some(pin) = self.keys.tvdb_pin.as_ref().filter(|p| !p.is_empty()) {
            body["pin"] = Json::String(pin.expose().trim().to_string());
        }
        let url = format!("{}/login", self.ep.tvdb.trim_end_matches('/'));
        let v = self
            .send(Provider::Tvdb, self.http.post(url).json(&body))
            .await?;
        let token = v
            .pointer("/data/token")
            .and_then(Json::as_str)
            .filter(|t| !t.is_empty())
            .ok_or(ProviderError::InvalidKey(Provider::Tvdb))?;
        let token = Secret::new(token);
        *self.tvdb_token.lock().await = Some(token.clone());
        Ok(token)
    }

    async fn tvdb(&self, path: &str, params: &[(&str, &str)]) -> Result<Json, ProviderError> {
        let cache_key = format!("tvdb:{path}?{params:?}");
        if let Some(v) = self.cache.lock().await.get(&cache_key) {
            return Ok(v.clone());
        }
        let token = self.tvdb_login().await?;
        let base = format!("{}{path}", self.ep.tvdb.trim_end_matches('/'));
        let url = reqwest::Url::parse_with_params(&base, params)
            .map_err(|_| ProviderError::Rejected("url".into()))?;
        let v = match self
            .send(
                Provider::Tvdb,
                self.http.get(url.clone()).bearer_auth(token.expose()),
            )
            .await
        {
            Err(ProviderError::InvalidKey(_)) => {
                // expired token: log in again once
                *self.tvdb_token.lock().await = None;
                let token = self.tvdb_login().await?;
                self.send(
                    Provider::Tvdb,
                    self.http.get(url).bearer_auth(token.expose()),
                )
                .await?
            }
            other => other?,
        };
        self.cache.lock().await.insert(cache_key, v.clone());
        Ok(v)
    }

    // ------------------------------------------------------------ movies --

    fn tmdb_movie(&self, m: &Json, query: &str, year: i32, imdb: &str) -> Candidate {
        let runtime_mins = m
            .get("runtime")
            .and_then(Json::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0);
        let mut c = Candidate {
            provider: Provider::Tmdb,
            kind: MediaKind::Movie,
            id: jstr(m, "id"),
            title: jstr(m, "title"),
            original_title: jstr(m, "original_title"),
            year: year_of(&jstr(m, "release_date")),
            overview: clip(&jstr(m, "overview")),
            has_poster: !jstr(m, "poster_path").is_empty(),
            score: 0.0,
            tmdb_id: jstr(m, "id"),
            tvdb_id: String::new(),
            release_date: jstr(m, "release_date"),
            runtime_mins,
            seasons_count: 0,
        };
        let imdb_hit = !imdb.is_empty() && jstr(m, "imdb_id") == imdb;
        c.score = if imdb_hit {
            1.0
        } else {
            result_score(query, year, &c)
        };
        c
    }

    /// Fetches a movie's official runtime in minutes from TMDB (`/movie/{id}`).
    pub async fn movie_runtime(&self, tmdb_id: &str) -> Result<Option<u32>, ProviderError> {
        if tmdb_id.trim().is_empty() {
            return Ok(None);
        }
        let v = self
            .tmdb(
                &format!("/movie/{}", urlencode_path(tmdb_id)),
                &[("language", "es-ES")],
            )
            .await?;
        Ok(v.get("runtime")
            .and_then(Json::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0))
    }

    /// `TmdbMovieMetadataProvider.search`: by TMDB id, then by IMDb id,
    /// then by title (all pages), then by title without a trailing year.
    pub async fn search_movie(
        &self,
        query: &str,
        year: i32,
        imdb: &str,
        tmdb_id: &str,
    ) -> Result<Vec<Candidate>, ProviderError> {
        let lang = [("language", "es-ES")];
        let mut out: Vec<Candidate> = Vec::new();
        let mut saved: Option<ProviderError> = None;
        if !tmdb_id.is_empty() {
            match self
                .tmdb(&format!("/movie/{}", urlencode_path(tmdb_id)), &lang)
                .await
            {
                Ok(m) => {
                    let mut c = self.tmdb_movie(&m, query, year, imdb);
                    c.score = 1.0;
                    out.push(c);
                }
                Err(e @ (ProviderError::MissingKey(_) | ProviderError::InvalidKey(_))) => {
                    return Err(e);
                }
                Err(e) => saved = Some(e),
            }
        }
        let search = remove_non_search_characters(&remove_sortable_name(query));
        let imdb = if parse::is_valid_imdb_id(&search) {
            search.clone()
        } else {
            imdb.to_string()
        };
        if out.is_empty() && parse::is_valid_imdb_id(&imdb) {
            match self
                .tmdb(
                    &format!("/find/{}", urlencode_path(&imdb)),
                    &[("external_source", "imdb_id"), ("language", "es-ES")],
                )
                .await
            {
                Ok(v) => {
                    for m in v
                        .get("movie_results")
                        .and_then(Json::as_array)
                        .into_iter()
                        .flatten()
                    {
                        let mut c = self.tmdb_movie(m, query, year, &imdb);
                        c.score = 1.0;
                        out.push(c);
                    }
                }
                Err(e @ (ProviderError::MissingKey(_) | ProviderError::InvalidKey(_))) => {
                    return Err(e);
                }
                Err(e) => saved = Some(e),
            }
        }
        if out.is_empty() && !search.trim().is_empty() {
            match self
                .tmdb_search_pages("/search/movie", &search, MAX_PAGES)
                .await
            {
                Ok(list) => out.extend(list.iter().map(|m| self.tmdb_movie(m, query, year, &imdb))),
                Err(e @ (ProviderError::MissingKey(_) | ProviderError::InvalidKey(_))) => {
                    return Err(e);
                }
                Err(e) => saved = Some(e),
            }
        }
        if out.is_empty() {
            for variant in reborn_media::score::query_variants(query) {
                let vsearch = remove_non_search_characters(&remove_sortable_name(&variant));
                if vsearch.eq_ignore_ascii_case(&search) || vsearch.trim().is_empty() {
                    continue;
                }
                match self.tmdb_search_pages("/search/movie", &vsearch, 1).await {
                    Ok(list) if !list.is_empty() => {
                        out.extend(
                            list.iter()
                                .map(|m| self.tmdb_movie(m, &variant, year, &imdb)),
                        );
                        break;
                    }
                    Ok(_) => {}
                    Err(e @ (ProviderError::MissingKey(_) | ProviderError::InvalidKey(_))) => {
                        return Err(e);
                    }
                    Err(e) => saved = Some(e),
                }
            }
        }
        if out.is_empty()
            && let Some(e) = saved
            && e != ProviderError::NotFound
        {
            return Err(e);
        }
        dedup(&mut out);
        sort_candidates(&mut out);
        Ok(out)
    }

    async fn tmdb_search_pages(
        &self,
        path: &str,
        query: &str,
        max_pages: u64,
    ) -> Result<Vec<Json>, ProviderError> {
        let mut out = Vec::new();
        let mut page = 1u64;
        loop {
            let p = page.to_string();
            let v = self
                .tmdb(
                    path,
                    &[
                        ("query", query),
                        ("page", &p),
                        ("language", "es-ES"),
                        ("include_adult", "false"),
                    ],
                )
                .await?;
            out.extend(
                v.get("results")
                    .and_then(Json::as_array)
                    .cloned()
                    .unwrap_or_default(),
            );
            let total = v.get("total_pages").and_then(Json::as_u64).unwrap_or(1);
            page += 1;
            if page > total || page > max_pages {
                break;
            }
        }
        Ok(out)
    }

    // ---------------------------------------------------------- TV shows --

    /// TV show search: TheTVDB when a key is configured, TMDB otherwise.
    pub async fn search_tv(
        &self,
        query: &str,
        year: i32,
        imdb: &str,
    ) -> Result<Vec<Candidate>, ProviderError> {
        if self.has_tvdb() {
            self.search_tvdb(query, year, imdb).await
        } else {
            self.search_tmdb_tv(query, year).await
        }
    }

    fn tvdb_title(v: &Json) -> String {
        for lang in ["spa", "eng"] {
            if let Some(t) = v
                .pointer(&format!("/translations/{lang}"))
                .and_then(Json::as_str)
                && !t.trim().is_empty()
            {
                return t.to_string();
            }
        }
        jstr(v, "name")
    }

    fn tvdb_overview(v: &Json) -> String {
        for lang in ["spa", "eng"] {
            if let Some(t) = v
                .pointer(&format!("/overviews/{lang}"))
                .and_then(Json::as_str)
                && !t.trim().is_empty()
            {
                return clip(t);
            }
        }
        clip(&jstr(v, "overview"))
    }

    /// `TheTvDbMetadataProvider.search` on API v4.
    async fn search_tvdb(
        &self,
        query: &str,
        year: i32,
        imdb: &str,
    ) -> Result<Vec<Candidate>, ProviderError> {
        let mut out = Vec::new();
        let imdb = if parse::is_valid_imdb_id(query) {
            query.to_string()
        } else {
            imdb.to_string()
        };
        let results: Vec<Json> = if parse::is_valid_imdb_id(&imdb) {
            let v = self
                .tvdb(&format!("/search/remoteid/{}", urlencode_path(&imdb)), &[])
                .await?;
            v.get("data")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| r.get("series").cloned())
                .map(|s| {
                    // shape it like a search hit
                    serde_json::json!({
                        "tvdb_id": jstr(&s, "id"),
                        "name": jstr(&s, "name"),
                        "year": jstr(&s, "year"),
                        "first_air_time": jstr(&s, "firstAired"),
                        "image_url": jstr(&s, "image"),
                    })
                })
                .collect()
        } else {
            if query.trim().is_empty() {
                return Ok(out);
            }
            let v = self
                .tvdb("/search", &[("query", query), ("type", "series")])
                .await?;
            v.get("data")
                .and_then(Json::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let mut seen = std::collections::HashSet::new();
        for r in results {
            let id = jstr(&r, "tvdb_id");
            if id.is_empty() || !seen.insert(id.clone()) {
                continue;
            }
            let mut y = year_of(&jstr(&r, "year"));
            if y == 0 {
                y = year_of(&jstr(&r, "first_air_time"));
            }
            let mut title = Self::tvdb_title(&r);
            if title.is_empty() {
                // tmm fills empty names from the series record (spa, then eng)
                title = self.tvdb_series_title(&id).await.unwrap_or_default();
            }
            if y != 0 {
                title = super::cached_regex(&format!(r"\({y}\)$"))
                    .replace(&title, "")
                    .trim()
                    .to_string();
            }
            let mut c = Candidate {
                provider: Provider::Tvdb,
                kind: MediaKind::Tv,
                id: id.clone(),
                title,
                original_title: String::new(),
                year: y,
                overview: Self::tvdb_overview(&r),
                has_poster: !jstr(&r, "image_url").is_empty() || !jstr(&r, "thumbnail").is_empty(),
                score: 0.0,
                tmdb_id: String::new(),
                tvdb_id: id,
                release_date: jstr(&r, "first_air_time"),
                runtime_mins: None,
                seasons_count: 0,
            };
            c.score = if parse::is_valid_imdb_id(&imdb) {
                1.0
            } else {
                result_score(query, year, &c)
            };
            out.push(c);
        }
        sort_candidates(&mut out);
        Ok(out)
    }

    async fn tvdb_series_title(&self, id: &str) -> Result<String, ProviderError> {
        for lang in ["spa", "eng"] {
            match self
                .tvdb(
                    &format!("/series/{}/translations/{lang}", urlencode_path(id)),
                    &[],
                )
                .await
            {
                Ok(v) => {
                    let name = v
                        .pointer("/data/name")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !name.is_empty() {
                        return Ok(name);
                    }
                }
                Err(ProviderError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        let v = self
            .tvdb(&format!("/series/{}", urlencode_path(id)), &[])
            .await?;
        Ok(v.pointer("/data/name")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string())
    }

    /// A TheTVDB show by id (manual entry).
    pub async fn tvdb_by_id(&self, id: &str) -> Result<Candidate, ProviderError> {
        let v = self
            .tvdb(&format!("/series/{}", urlencode_path(id)), &[])
            .await?;
        let data = v.get("data").cloned().unwrap_or_default();
        let mut year = year_of(&jstr(&data, "year"));
        if year == 0 {
            year = year_of(&jstr(&data, "firstAired"));
        }
        let title = self
            .tvdb_series_title(id)
            .await
            .unwrap_or_else(|_| jstr(&data, "name"));
        Ok(Candidate {
            provider: Provider::Tvdb,
            kind: MediaKind::Tv,
            id: id.to_string(),
            title,
            original_title: jstr(&data, "name"),
            year,
            overview: String::new(),
            has_poster: !jstr(&data, "image").is_empty(),
            score: 1.0,
            tmdb_id: String::new(),
            tvdb_id: id.to_string(),
            release_date: jstr(&data, "firstAired"),
            runtime_mins: None,
            seasons_count: 0,
        })
    }

    async fn search_tmdb_tv(
        &self,
        query: &str,
        year: i32,
    ) -> Result<Vec<Candidate>, ProviderError> {
        let search = remove_non_search_characters(&remove_sortable_name(query));
        if search.trim().is_empty() {
            return Ok(Vec::new());
        }
        let list = self
            .tmdb_search_pages("/search/tv", &search, MAX_PAGES)
            .await?;
        let mut out: Vec<Candidate> = list
            .iter()
            .map(|s| {
                let mut c = Candidate {
                    provider: Provider::Tmdb,
                    kind: MediaKind::Tv,
                    id: jstr(s, "id"),
                    title: jstr(s, "name"),
                    original_title: jstr(s, "original_name"),
                    year: year_of(&jstr(s, "first_air_date")),
                    overview: clip(&jstr(s, "overview")),
                    has_poster: !jstr(s, "poster_path").is_empty(),
                    score: 0.0,
                    tmdb_id: jstr(s, "id"),
                    tvdb_id: String::new(),
                    release_date: jstr(s, "first_air_date"),
                    runtime_mins: None,
                    seasons_count: 0,
                };
                c.score = result_score(query, year, &c);
                c
            })
            .collect();
        dedup(&mut out);
        sort_candidates(&mut out);
        Ok(out)
    }

    /// Fills in ids the chosen show needs for the folder name (the TheTVDB
    /// id of a show found on TMDB).
    pub async fn complete_tv(&self, c: &mut Candidate) -> Result<(), ProviderError> {
        if c.provider == Provider::Tmdb && c.tvdb_id.is_empty() {
            let v = self
                .tmdb(
                    &format!("/tv/{}", urlencode_path(&c.id)),
                    &[
                        ("language", "es-ES"),
                        ("append_to_response", "external_ids"),
                    ],
                )
                .await?;
            c.tvdb_id = v
                .pointer("/external_ids/tvdb_id")
                .map(|x| match x {
                    Json::Number(n) => n.to_string(),
                    Json::String(s) => s.clone(),
                    _ => String::new(),
                })
                .unwrap_or_default();
            if c.title.is_empty() {
                c.title = jstr(&v, "name");
            }
            if let Some(n) = v.get("number_of_seasons").and_then(Json::as_u64) {
                c.seasons_count = n.min(50) as u32;
            }
        }
        Ok(())
    }

    /// Titles of every episode of `show` (Spanish, English where missing).
    pub async fn episodes(
        &self,
        show: &Candidate,
        seasons: &[i32],
    ) -> Result<EpisodeList, ProviderError> {
        let mut list = EpisodeList::default();
        match show.provider {
            Provider::Tvdb => {
                for lang in ["spa", "eng"] {
                    let mut page = 0;
                    loop {
                        let p = page.to_string();
                        let v = match self
                            .tvdb(
                                &format!(
                                    "/series/{}/episodes/default/{lang}",
                                    urlencode_path(&show.id)
                                ),
                                &[("page", &p)],
                            )
                            .await
                        {
                            Ok(v) => v,
                            Err(ProviderError::NotFound) => break,
                            Err(e) => return Err(e),
                        };
                        let eps = v
                            .pointer("/data/episodes")
                            .and_then(Json::as_array)
                            .cloned()
                            .unwrap_or_default();
                        for e in &eps {
                            let s =
                                e.get("seasonNumber").and_then(Json::as_i64).unwrap_or(-1) as i32;
                            let n = e.get("number").and_then(Json::as_i64).unwrap_or(-1) as i32;
                            let name = jstr(e, "name");
                            if s >= 0 && n >= 0 {
                                if !name.trim().is_empty() {
                                    list.titles.entry((s, n)).or_insert(name);
                                }
                                let aired = jstr(e, "aired");
                                if !aired.is_empty() {
                                    list.dates.entry((s, n)).or_insert_with(|| aired.clone());
                                    list.aired.entry(aired).or_insert((s, n));
                                }
                            }
                        }
                        let next = v
                            .pointer("/links/next")
                            .is_some_and(|n| !n.is_null() && n.as_str() != Some(""));
                        page += 1;
                        if !next || eps.is_empty() || page > 50 {
                            break;
                        }
                    }
                }
            }
            Provider::Tmdb => {
                for &s in seasons {
                    let v = match self
                        .tmdb(
                            &format!("/tv/{}/season/{s}", urlencode_path(&show.id)),
                            &[("language", "es-ES")],
                        )
                        .await
                    {
                        Ok(v) => v,
                        Err(ProviderError::NotFound) => continue,
                        Err(e) => return Err(e),
                    };
                    for e in v
                        .get("episodes")
                        .and_then(Json::as_array)
                        .into_iter()
                        .flatten()
                    {
                        let n = e.get("episode_number").and_then(Json::as_i64).unwrap_or(-1) as i32;
                        let name = jstr(e, "name");
                        if n >= 0 && !name.trim().is_empty() {
                            list.titles.insert((s, n), name);
                        }
                        let aired = jstr(e, "air_date");
                        if !aired.is_empty() && n >= 0 {
                            list.dates.insert((s, n), aired.clone());
                            list.aired.entry(aired).or_insert((s, n));
                        }
                    }
                }
            }
        }
        Ok(list)
    }
}

fn dedup(c: &mut Vec<Candidate>) {
    let mut seen = std::collections::HashSet::new();
    c.retain(|x| seen.insert((x.provider, x.kind, x.id.clone())));
}

/// Ids go into URL paths: keep them to safe characters.
fn urlencode_path(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similarity_matches_tmm() {
        assert_eq!(compare_strings("The Matrix", "the matrix"), 1.0);
        // FRANCE / FRENCH: FR RA AN NC CE vs FR RE EN NC CH -> 2*2/10
        assert!((compare_strings("France", "French") - 0.4).abs() < 1e-6);
        assert_eq!(compare_strings("", "x"), 0.0);
        assert!((calculate_score("Dune 2021", "Dune") - 1.0).abs() < 1e-6);
        assert!(
            (calculate_score("Star Wars", "Star Wars: Episode IV")
                - compare_strings("Star Wars", "Star Wars  Episode IV"))
            .abs()
                < 1e-6
        );
    }

    #[test]
    fn penalties_and_ranking() {
        assert_eq!(year_penalty(0, 1999), 0.0);
        assert_eq!(year_penalty(1999, 0), 0.11);
        assert_eq!(year_penalty(1999, 1999), 0.0);
        assert!((year_penalty(1999, 2001) - 0.012).abs() < 1e-6);
        assert_eq!(year_penalty(1900, 2020), 0.11);

        let c = |title: &str, year: i32, poster: bool| Candidate {
            provider: Provider::Tmdb,
            kind: MediaKind::Movie,
            id: title.into(),
            title: title.into(),
            original_title: String::new(),
            year,
            overview: String::new(),
            has_poster: poster,
            score: 0.0,
            tmdb_id: String::new(),
            tvdb_id: String::new(),
            release_date: String::new(),
            runtime_mins: None,
            seasons_count: 0,
        };
        let mut list = vec![
            c("Dune", 1984, true),
            c("Dune", 2021, true),
            c("Dune: Part Two", 2024, true),
        ];
        for x in &mut list {
            x.score = result_score("Dune", 2021, x);
        }
        sort_candidates(&mut list);
        assert_eq!((list[0].year, list[0].score), (2021, 1.0));
        assert_eq!(auto_pick_movie(&list), Some(0));

        // two perfect results: undecided
        let mut tie = vec![c("Dune", 2021, true), c("Dune", 2021, true)];
        for x in &mut tie {
            x.score = result_score("Dune", 0, x);
        }
        assert_eq!(auto_pick_movie(&tie), None);
        assert_eq!(auto_pick_tv(&tie), None);

        // Palantir's movie threshold is 1.0: no poster is enough to refuse
        let mut no_poster = vec![c("Dune", 2021, false)];
        no_poster[0].score = result_score("Dune", 2021, &no_poster[0]);
        assert_eq!(auto_pick_movie(&no_poster), None);
        // TV: a single result is always taken
        assert_eq!(auto_pick_tv(&no_poster), Some(0));
    }

    #[test]
    fn sortable_names() {
        assert_eq!(remove_sortable_name("Matrix, The"), "The Matrix");
        assert_eq!(remove_sortable_name("Haine, L'"), "L'Haine");
        assert_eq!(remove_sortable_name("Dune"), "Dune");
    }

    #[test]
    fn keys() {
        assert!(valid_tmdb_key("0123456789abcdef0123456789ABCDEF"));
        assert!(!valid_tmdb_key("short"));
        assert!(valid_tvdb_key("0a1b2c3d-4e5f-6789-abcd-ef0123456789"));
        assert!(!valid_tvdb_key("bad key with spaces"));
    }
}
