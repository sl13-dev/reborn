//! Newznab API client.
//!
//! Requests: `GET {api_url}?t=caps|search&apikey=…&q=…&o=xml`; NZB via the
//! item's `<link>`/`<enclosure>` (contains the API key ⇒ treated as secret
//! and never logged). Responses are RSS 2.0 with `newznab:attr` elements, or
//! `<error code="…" description="…"/>`.

use futures::future::join_all;
use quick_xml::Reader;
use quick_xml::events::Event;
use reborn_core::Secret;
use reborn_providers::net_guard::{NetPolicy, check_url, guarded_client};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexerConfig {
    pub name: String,
    /// Base API URL, e.g. `https://indexer.example/api`.
    pub api_url: String,
    #[serde(skip_serializing)]
    pub api_key: Secret,
    /// Lower = queried/preferred first.
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_rpm")]
    pub max_requests_per_minute: u32,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_rpm() -> u32 {
    10
}
fn default_timeout() -> u64 {
    20
}
fn yes() -> bool {
    true
}

#[derive(Debug, thiserror::Error)]
pub enum IndexerError {
    #[error("indexer '{0}' rejected the API key")]
    Auth(String),
    #[error("indexer '{0}' request limit reached")]
    RateLimited(String),
    #[error("indexer '{name}' error {code}: {msg}")]
    Api {
        name: String,
        code: String,
        msg: String,
    },
    #[error("indexer '{0}': network error: {1}")]
    Network(String, String),
    #[error("indexer '{0}': invalid response: {1}")]
    Invalid(String, String),
    #[error("indexer '{0}' blocked by network policy: {1}")]
    Blocked(String, String),
}

/// One search result. `nzb_url` embeds the API key: never log or expose it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub indexer: String,
    pub title: String,
    pub guid: String,
    pub size: Option<u64>,
    pub category: Option<String>,
    pub pub_date: Option<String>,
    pub nzb_url: Option<String>,
}

pub struct NewznabClient {
    pub cfg: IndexerConfig,
    http: reqwest::Client,
    policy: NetPolicy,
    sent: Mutex<VecDeque<Instant>>,
    /// Counters for statistics.
    pub queries: std::sync::atomic::AtomicU64,
}

impl NewznabClient {
    pub fn new(cfg: IndexerConfig, policy: NetPolicy) -> Result<Self, IndexerError> {
        let u = url::Url::parse(&cfg.api_url)
            .map_err(|_| IndexerError::Invalid(cfg.name.clone(), "bad URL".into()))?;
        check_url(&u, policy)
            .map_err(|e| IndexerError::Blocked(cfg.name.clone(), e.to_string()))?;
        let http = guarded_client(policy, reborn_providers::http::USER_AGENT)
            .map_err(|e| IndexerError::Network(cfg.name.clone(), e.to_string()))?;
        Ok(Self {
            cfg,
            http,
            policy,
            sent: Mutex::new(VecDeque::new()),
            queries: Default::default(),
        })
    }

    /// Enforces the configured requests-per-minute locally.
    fn take_slot(&self) -> Result<(), IndexerError> {
        let mut q = self.sent.lock().unwrap();
        let now = Instant::now();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            q.pop_front();
        }
        if q.len() as u32 >= self.cfg.max_requests_per_minute.max(1) {
            return Err(IndexerError::RateLimited(self.cfg.name.clone()));
        }
        q.push_back(now);
        Ok(())
    }

    async fn get(&self, url: url::Url) -> Result<Vec<u8>, IndexerError> {
        let name = self.cfg.name.clone();
        check_url(&url, self.policy)
            .map_err(|e| IndexerError::Blocked(name.clone(), e.to_string()))?;
        self.take_slot()?;
        self.queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let fut = self.http.get(url).send();
        let resp = tokio::time::timeout(Duration::from_secs(self.cfg.timeout_secs.max(1)), fut)
            .await
            .map_err(|_| IndexerError::Network(name.clone(), "timeout".into()))?
            .map_err(|e| {
                IndexerError::Network(
                    name.clone(),
                    reborn_core::redact(&e.without_url().to_string()),
                )
            })?;
        match resp.status().as_u16() {
            401 | 403 => return Err(IndexerError::Auth(name)),
            429 => return Err(IndexerError::RateLimited(name)),
            s if s >= 400 => return Err(IndexerError::Network(name, format!("HTTP {s}"))),
            _ => {}
        }
        if resp
            .content_length()
            .is_some_and(|l| l as usize > MAX_RESPONSE_BYTES)
        {
            return Err(IndexerError::Invalid(name, "response too large".into()));
        }
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        use futures::StreamExt;
        while let Some(chunk) = stream.next().await {
            let c = chunk
                .map_err(|e| IndexerError::Network(name.clone(), e.without_url().to_string()))?;
            if body.len() + c.len() > MAX_RESPONSE_BYTES {
                return Err(IndexerError::Invalid(name, "response too large".into()));
            }
            body.extend_from_slice(&c);
        }
        Ok(body)
    }

    fn api(&self, t: &str, extra: &[(&str, &str)]) -> Result<url::Url, IndexerError> {
        let mut u = url::Url::parse(&self.cfg.api_url)
            .map_err(|_| IndexerError::Invalid(self.cfg.name.clone(), "bad URL".into()))?;
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("t", t)
                .append_pair("apikey", self.cfg.api_key.expose())
                .append_pair("o", "xml");
            for (k, v) in extra {
                q.append_pair(k, v);
            }
        }
        Ok(u)
    }

    /// Validates the API key / reachability.
    pub async fn caps(&self) -> Result<(), IndexerError> {
        let body = self.get(self.api("caps", &[])?).await?;
        check_error(&self.cfg.name, &body)?;
        Ok(())
    }

    pub async fn search(&self, query: &str) -> Result<Vec<Candidate>, IndexerError> {
        let q: String = query
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let body = self
            .get(self.api("search", &[("q", &q), ("limit", "100")])?)
            .await?;
        check_error(&self.cfg.name, &body)?;
        parse_items(&self.cfg.name, &body)
    }

    /// Downloads and validates a candidate's NZB (structure only).
    pub async fn fetch_nzb(&self, c: &Candidate) -> Result<reborn_nzb::Nzb, IndexerError> {
        let raw = c
            .nzb_url
            .as_deref()
            .ok_or_else(|| IndexerError::Invalid(self.cfg.name.clone(), "no NZB link".into()))?;
        let u = url::Url::parse(raw)
            .map_err(|_| IndexerError::Invalid(self.cfg.name.clone(), "bad NZB link".into()))?;
        let body = self.get(u).await?;
        check_error(&self.cfg.name, &body)?;
        reborn_nzb::Nzb::parse(&body)
            .map_err(|e| IndexerError::Invalid(self.cfg.name.clone(), e.to_string()))
    }
}

fn attr_of(e: &quick_xml::events::BytesStart<'_>, key: &str) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| a.key.local_name().as_ref() == key)
        .and_then(|a| {
            a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned())
        })
}

/// Newznab error document: `<error code="100" description="…"/>`.
fn check_error(name: &str, body: &[u8]) -> Result<(), IndexerError> {
    let mut r = Reader::from_reader(body);
    let mut buf = Vec::new();
    loop {
        match r.read_event_into(&mut buf) {
            Ok(Event::DocType(d)) => {
                // Allow standard external NZB 1.1 DOCTYPE declarations while
                // still blocking internal subsets and custom ENTITY definitions.
                let raw = d.xml10_content();
                if raw.contains('[') || raw.to_ascii_uppercase().contains("ENTITY") {
                    return Err(IndexerError::Invalid(name.into(), "DTD not allowed".into()));
                }
            }
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                if e.local_name().as_ref() == "error" {
                    let code = attr_of(&e, "code").unwrap_or_default();
                    let msg = reborn_core::redact(&attr_of(&e, "description").unwrap_or_default());
                    return Err(match code.as_str() {
                        "100" | "101" | "102" => IndexerError::Auth(name.into()),
                        "429" | "500" | "501" if msg.to_lowercase().contains("limit") => {
                            IndexerError::RateLimited(name.into())
                        }
                        _ => IndexerError::Api {
                            name: name.into(),
                            code,
                            msg,
                        },
                    });
                }
                return Ok(()); // first element is not <error>
            }
            Ok(Event::Eof) => return Ok(()),
            Err(e) => return Err(IndexerError::Invalid(name.into(), e.to_string())),
            _ => {}
        }
        buf.clear();
    }
}

fn parse_items(name: &str, body: &[u8]) -> Result<Vec<Candidate>, IndexerError> {
    let mut r = Reader::from_reader(body);
    r.config_mut().expand_empty_elements = false;
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut cur: Option<Candidate> = None;
    let mut field = String::new();
    let mut text = String::new();
    loop {
        let ev = r
            .read_event_into(&mut buf)
            .map_err(|e| IndexerError::Invalid(name.into(), e.to_string()))?;
        match ev {
            Event::DocType(_) => {
                return Err(IndexerError::Invalid(name.into(), "DTD not allowed".into()));
            }
            Event::Start(e) => {
                let n = e.local_name().as_ref().to_string();
                if n == "item" {
                    cur = Some(Candidate {
                        indexer: name.into(),
                        title: String::new(),
                        guid: String::new(),
                        size: None,
                        category: None,
                        pub_date: None,
                        nzb_url: None,
                    });
                } else if cur.is_some() {
                    field = n;
                    text.clear();
                }
            }
            Event::Empty(e) => {
                if let Some(c) = cur.as_mut() {
                    match e.local_name().as_ref() {
                        "enclosure" => {
                            if c.nzb_url.is_none() {
                                c.nzb_url = attr_of(&e, "url");
                            }
                            if c.size.is_none() {
                                c.size = attr_of(&e, "length").and_then(|v| v.parse().ok());
                            }
                        }
                        "attr" => {
                            let (k, v) = (
                                attr_of(&e, "name").unwrap_or_default(),
                                attr_of(&e, "value").unwrap_or_default(),
                            );
                            match k.as_str() {
                                "size" => c.size = v.parse().ok().or(c.size),
                                "category" if c.category.is_none() => c.category = Some(v),
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
            Event::Text(t) => {
                if cur.is_some() && text.len() < 4096 {
                    text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(g) => {
                let s = match g.xml10_content().as_ref() {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => "",
                };
                text.push_str(s);
            }
            Event::CData(c) => text.push_str(&c.into_inner()),
            Event::End(e) => {
                let n = e.local_name().as_ref().to_string();
                if n == "item" {
                    if let Some(c) = cur.take()
                        && out.len() < 1000
                    {
                        out.push(c);
                    }
                } else if let Some(c) = cur.as_mut()
                    && n == field
                {
                    let v = text.trim().to_string();
                    match n.as_str() {
                        "title" => c.title = v,
                        "guid" => c.guid = v,
                        "link" if c.nzb_url.is_none() => c.nzb_url = Some(v),
                        "pubDate" => c.pub_date = Some(v),
                        _ => {}
                    }
                    field.clear();
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

/// Queries every enabled indexer (by priority) concurrently. Errors are
/// returned per indexer and never abort the whole search.
pub async fn search_all(
    clients: &[NewznabClient],
    query: &str,
) -> (Vec<Candidate>, Vec<IndexerError>) {
    let mut sorted: Vec<&NewznabClient> = clients.iter().filter(|c| c.cfg.enabled).collect();
    sorted.sort_by_key(|c| c.cfg.priority);
    let results = join_all(sorted.iter().map(|c| c.search(query))).await;
    let mut cands = vec![];
    let mut errs = vec![];
    for r in results {
        match r {
            Ok(v) => cands.extend(v),
            Err(e) => errs.push(e),
        }
    }
    (cands, errs)
}
