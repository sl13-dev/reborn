//! Read-only catalog lookups for the open Newznab API (`crate::newznab`):
//! published NZBs by TMDB id (and season/episode) or by TMDB title.

use super::{Store, StoreError};
use crate::media::Kind;
use rusqlite::types::Value;

/// What to look for. Every field narrows the result; none returns the newest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicQuery {
    pub kind: Option<Kind>,
    pub tmdb_id: Option<i64>,
    pub season: Option<i64>,
    pub episode: Option<i64>,
    /// Case-insensitive substring of the TMDB title.
    pub title: Option<String>,
    /// Newznab category ids to keep (empty = all).
    pub cats: Vec<u32>,
    pub limit: i64,
    pub offset: i64,
}

/// One published NZB with what it contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicItem {
    pub nzb_id: String,
    pub kind: Kind,
    pub tmdb_id: i64,
    pub season: Option<i64>,
    pub episode: Option<i64>,
    pub quality: Option<String>,
    pub audio: Option<String>,
    pub size: i64,
    pub published_at: i64,
    /// From the TMDB cache, when already fetched.
    pub title: Option<String>,
    pub year: Option<i64>,
    pub episode_name: Option<String>,
}

fn like_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('%');
    for ch in s.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

/// SQL predicate matching [`crate::newznab::categories`] for `cats`.
/// Returns `None` when none of the requested ids match a served category.
fn cats_sql(cats: &[u32]) -> Option<String> {
    const Q: &str = "LOWER(COALESCE(c.quality, ''))";
    const IS_UHD: &str = "(INSTR(LOWER(COALESCE(c.quality, '')), '4k') > 0 \
        OR INSTR(LOWER(COALESCE(c.quality, '')), '2160') > 0 \
        OR INSTR(LOWER(COALESCE(c.quality, '')), 'uhd') > 0)";
    const IS_SD: &str = "(INSTR(LOWER(COALESCE(c.quality, '')), 'sd') > 0 \
        OR INSTR(LOWER(COALESCE(c.quality, '')), '480') > 0 \
        OR INSTR(LOWER(COALESCE(c.quality, '')), '576') > 0)";

    let has = |id: u32| cats.contains(&id);
    let mut clauses: Vec<String> = Vec::new();
    for (kind, base) in [
        ("movie", crate::newznab::CAT_MOVIES),
        ("series", crate::newznab::CAT_TV),
    ] {
        if has(base) {
            clauses.push(format!("c.kind = '{kind}'"));
            continue;
        }
        let mut subs: Vec<String> = Vec::new();
        if has(base + 45) {
            subs.push(IS_UHD.to_string());
        }
        if has(base + 30) {
            subs.push(format!("(NOT {IS_UHD} AND {IS_SD})"));
        }
        if has(base + 40) {
            subs.push(format!("(NOT {IS_UHD} AND NOT {IS_SD} AND {Q} <> '')"));
        }
        if !subs.is_empty() {
            clauses.push(format!("(c.kind = '{kind}' AND ({}))", subs.join(" OR ")));
        }
    }
    if clauses.is_empty() {
        None
    } else {
        Some(format!("({})", clauses.join(" OR ")))
    }
}

impl Store {
    /// Published NZBs matching `q`, newest first, and how many match in all.
    /// Only usable NZBs (`complete`/`verified`) with TMDB metadata are listed.
    pub fn public_search(
        &self,
        q: &PublicQuery,
        now: i64,
    ) -> Result<(Vec<PublicItem>, i64), StoreError> {
        let mut filters: Vec<String> = vec![
            "c.tmdb_id IS NOT NULL".into(),
            "c.kind IS NOT NULL".into(),
            "c.confidence <> 'unverified'".into(),
            "COALESCE(c.match_status, 'confirmed') = 'confirmed'".into(),
        ];
        let mut args: Vec<Value> = vec![];
        if let Some(k) = q.kind {
            filters.push("c.kind = ?".into());
            args.push(Value::Text(k.as_str().into()));
        }
        if let Some(id) = q.tmdb_id {
            filters.push("c.tmdb_id = ?".into());
            args.push(Value::Integer(id));
        }
        if let Some(s) = q.season {
            filters.push("c.season = ?".into());
            args.push(Value::Integer(s));
        }
        if let Some(e) = q.episode {
            filters.push("c.episode = ?".into());
            args.push(Value::Integer(e));
        }
        if let Some(t) = q.title.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            filters.push("m.title LIKE ? ESCAPE '\\'".into());
            args.push(Value::Text(like_escape(t)));
        }
        if !q.cats.is_empty() {
            let Some(pred) = cats_sql(&q.cats) else {
                return Ok((Vec::new(), 0));
            };
            filters.push(pred);
        }
        let c = self.conn.lock().unwrap();
        let state_filter = if super::spools::omicron_available(&c, now)? {
            "n.state = 'verified'"
        } else {
            "n.state IN ('complete','verified')"
        };
        let from = format!(
            "FROM catalog_files c
             JOIN nzbs n ON n.id = c.nzb_id AND {state_filter}
             LEFT JOIN tmdb_meta m ON m.kind = c.kind AND m.tmdb_id = c.tmdb_id AND m.status = 'ok'
             WHERE {}",
            filters.join(" AND ")
        );
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(DISTINCT c.nzb_id) {from}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )?;
        let mut page = args.clone();
        page.push(Value::Integer(q.limit.clamp(0, 1000)));
        page.push(Value::Integer(q.offset.max(0)));
        let mut st = c.prepare(&format!(
            "WITH matched AS (
                 SELECT c.id, c.nzb_id, c.original_name, c.publish_name, c.size,
                        c.published_at, c.kind, c.tmdb_id, c.season, c.episode,
                        c.quality, c.audio, m.title, m.year
                 {from}
             ),
             page AS (
                 SELECT nzb_id,
                        MAX(published_at) AS published_at,
                        CASE
                            WHEN COUNT(season) = COUNT(*) AND COUNT(DISTINCT season) = 1
                            THEN MIN(season)
                            ELSE NULL
                        END AS season,
                        CASE
                            WHEN COUNT(season) = COUNT(*) AND COUNT(DISTINCT season) = 1
                             AND COUNT(episode) = COUNT(*) AND COUNT(DISTINCT episode) = 1
                            THEN MIN(episode)
                            ELSE NULL
                        END AS episode
                 FROM matched
                 GROUP BY nzb_id
                 ORDER BY MAX(published_at) DESC, nzb_id
                 LIMIT ? OFFSET ?
             ),
             rep AS (
                 SELECT m.nzb_id, m.kind, m.tmdb_id, m.quality, m.audio, m.title, m.year,
                        ROW_NUMBER() OVER (
                            PARTITION BY m.nzb_id
                            ORDER BY m.published_at DESC,
                                     CASE WHEN COALESCE(m.quality, '') <> '' THEN 0 ELSE 1 END,
                                     CASE WHEN COALESCE(m.audio, '') <> '' THEN 0 ELSE 1 END,
                                     m.size DESC,
                                     m.id ASC
                        ) AS rn
                 FROM matched m
                 JOIN page p ON p.nzb_id = m.nzb_id
             ),
             dedup_size AS (
                 SELECT nzb_id, SUM(size) AS total_size
                 FROM (
                     SELECT DISTINCT m.nzb_id, m.original_name, m.publish_name, m.size
                     FROM matched m
                     JOIN page p ON p.nzb_id = m.nzb_id
                 )
                 GROUP BY nzb_id
             )
             SELECT p.nzb_id, r.kind, r.tmdb_id, p.season, p.episode, r.quality, r.audio,
                    s.total_size, p.published_at, r.title, r.year, e.name
             FROM page p
             JOIN rep r ON r.nzb_id = p.nzb_id AND r.rn = 1
             JOIN dedup_size s ON s.nzb_id = p.nzb_id
             LEFT JOIN tmdb_episode e ON r.kind = 'series' AND e.tmdb_id = r.tmdb_id
                  AND e.season = p.season AND e.episode = p.episode AND e.status = 'ok'
             ORDER BY p.published_at DESC, p.nzb_id"
        ))?;
        let items = st
            .query_map(rusqlite::params_from_iter(page.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    PublicItem {
                        nzb_id: String::new(),
                        kind: Kind::Movie,
                        tmdb_id: r.get(2)?,
                        season: r.get(3)?,
                        episode: r.get(4)?,
                        quality: r.get(5)?,
                        audio: r.get(6)?,
                        size: r.get(7)?,
                        published_at: r.get(8)?,
                        title: r.get(9)?,
                        year: r.get(10)?,
                        episode_name: r.get(11)?,
                    },
                ))
            })?
            .filter_map(|row| {
                let (id, kind, item) = match row {
                    Ok(x) => x,
                    Err(e) => return Some(Err(e)),
                };
                let kind = Kind::parse(&kind)?;
                Some(Ok(PublicItem {
                    nzb_id: id,
                    kind,
                    ..item
                }))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, total))
    }
}
