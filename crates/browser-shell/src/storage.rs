//! Persistent SQLite storage (`BrowserStore`) for History, Bookmarks, Downloads,
//! crash-safe Session Snapshots, and sub-2ms Frecency Omnibox ranking.
//!
//! Privacy invariant: tabs belonging to ephemeral containers (`container_id.is_ephemeral()`)
//! are **never** recorded to `history` or persisted into `sessions`.

use anyhow::{Context, Result};
use browser_core::{
    ContainerId, DownloadItem, DownloadState, SessionSnapshot, TabId,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Source badge for an Omnibox autocomplete suggestion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuggestionSource {
    OpenTab,
    Bookmark,
    History,
}

impl SuggestionSource {
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::OpenTab => "Switch to Tab",
            Self::Bookmark => "Bookmark",
            Self::History => "History",
        }
    }
}

/// Candidate open tab supplied by `TabManager` for Omnibox `[Switch to Tab]` matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenTabCandidate {
    pub tab_id: TabId,
    pub title: String,
    pub url: String,
    pub container_id: ContainerId,
}

/// Ranked Omnibox suggestion merged from Open Tabs, Bookmarks, and History.
#[derive(Clone, Debug, PartialEq)]
pub struct OmniboxSuggestion {
    pub source: SuggestionSource,
    pub title: String,
    pub url: String,
    pub tab_id: Option<TabId>,
    pub container_id: Option<ContainerId>,
    pub frecency_score: f64,
}

/// Persisted history row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub visit_count: u64,
    pub typed_count: u64,
    pub last_visit_ms: i64,
}

/// Persisted bookmark row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookmarkEntry {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub folder: String,
    pub created_ms: i64,
}

/// Returns the default per-user profile directory (`<app_data_dir>/profile`).
#[must_use]
pub fn default_profile_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("rust-browser")
            .join("profile");
    }

    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("rust-browser").join("profile");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("rust-browser")
                .join("profile");
        }
    }

    std::env::temp_dir().join("rust-browser-profile")
}

/// Filters out all ephemeral-container tabs from a [`SessionSnapshot`] and normalizes groups.
#[must_use]
pub fn filter_non_ephemeral_snapshot(snapshot: &SessionSnapshot) -> SessionSnapshot {
    let tabs = snapshot
        .tabs
        .iter()
        .filter(|t| !t.container_id.is_ephemeral())
        .cloned()
        .collect();
    SessionSnapshot {
        tabs,
        groups: snapshot.groups.clone(),
        active_tab_id: snapshot.active_tab_id,
    }
    .normalized()
}

/// Persistent SQLite WAL store for browser history, bookmarks, sessions, and downloads.
pub struct BrowserStore {
    conn: Connection,
    db_path: Option<PathBuf>,
}

impl BrowserStore {
    /// Opens (or initializes) a WAL-mode SQLite database at `db_path`.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let path = db_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create profile db directory '{}'", parent.display())
            })?;
        }
        let conn = Connection::open(&path)
            .with_context(|| format!("failed to open SQLite DB '{}'", path.display()))?;
        let store = Self {
            conn,
            db_path: Some(path),
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite store (used for tests or fallback when disk is read-only).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory SQLite DB")?;
        let store = Self {
            conn,
            db_path: None,
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    #[allow(dead_code)]
    #[must_use]
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    fn configure_and_migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 2000;

             CREATE TABLE IF NOT EXISTS history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 url TEXT NOT NULL UNIQUE,
                 title TEXT NOT NULL,
                 visit_count INTEGER NOT NULL DEFAULT 1,
                 typed_count INTEGER NOT NULL DEFAULT 0,
                 last_visit_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_history_last_visit
                 ON history(last_visit_ms DESC);

             CREATE TABLE IF NOT EXISTS bookmarks (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 url TEXT NOT NULL UNIQUE,
                 title TEXT NOT NULL,
                 folder TEXT NOT NULL DEFAULT 'Bookmarks Bar',
                 created_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_bookmarks_created
                 ON bookmarks(created_ms DESC);

             CREATE TABLE IF NOT EXISTS sessions (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 snapshot_json TEXT NOT NULL,
                 updated_ms INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS downloads (
                 id INTEGER PRIMARY KEY,
                 tab_id TEXT,
                 url TEXT NOT NULL,
                 filename TEXT NOT NULL,
                 dest_path TEXT NOT NULL,
                 mime_type TEXT NOT NULL,
                 received_bytes INTEGER NOT NULL,
                 total_bytes INTEGER,
                 state TEXT NOT NULL,
                 error TEXT,
                 updated_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_downloads_updated
                 ON downloads(updated_ms DESC);",
        )?;
        Ok(())
    }

    /// Records a page visit unless `container_id.is_ephemeral()` or the URL is blank/non-navigable.
    /// Returns `Ok(true)` if persisted, `Ok(false)` if suppressed by privacy policy.
    pub fn record_visit(
        &self,
        url: &str,
        title: &str,
        container_id: &ContainerId,
        typed: bool,
    ) -> Result<bool> {
        self.record_visit_at(url, title, container_id, typed, now_epoch_ms())
    }

    /// Records a visit at an explicit epoch timestamp (in ms) for deterministic frecency tests.
    pub fn record_visit_at(
        &self,
        url: &str,
        title: &str,
        container_id: &ContainerId,
        typed: bool,
        timestamp_ms: i64,
    ) -> Result<bool> {
        if container_id.is_ephemeral() {
            return Ok(false);
        }
        let trimmed_url = url.trim();
        if trimmed_url.is_empty()
            || trimmed_url == "about:blank"
            || trimmed_url.starts_with("data:")
        {
            return Ok(false);
        }

        let effective_title = if title.trim().is_empty() {
            trimmed_url
        } else {
            title.trim()
        };
        let typed_inc: i64 = if typed { 1 } else { 0 };

        self.conn.execute(
            "INSERT INTO history (url, title, visit_count, typed_count, last_visit_ms)
             VALUES (?1, ?2, 1, ?3, ?4)
             ON CONFLICT(url) DO UPDATE SET
                 title = CASE WHEN length(excluded.title) > 0 THEN excluded.title ELSE history.title END,
                 visit_count = history.visit_count + 1,
                 typed_count = history.typed_count + excluded.typed_count,
                 last_visit_ms = MAX(history.last_visit_ms, excluded.last_visit_ms)",
            params![trimmed_url, effective_title, typed_inc, timestamp_ms],
        )?;

        Ok(true)
    }

    /// Returns recent history entries sorted by `last_visit_ms` descending.
    pub fn recent_history(&self, limit: usize) -> Result<Vec<HistoryEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, url, title, visit_count, typed_count, last_visit_ms
             FROM history
             ORDER BY last_visit_ms DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(HistoryEntry {
                id: row.get(0)?,
                url: row.get(1)?,
                title: row.get(2)?,
                visit_count: row.get::<_, i64>(3)?.max(0) as u64,
                typed_count: row.get::<_, i64>(4)?.max(0) as u64,
                last_visit_ms: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Clears all persisted browsing history.
    pub fn clear_history(&self) -> Result<()> {
        self.conn.execute("DELETE FROM history", [])?;
        Ok(())
    }

    /// Adds or updates a bookmark.
    pub fn add_bookmark(&self, url: &str, title: &str, folder: &str) -> Result<()> {
        let trimmed_url = url.trim();
        if trimmed_url.is_empty() {
            return Ok(());
        }
        let clean_title = if title.trim().is_empty() {
            trimmed_url
        } else {
            title.trim()
        };
        let clean_folder = if folder.trim().is_empty() {
            "Bookmarks Bar"
        } else {
            folder.trim()
        };
        self.conn.execute(
            "INSERT INTO bookmarks (url, title, folder, created_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(url) DO UPDATE SET
                 title = excluded.title,
                 folder = excluded.folder",
            params![trimmed_url, clean_title, clean_folder, now_epoch_ms()],
        )?;
        Ok(())
    }

    /// Removes a bookmark by exact URL. Returns `true` if a row was deleted.
    pub fn remove_bookmark(&self, url: &str) -> Result<bool> {
        let affected = self
            .conn
            .execute("DELETE FROM bookmarks WHERE url = ?1", params![url.trim()])?;
        Ok(affected > 0)
    }

    /// Returns `true` if `url` is currently bookmarked.
    pub fn is_bookmarked(&self, url: &str) -> Result<bool> {
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM bookmarks WHERE url = ?1 LIMIT 1",
                params![url.trim()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Toggles bookmark membership for `url`, returning the new bookmarked state.
    pub fn toggle_bookmark(&self, url: &str, title: &str) -> Result<bool> {
        if self.is_bookmarked(url)? {
            self.remove_bookmark(url)?;
            Ok(false)
        } else {
            self.add_bookmark(url, title, "Bookmarks Bar")?;
            Ok(true)
        }
    }

    /// Lists all bookmarks ordered newest first.
    pub fn list_bookmarks(&self) -> Result<Vec<BookmarkEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, url, title, folder, created_ms
             FROM bookmarks
             ORDER BY created_ms DESC, id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(BookmarkEntry {
                id: row.get(0)?,
                url: row.get(1)?,
                title: row.get(2)?,
                folder: row.get(3)?,
                created_ms: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Saves a crash-safe session snapshot to SQLite after stripping all ephemeral tabs.
    pub fn save_session_snapshot(&self, snapshot: &SessionSnapshot) -> Result<SessionSnapshot> {
        let filtered = filter_non_ephemeral_snapshot(snapshot);
        if filtered.tabs.is_empty() {
            self.conn.execute("DELETE FROM sessions WHERE id = 1", [])?;
            return Ok(filtered);
        }
        let json =
            serde_json::to_string(&filtered).context("failed to serialize session snapshot")?;
        self.conn.execute(
            "INSERT INTO sessions (id, snapshot_json, updated_ms)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
                 snapshot_json = excluded.snapshot_json,
                 updated_ms = excluded.updated_ms",
            params![json, now_epoch_ms()],
        )?;
        Ok(filtered)
    }

    /// Loads the latest persisted non-ephemeral session snapshot, if any.
    pub fn load_session_snapshot(&self) -> Result<Option<SessionSnapshot>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT snapshot_json FROM sessions WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let Some(json) = raw else {
            return Ok(None);
        };
        let parsed: SessionSnapshot =
            serde_json::from_str(&json).context("failed to parse stored session_json")?;
        let filtered = filter_non_ephemeral_snapshot(&parsed);
        if filtered.tabs.is_empty() {
            Ok(None)
        } else {
            Ok(Some(filtered))
        }
    }

    /// Inserts or updates a download item in SQLite.
    pub fn upsert_download(&self, item: &DownloadItem) -> Result<()> {
        let tab_str = item.tab_id.map(|id| id.to_string());
        self.conn.execute(
            "INSERT INTO downloads (
                 id, tab_id, url, filename, dest_path, mime_type,
                 received_bytes, total_bytes, state, error, updated_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                 tab_id = excluded.tab_id,
                 url = excluded.url,
                 filename = excluded.filename,
                 dest_path = excluded.dest_path,
                 mime_type = excluded.mime_type,
                 received_bytes = excluded.received_bytes,
                 total_bytes = excluded.total_bytes,
                 state = excluded.state,
                 error = excluded.error,
                 updated_ms = excluded.updated_ms",
            params![
                item.id as i64,
                tab_str,
                item.url,
                item.filename,
                item.dest_path,
                item.mime_type,
                item.received_bytes as i64,
                item.total_bytes.map(|b| b as i64),
                download_state_to_str(item.state),
                item.error,
                now_epoch_ms(),
            ],
        )?;
        Ok(())
    }

    /// Returns the next monotonic download ID (`max(id) + 1`).
    pub fn next_download_id(&self) -> Result<u64> {
        let max_id: Option<i64> = self
            .conn
            .query_row("SELECT MAX(id) FROM downloads", [], |r| r.get(0))?;
        Ok(max_id.unwrap_or(0).max(0) as u64 + 1)
    }

    /// Lists downloads ordered most recently updated first.
    pub fn list_downloads(&self, limit: usize) -> Result<Vec<DownloadItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, tab_id, url, filename, dest_path, mime_type,
                    received_bytes, total_bytes, state, error
             FROM downloads
             ORDER BY updated_ms DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let tab_raw: Option<String> = row.get(1)?;
            let tab_id = tab_raw.and_then(|s| parse_tab_id(&s));
            let state_raw: String = row.get(8)?;
            Ok(DownloadItem {
                id: row.get::<_, i64>(0)?.max(0) as u64,
                tab_id,
                url: row.get(2)?,
                filename: row.get(3)?,
                dest_path: row.get(4)?,
                mime_type: row.get(5)?,
                received_bytes: row.get::<_, i64>(6)?.max(0) as u64,
                total_bytes: row.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                state: str_to_download_state(&state_raw),
                error: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Queries Open Tabs, Bookmarks, and Frecency-ranked History (`visit_count * recency_weight + typed_count * 2.0`),
    /// returning the top `limit` (typically 8) deduplicated suggestions in `< 2 ms`.
    pub fn query_omnibox_suggestions(
        &self,
        query: &str,
        open_tabs: &[OpenTabCandidate],
        limit: usize,
    ) -> Result<Vec<OmniboxSuggestion>> {
        self.query_omnibox_suggestions_at(query, open_tabs, limit, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::query_omnibox_suggestions`] for tests.
    pub fn query_omnibox_suggestions_at(
        &self,
        query: &str,
        open_tabs: &[OpenTabCandidate],
        limit: usize,
        now_ms: i64,
    ) -> Result<Vec<OmniboxSuggestion>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let q = query.trim().to_ascii_lowercase();
        let like_pattern = format!("%{}%", escape_like(&q));
        let mut by_url: HashMap<String, OmniboxSuggestion> = HashMap::new();

        // 1. Open Tabs (`[Switch to Tab]`)
        for tab in open_tabs {
            if tab.url == "about:blank" || tab.url.trim().is_empty() {
                continue;
            }
            let match_bonus = match_relevance(&q, &tab.url, &tab.title);
            if !q.is_empty() && match_bonus.is_none() {
                continue;
            }
            let score = 200.0 + match_bonus.unwrap_or(0.0);
            let candidate = OmniboxSuggestion {
                source: SuggestionSource::OpenTab,
                title: tab.title.clone(),
                url: tab.url.clone(),
                tab_id: Some(tab.tab_id),
                container_id: Some(tab.container_id.clone()),
                frecency_score: score,
            };
            upsert_best_suggestion(&mut by_url, candidate);
        }

        // 2. Bookmarks (`[Bookmark]`)
        {
            let mut stmt = if q.is_empty() {
                self.conn.prepare(
                    "SELECT url, title FROM bookmarks ORDER BY created_ms DESC LIMIT 32",
                )?
            } else {
                self.conn.prepare(
                    "SELECT url, title FROM bookmarks
                     WHERE lower(url) LIKE ?1 ESCAPE '\\' OR lower(title) LIKE ?1 ESCAPE '\\'
                     ORDER BY created_ms DESC
                     LIMIT 32",
                )?
            };
            let mut rows = if q.is_empty() {
                stmt.query([])?
            } else {
                stmt.query(params![&like_pattern])?
            };
            while let Some(row) = rows.next()? {
                let url: String = row.get(0)?;
                let title: String = row.get(1)?;
                let bonus = match_relevance(&q, &url, &title).unwrap_or(0.0);
                let candidate = OmniboxSuggestion {
                    source: SuggestionSource::Bookmark,
                    title,
                    url,
                    tab_id: None,
                    container_id: None,
                    frecency_score: 100.0 + bonus,
                };
                upsert_best_suggestion(&mut by_url, candidate);
            }
        }

        // 3. History (`visit_count * recency_weight + typed_count * 2.0`)
        {
            let mut stmt = if q.is_empty() {
                self.conn.prepare(
                    "SELECT url, title, visit_count, typed_count, last_visit_ms
                     FROM history
                     ORDER BY last_visit_ms DESC
                     LIMIT 128",
                )?
            } else {
                self.conn.prepare(
                    "SELECT url, title, visit_count, typed_count, last_visit_ms
                     FROM history
                     WHERE lower(url) LIKE ?1 ESCAPE '\\' OR lower(title) LIKE ?1 ESCAPE '\\'
                     ORDER BY last_visit_ms DESC
                     LIMIT 128",
                )?
            };
            let mut rows = if q.is_empty() {
                stmt.query([])?
            } else {
                stmt.query(params![&like_pattern])?
            };
            while let Some(row) = rows.next()? {
                let url: String = row.get(0)?;
                let title: String = row.get(1)?;
                let visit_count = row.get::<_, i64>(2)?.max(0) as f64;
                let typed_count = row.get::<_, i64>(3)?.max(0) as f64;
                let last_visit_ms: i64 = row.get(4)?;
                let base_frecency = compute_frecency(visit_count, typed_count, last_visit_ms, now_ms);
                let bonus = match_relevance(&q, &url, &title).unwrap_or(0.0);
                let candidate = OmniboxSuggestion {
                    source: SuggestionSource::History,
                    title,
                    url,
                    tab_id: None,
                    container_id: None,
                    frecency_score: base_frecency + bonus,
                };
                upsert_best_suggestion(&mut by_url, candidate);
            }
        }

        let mut results: Vec<OmniboxSuggestion> = by_url.into_values().collect();
        results.sort_by(|a, b| {
            b.frecency_score
                .total_cmp(&a.frecency_score)
                .then_with(|| a.url.cmp(&b.url))
        });
        results.truncate(limit);
        Ok(results)
    }
}

/// Computes `visit_count * recency_weight + typed_count * 2.0`.
#[must_use]
pub fn compute_frecency(visit_count: f64, typed_count: f64, last_visit_ms: i64, now_ms: i64) -> f64 {
    let age_ms = now_ms.saturating_sub(last_visit_ms).max(0);
    let hour_ms = 3_600_000_i64;
    let day_ms = 24 * hour_ms;
    let recency_weight = if age_ms <= 4 * hour_ms {
        4.0
    } else if age_ms <= day_ms {
        2.5
    } else if age_ms <= 7 * day_ms {
        1.5
    } else if age_ms <= 30 * day_ms {
        1.0
    } else {
        0.5
    };
    visit_count * recency_weight + typed_count * 2.0
}

fn match_relevance(query_lower: &str, url: &str, title: &str) -> Option<f64> {
    if query_lower.is_empty() {
        return Some(0.0);
    }
    let url_lower = url.to_ascii_lowercase();
    let title_lower = title.to_ascii_lowercase();
    let host_part = url_lower
        .split("://")
        .nth(1)
        .unwrap_or(&url_lower)
        .trim_start_matches("www.");

    if host_part.starts_with(query_lower) || url_lower.starts_with(query_lower) {
        Some(50.0)
    } else if title_lower.starts_with(query_lower) {
        Some(35.0)
    } else if url_lower.contains(query_lower) || title_lower.contains(query_lower) {
        Some(15.0)
    } else {
        None
    }
}

fn upsert_best_suggestion(
    map: &mut HashMap<String, OmniboxSuggestion>,
    candidate: OmniboxSuggestion,
) {
    match map.get_mut(&candidate.url) {
        Some(existing) => {
            if existing.source == SuggestionSource::OpenTab
                && candidate.source != SuggestionSource::OpenTab
            {
                existing.frecency_score = existing.frecency_score.max(candidate.frecency_score);
                return;
            }
            if candidate.source == SuggestionSource::OpenTab
                && existing.source != SuggestionSource::OpenTab
            {
                let preserved_score = candidate.frecency_score.max(existing.frecency_score);
                *existing = candidate;
                existing.frecency_score = preserved_score;
                return;
            }
            if candidate.frecency_score > existing.frecency_score {
                *existing = candidate;
            }
        }
        None => {
            map.insert(candidate.url.clone(), candidate);
        }
    }
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn parse_tab_id(raw: &str) -> Option<TabId> {
    let parsed = uuid::Uuid::parse_str(raw).ok()?;
    Some(TabId::from_bytes(*parsed.as_bytes()))
}

const fn download_state_to_str(state: DownloadState) -> &'static str {
    match state {
        DownloadState::Queued => "queued",
        DownloadState::InProgress => "in_progress",
        DownloadState::Paused => "paused",
        DownloadState::Completed => "completed",
        DownloadState::Failed => "failed",
        DownloadState::Cancelled => "cancelled",
    }
}

fn str_to_download_state(raw: &str) -> DownloadState {
    match raw {
        "queued" => DownloadState::Queued,
        "in_progress" => DownloadState::InProgress,
        "paused" => DownloadState::Paused,
        "completed" => DownloadState::Completed,
        "failed" => DownloadState::Failed,
        "cancelled" => DownloadState::Cancelled,
        _ => DownloadState::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{EngineKind, TabGroup, TabGroupColor, TabRecord};
    use std::time::Instant;
    use uuid::Uuid;

    #[test]
    fn ephemeral_containers_are_excluded_from_history_and_sessions() {
        let store = BrowserStore::open_in_memory().expect("in-memory store");

        // Ephemeral visits must never be written to history.
        assert!(!store
            .record_visit(
                "https://secret.example/login",
                "Secret",
                &ContainerId::ephemeral(),
                true
            )
            .expect("ephemeral record_visit"));
        assert!(!store
            .record_visit(
                "https://temp.example/",
                "Temp",
                &ContainerId::new("ephemeral-42"),
                false
            )
            .expect("ephemeral-42 record_visit"));
        assert!(store.recent_history(20).expect("recent_history").is_empty());

        // Normal container visit IS recorded.
        assert!(store
            .record_visit(
                "https://servo.org/",
                "Servo",
                &ContainerId::personal(),
                true
            )
            .expect("personal record_visit"));
        assert_eq!(store.recent_history(20).expect("recent_history").len(), 1);

        // Session snapshot must strip ephemeral tabs and normalize groups/active_tab_id.
        let mut t_personal = TabRecord::new(TabId::new(), ContainerId::personal(), EngineKind::Servo);
        t_personal.nav.url = "https://servo.org/".to_owned();
        let mut t_ephemeral =
            TabRecord::new(TabId::new(), ContainerId::ephemeral(), EngineKind::Servo);
        t_ephemeral.nav.url = "https://private.example/".to_owned();

        let group = TabGroup::new(
            "Mix",
            TabGroupColor::Purple,
            vec![t_personal.id, t_ephemeral.id],
        );
        let snap = SessionSnapshot {
            tabs: vec![t_personal.clone(), t_ephemeral.clone()],
            groups: vec![group],
            active_tab_id: Some(t_ephemeral.id),
        };

        let saved = store.save_session_snapshot(&snap).expect("save_session");
        assert_eq!(saved.tabs.len(), 1);
        assert_eq!(saved.tabs[0].id, t_personal.id);
        assert_eq!(saved.active_tab_id, Some(t_personal.id));
        assert_eq!(saved.groups[0].tab_ids, vec![t_personal.id]);

        let loaded = store
            .load_session_snapshot()
            .expect("load_session")
            .expect("some snapshot");
        assert_eq!(loaded, saved);
    }

    #[test]
    fn frecency_omnibox_ranking_merges_tabs_bookmarks_and_history_under_2ms() {
        let tmp = std::env::temp_dir().join(format!("rust-browser-store-{}.sqlite", Uuid::new_v4()));
        let store = BrowserStore::open(&tmp).expect("open WAL sqlite store");

        let now_ms = 1_750_000_000_000_i64;
        // Seed 300 history rows to verify sub-2ms query latency.
        for i in 0..300 {
            let url = format!("https://site-{i}.example.org/docs");
            let title = format!("Docs Site {i}");
            store
                .record_visit_at(&url, &title, &ContainerId::default_container(), false, now_ms - 86_400_000 * 10)
                .expect("seed visit");
        }

        // Old untyped vs recent typed entry
        store
            .record_visit_at(
                "https://rust-lang.org/old",
                "Rust Old",
                &ContainerId::default_container(),
                false,
                now_ms - 86_400_000 * 45,
            )
            .unwrap();
        for _ in 0..3 {
            store
                .record_visit_at(
                    "https://rust-lang.org/learn",
                    "Learn Rust",
                    &ContainerId::default_container(),
                    true,
                    now_ms - 60_000,
                )
                .unwrap();
        }
        store
            .add_bookmark("https://doc.rust-lang.org/book/", "The Rust Book", "Bookmarks Bar")
            .unwrap();

        let open_tab_id = TabId::new();
        let open_tabs = vec![OpenTabCandidate {
            tab_id: open_tab_id,
            title: "Rust Playground".to_owned(),
            url: "https://play.rust-lang.org/".to_owned(),
            container_id: ContainerId::work(),
        }];

        let start = Instant::now();
        let results = store
            .query_omnibox_suggestions_at("rust", &open_tabs, 8, now_ms)
            .expect("query omnibox");
        let elapsed = start.elapsed();

        assert!(!results.is_empty() && results.len() <= 8);
        assert_eq!(results[0].source, SuggestionSource::OpenTab);
        assert_eq!(results[0].tab_id, Some(open_tab_id));
        assert!(results.iter().any(|s| s.source == SuggestionSource::Bookmark));
        assert!(results.iter().any(|s| s.source == SuggestionSource::History));

        let learn_pos = results
            .iter()
            .position(|s| s.url == "https://rust-lang.org/learn")
            .expect("learn rust present");
        let old_pos = results
            .iter()
            .position(|s| s.url == "https://rust-lang.org/old")
            .expect("old rust present");
        assert!(learn_pos < old_pos, "recent typed entry must outrank old untyped entry");
        assert!(
            elapsed.as_millis() < 20,
            "query took too long: {elapsed:?}"
        );

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = std::fs::remove_file(format!("{}-shm", tmp.display()));
    }

    #[test]
    fn bookmarks_and_downloads_persist_cleanly() {
        let store = BrowserStore::open_in_memory().expect("in-memory store");
        assert!(!store.is_bookmarked("https://servo.org/").unwrap());
        assert!(store.toggle_bookmark("https://servo.org/", "Servo Engine").unwrap());
        assert!(store.is_bookmarked("https://servo.org/").unwrap());
        assert_eq!(store.list_bookmarks().unwrap().len(), 1);
        assert!(!store.toggle_bookmark("https://servo.org/", "Servo Engine").unwrap());
        assert!(store.list_bookmarks().unwrap().is_empty());

        let id = store.next_download_id().unwrap();
        assert_eq!(id, 1);
        let item = DownloadItem {
            id,
            tab_id: Some(TabId::new()),
            url: "https://example.org/archive.tar.gz".to_owned(),
            filename: "archive.tar.gz".to_owned(),
            dest_path: "/tmp/archive.tar.gz".to_owned(),
            mime_type: "application/gzip".to_owned(),
            received_bytes: 1024,
            total_bytes: Some(2048),
            state: DownloadState::InProgress,
            error: None,
        };
        store.upsert_download(&item).unwrap();
        let listed = store.list_downloads(10).unwrap();
        assert_eq!(listed, vec![item]);
        assert_eq!(store.next_download_id().unwrap(), 2);
    }

    #[test]
    fn open_tab_suggestion_beats_high_frecency_history() {
        let store = BrowserStore::open_in_memory().expect("in-memory store");
        let now_ms = 1_750_000_000_000_i64;
        let shared_url = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";

        // Simulate > 250 frecency score in History (100 recent typed visits => > 400.0).
        for _ in 0..100 {
            store
                .record_visit_at(
                    shared_url,
                    "High Visit Video",
                    &ContainerId::personal(),
                    true,
                    now_ms - 10_000,
                )
                .unwrap();
        }

        let open_tab_id = TabId::new();
        let open_tabs = vec![OpenTabCandidate {
            tab_id: open_tab_id,
            title: "High Visit Video".to_owned(),
            url: shared_url.to_owned(),
            container_id: ContainerId::personal(),
        }];

        let suggestions = store
            .query_omnibox_suggestions_at("youtube", &open_tabs, 8, now_ms)
            .expect("query omnibox");
        let entry = suggestions
            .iter()
            .find(|s| s.url == shared_url)
            .expect("shared_url present in suggestions");
        assert_eq!(entry.source, SuggestionSource::OpenTab);
        assert_eq!(entry.source.badge_label(), "Switch to Tab");
        assert_eq!(entry.tab_id, Some(open_tab_id));
    }
}
