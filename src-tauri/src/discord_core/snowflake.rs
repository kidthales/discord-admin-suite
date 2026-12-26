//! Discord Snowflake timestamp math and `&ContextLease`-scoped reverse `before:` channel pager.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - Uses Discord's canonical epoch (`1420070400000` ms, 2015-01-01T00:00:00.000Z).
//! - All 64-bit Snowflakes serialize strictly as decimal JSON strings via `Snowflake`.
//! - Before fetching any page from `/channels/{channel_id}/messages`, the pager fetches
//!   `GET /channels/{channel_id}` and asserts `channel.guild_id == lease.guild_id`, returning
//!   `Err(PagerError::Firewall(FirewallViolation::ForeignGuild { .. }))` on any foreign or
//!   non-guild (DM) channel payload.
//! - Reverse `before:` pagination asserts strictly decreasing Snowflake IDs across and within
//!   pages to prevent infinite cursor loops on misbehaving responses.

use crate::discord_core::client::{
    AuthorizedRequest, ClientError, Clock, DiscordRestClient, HttpMethod, HttpTransport, MajorParam,
};
use crate::discord_core::lease::{ContextLease, FirewallViolation};
use crate::discord_core::vault_registry::{Snowflake, VaultError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Discord Snowflake epoch in Unix milliseconds (`2015-01-01T00:00:00.000Z`).
pub const DISCORD_EPOCH_MS: u64 = 1_420_070_400_000;

/// Bit shift applied to `(timestamp_ms - DISCORD_EPOCH_MS)` inside a Discord Snowflake.
pub const SNOWFLAKE_TIMESTAMP_SHIFT: u32 = 22;

/// Maximum number of messages returned by a single Discord REST API v10 page.
pub const DISCORD_MESSAGES_PAGE_LIMIT: u8 = 100;

/// Duration of 14 days in milliseconds (`1_209_600_000`), Discord's bulk-delete cutoff.
pub const FOURTEEN_DAYS_MS: u64 = 14 * 24 * 60 * 60 * 1_000;

/// Errors raised during Snowflake timestamp conversion.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnowflakeError {
    #[error("timestamp {timestamp_ms}ms precedes Discord epoch ({DISCORD_EPOCH_MS}ms)")]
    BeforeDiscordEpoch { timestamp_ms: u64 },

    #[error("timestamp {timestamp_ms}ms overflows 64-bit Discord Snowflake range")]
    TimestampOverflow { timestamp_ms: u64 },

    #[error("timestamp {timestamp_ms}ms yields Snowflake 0; expected a positive Snowflake ID")]
    ZeroSnowflake { timestamp_ms: u64 },

    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Extracts the UTC Unix millisecond timestamp encoded in a Discord Snowflake.
pub fn snowflake_to_timestamp_ms(id: &Snowflake) -> Result<u64, SnowflakeError> {
    let raw = id.as_u64()?;
    let elapsed_ms = raw >> SNOWFLAKE_TIMESTAMP_SHIFT;
    elapsed_ms
        .checked_add(DISCORD_EPOCH_MS)
        .ok_or(SnowflakeError::TimestampOverflow {
            timestamp_ms: u64::MAX,
        })
}

/// Converts a Unix millisecond timestamp into the lowest raw `u64` Snowflake value at that instant.
pub fn timestamp_ms_to_snowflake_u64(timestamp_ms: u64) -> Result<u64, SnowflakeError> {
    let elapsed = timestamp_ms
        .checked_sub(DISCORD_EPOCH_MS)
        .ok_or(SnowflakeError::BeforeDiscordEpoch { timestamp_ms })?;
    let max_elapsed = u64::MAX >> SNOWFLAKE_TIMESTAMP_SHIFT;
    if elapsed > max_elapsed {
        return Err(SnowflakeError::TimestampOverflow { timestamp_ms });
    }
    Ok(elapsed << SNOWFLAKE_TIMESTAMP_SHIFT)
}

/// Converts a Unix millisecond timestamp into a typed non-zero `Snowflake` cursor.
pub fn timestamp_ms_to_snowflake(timestamp_ms: u64) -> Result<Snowflake, SnowflakeError> {
    let raw = timestamp_ms_to_snowflake_u64(timestamp_ms)?;
    if raw == 0 {
        return Err(SnowflakeError::ZeroSnowflake { timestamp_ms });
    }
    Ok(Snowflake::parse(raw.to_string())?)
}

/// Returns `true` when `id` is at least 14 days old relative to `now_ms`.
///
/// Matches Discord's bulk-delete safety rule: `<14d` eligible for bulk delete, `>=14d` single delete.
pub fn is_older_than_14_days(id: &Snowflake, now_ms: u64) -> Result<bool, SnowflakeError> {
    let created_ms = snowflake_to_timestamp_ms(id)?;
    Ok(now_ms.saturating_sub(created_ms) >= FOURTEEN_DAYS_MS)
}

/// Discord channel metadata returned by `GET /channels/{channel_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMetaPayload {
    pub id: Snowflake,
    #[serde(default)]
    pub guild_id: Option<Snowflake>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type", default)]
    pub channel_type: u8,
    #[serde(default)]
    pub parent_id: Option<Snowflake>,
}

/// Author metadata attached to a Discord message payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordAuthor {
    pub id: Snowflake,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub global_name: Option<String>,
    #[serde(default)]
    pub bot: bool,
}

/// Attachment descriptor on a Discord message payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordAttachment {
    pub id: Snowflake,
    pub filename: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub size: u64,
    pub url: String,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
}

/// Reaction counter summary on a Discord message payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordReaction {
    #[serde(default)]
    pub count: u32,
    #[serde(default)]
    pub me: bool,
}

/// Message record returned by `GET /channels/{channel_id}/messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordMessage {
    pub id: Snowflake,
    pub channel_id: Snowflake,
    pub author: DiscordAuthor,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub attachments: Vec<DiscordAttachment>,
    #[serde(default)]
    pub reactions: Vec<DiscordReaction>,
    #[serde(rename = "type", default)]
    pub message_type: u8,
}

/// Parameters for a deterministic reverse `before:` pagination scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest<'a> {
    pub channel_id: &'a Snowflake,
    pub expected_epoch: u64,
    /// Number of messages requested per page (`1..=100`).
    pub limit: u8,
    /// Exclusive upper-bound cursor for the first page.
    pub before: Option<Snowflake>,
    /// Optional inclusive lower-bound Snowflake ID where reverse pagination stops.
    pub after_inclusive_id: Option<u64>,
    /// Optional safety cap on the number of pages fetched in a single call.
    pub max_pages: Option<usize>,
}

impl<'a> PageRequest<'a> {
    /// Creates a default full-history page request for `channel_id` at `expected_epoch`.
    pub fn new(channel_id: &'a Snowflake, expected_epoch: u64) -> Self {
        Self {
            channel_id,
            expected_epoch,
            limit: DISCORD_MESSAGES_PAGE_LIMIT,
            before: None,
            after_inclusive_id: None,
            max_pages: None,
        }
    }
}

/// Aggregated result of a lease-scoped channel pagination scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PagedMessages {
    pub channel_id: Snowflake,
    pub guild_id: Snowflake,
    pub channel_name: Option<String>,
    /// Messages ordered strictly descending by numeric Snowflake ID (newest first).
    pub messages: Vec<DiscordMessage>,
    pub pages_fetched: usize,
    pub exhausted: bool,
    /// Cursor to pass as `before` if `exhausted` is `false`.
    pub next_before: Option<Snowflake>,
}

/// Errors produced by channel guild verification and reverse `before:` pagination.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PagerError {
    #[error(transparent)]
    Firewall(#[from] FirewallViolation),

    #[error(transparent)]
    Client(#[from] ClientError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error(transparent)]
    Snowflake(#[from] SnowflakeError),

    #[error("page limit {limit} is invalid; expected 1..={DISCORD_MESSAGES_PAGE_LIMIT}")]
    InvalidPageSize { limit: u8 },

    #[error("Discord API route '{route}' returned unexpected HTTP {status}: {body}")]
    HttpStatus {
        route: String,
        status: u16,
        body: String,
    },

    #[error("failed to parse Discord API response for route '{route}': {reason}")]
    InvalidResponse { route: String, reason: String },

    #[error(
        "channel_id mismatch: expected '{expected_channel_id}', received '{received_channel_id}'"
    )]
    ChannelIdMismatch {
        expected_channel_id: String,
        received_channel_id: String,
    },

    #[error(
        "non-monotonic message cursor: previous cursor '{previous_cursor}', received '{received_id}'"
    )]
    NonMonotonicPage {
        previous_cursor: String,
        received_id: String,
    },

    #[error("channel pagination cancelled")]
    Cancelled,
}

/// Verifies `GET /channels/{channel_id}` belongs to `lease.guild_id` before any message read.
///
/// Missing `guild_id` (DM/group-DM) or a foreign `guild_id` fails closed with
/// `PagerError::Firewall(FirewallViolation::ForeignGuild { .. })`.
pub fn verify_channel_belongs_to_lease<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    channel_id: &Snowflake,
    expected_epoch: u64,
) -> Result<ChannelMetaPayload, PagerError> {
    lease.verify_epoch(expected_epoch)?;

    let route = "GET /channels/{channel_id}";
    let path = format!("/channels/{channel_id}");
    let request = AuthorizedRequest {
        method: HttpMethod::Get,
        route: route.to_string(),
        path,
        major_param: MajorParam::Channel(channel_id.clone()),
        target_guild_id: Some(lease.guild_id().clone()),
        expected_epoch,
        body: None,
        audit_log_reason: None,
    };

    let response = client.execute_authorized(lease, &request)?;
    if !(200..300).contains(&response.status) {
        return Err(PagerError::HttpStatus {
            route: route.to_string(),
            status: response.status,
            body: response.body,
        });
    }

    let meta: ChannelMetaPayload =
        serde_json::from_str(&response.body).map_err(|err| PagerError::InvalidResponse {
            route: route.to_string(),
            reason: err.to_string(),
        })?;

    if &meta.id != channel_id {
        return Err(PagerError::ChannelIdMismatch {
            expected_channel_id: channel_id.to_string(),
            received_channel_id: meta.id.to_string(),
        });
    }

    match &meta.guild_id {
        Some(channel_guild_id) => {
            lease.verify_guild(channel_guild_id)?;
        }
        None => {
            return Err(PagerError::Firewall(FirewallViolation::ForeignGuild {
                active_guild_id: lease.guild_id().to_string(),
                attempted_guild_id: "none".to_string(),
            }));
        }
    }

    Ok(meta)
}

/// Fetches a single reverse-paginated page from `GET /channels/{channel_id}/messages`.
///
/// Callers performing full scans should prefer [`paginate_channel_messages`], which verifies
/// `channel.guild_id == lease.guild_id` first.
fn fetch_channel_messages_page<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    channel_id: &Snowflake,
    expected_epoch: u64,
    limit: u8,
    before: Option<&Snowflake>,
) -> Result<Vec<DiscordMessage>, PagerError> {
    if limit == 0 || limit > DISCORD_MESSAGES_PAGE_LIMIT {
        return Err(PagerError::InvalidPageSize { limit });
    }
    lease.verify_epoch(expected_epoch)?;

    let route = "GET /channels/{channel_id}/messages";
    let path = match before {
        Some(cursor) => format!("/channels/{channel_id}/messages?limit={limit}&before={cursor}"),
        None => format!("/channels/{channel_id}/messages?limit={limit}"),
    };

    let request = AuthorizedRequest {
        method: HttpMethod::Get,
        route: route.to_string(),
        path,
        major_param: MajorParam::Channel(channel_id.clone()),
        target_guild_id: Some(lease.guild_id().clone()),
        expected_epoch,
        body: None,
        audit_log_reason: None,
    };

    let response = client.execute_authorized(lease, &request)?;
    if !(200..300).contains(&response.status) {
        return Err(PagerError::HttpStatus {
            route: route.to_string(),
            status: response.status,
            body: response.body,
        });
    }

    let mut page: Vec<DiscordMessage> =
        serde_json::from_str(&response.body).map_err(|err| PagerError::InvalidResponse {
            route: route.to_string(),
            reason: err.to_string(),
        })?;

    // Validate channel ownership and numeric Snowflake IDs before sorting descending.
    let mut keyed: Vec<(u64, DiscordMessage)> = Vec::with_capacity(page.len());
    for msg in page.drain(..) {
        if &msg.channel_id != channel_id {
            return Err(PagerError::ChannelIdMismatch {
                expected_channel_id: channel_id.to_string(),
                received_channel_id: msg.channel_id.to_string(),
            });
        }
        let id_u64 = msg.id.as_u64()?;
        keyed.push((id_u64, msg));
    }

    keyed.sort_by(|(a, _), (b, _)| b.cmp(a));

    if let Some(cursor) = before {
        let cursor_u64 = cursor.as_u64()?;
        if let Some((first_id, first_msg)) = keyed.first() {
            if *first_id >= cursor_u64 {
                return Err(PagerError::NonMonotonicPage {
                    previous_cursor: cursor.to_string(),
                    received_id: first_msg.id.to_string(),
                });
            }
        }
    }

    for pair in keyed.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(PagerError::NonMonotonicPage {
                previous_cursor: pair[0].1.id.to_string(),
                received_id: pair[1].1.id.to_string(),
            });
        }
    }

    Ok(keyed.into_iter().map(|(_, msg)| msg).collect())
}

/// Paginates channel messages deterministically in reverse `before:` order under `&ContextLease`.
///
/// Asserts `channel.guild_id == lease.guild_id` via `GET /channels/{channel_id}` before issuing
/// any `GET /channels/{channel_id}/messages` request.
pub fn paginate_channel_messages<T: HttpTransport, C: Clock, F: FnMut() -> bool>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    req: &PageRequest<'_>,
    mut is_cancelled: F,
) -> Result<PagedMessages, PagerError> {
    if req.limit == 0 || req.limit > DISCORD_MESSAGES_PAGE_LIMIT {
        return Err(PagerError::InvalidPageSize { limit: req.limit });
    }
    lease.verify_epoch(req.expected_epoch)?;

    let meta = verify_channel_belongs_to_lease(client, lease, req.channel_id, req.expected_epoch)?;

    let mut messages: Vec<DiscordMessage> = Vec::new();
    let mut cursor = req.before.clone();
    let mut pages_fetched = 0usize;
    let mut exhausted = false;

    loop {
        if let Some(max_pages) = req.max_pages {
            if pages_fetched >= max_pages {
                break;
            }
        }
        if is_cancelled() {
            return Err(PagerError::Cancelled);
        }

        let page = fetch_channel_messages_page(
            client,
            lease,
            req.channel_id,
            req.expected_epoch,
            req.limit,
            cursor.as_ref(),
        )?;
        pages_fetched += 1;

        if page.is_empty() {
            exhausted = true;
            cursor = None;
            break;
        }

        let page_len = page.len();
        let oldest_id = page.last().map(|m| m.id.clone());

        let mut hit_lower_bound = false;
        for msg in page {
            if let Some(lower_bound) = req.after_inclusive_id {
                let msg_id = msg.id.as_u64()?;
                if msg_id < lower_bound {
                    hit_lower_bound = true;
                    break;
                }
            }
            messages.push(msg);
        }

        if hit_lower_bound || page_len < req.limit as usize {
            exhausted = true;
            cursor = None;
            break;
        }

        cursor = oldest_id;
    }

    Ok(PagedMessages {
        channel_id: meta.id,
        guild_id: lease.guild_id().clone(),
        channel_name: meta.name,
        messages,
        pages_fetched,
        exhausted,
        next_before: cursor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discord_core::client::{GovernorConfig, HttpRequest, HttpResponse, TransportError};
    use crate::discord_core::lease::LeaseManager;
    use crate::discord_core::vault_registry::ServerVault;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    #[derive(Clone)]
    struct FixedClock(Instant);

    impl Clock for FixedClock {
        fn now(&self) -> Instant {
            self.0
        }

        fn sleep(&self, _duration: Duration) {}
    }

    #[derive(Default)]
    struct MockState {
        responses: VecDeque<HttpResponse>,
        requests: Vec<HttpRequest>,
    }

    #[derive(Clone, Default)]
    struct MockTransport(Arc<Mutex<MockState>>);

    impl MockTransport {
        fn with_responses(responses: Vec<HttpResponse>) -> Self {
            Self(Arc::new(Mutex::new(MockState {
                responses: responses.into(),
                requests: Vec::new(),
            })))
        }

        fn requests(&self) -> Vec<HttpRequest> {
            self.0
                .lock()
                .map(|g| g.requests.clone())
                .unwrap_or_default()
        }
    }

    impl HttpTransport for MockTransport {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            let mut guard = self
                .0
                .lock()
                .map_err(|_| TransportError::Connection("lock poisoned".to_string()))?;
            guard.requests.push(request.clone());
            guard
                .responses
                .pop_front()
                .ok_or_else(|| TransportError::Connection("no queued mock response".to_string()))
        }
    }

    fn json_response(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            headers: Vec::new(),
            body: body.to_string(),
        }
    }

    fn test_vault(guild_id: &str) -> Result<ServerVault, VaultError> {
        Ok(ServerVault {
            context_id: "ctx-alpha".to_string(),
            guild_id: Snowflake::parse(guild_id)?,
            guild_name: "Alpha Guild".to_string(),
            bot_app_id: Snowflake::parse("900000000000000001")?,
            harvest_base_dir: std::path::PathBuf::from("C:\\archive"),
            harvest_folder_name: format!("alpha-guild_{guild_id}"),
            audit_export_dir: std::path::PathBuf::from("C:\\exports"),
            credential_status: crate::discord_core::vault_registry::CredentialStatus::Present,
            enrolled_at_unix_ms: 1_735_689_600_000,
            token_rotated_at_unix_ms: 1_735_689_600_000,
        })
    }

    fn msg_json(id: &str, channel_id: &str) -> String {
        format!(
            r#"{{"id":"{id}","channel_id":"{channel_id}","author":{{"id":"700000000000000001","username":"alice","bot":false}},"content":"hi {id}","timestamp":"2026-01-01T00:00:00.000Z","pinned":false,"attachments":[],"reactions":[],"type":0}}"#
        )
    }

    #[test]
    fn snowflake_round_trips_discord_epoch_timestamp() -> Result<(), Box<dyn std::error::Error>> {
        let ts = 1_735_689_600_000u64; // 2025-01-01T00:00:00.000Z
        let sf = timestamp_ms_to_snowflake(ts)?;
        assert_eq!(snowflake_to_timestamp_ms(&sf)?, ts);

        // Pre-epoch rejected
        assert_eq!(
            timestamp_ms_to_snowflake_u64(DISCORD_EPOCH_MS - 1),
            Err(SnowflakeError::BeforeDiscordEpoch {
                timestamp_ms: DISCORD_EPOCH_MS - 1
            })
        );
        // Exact epoch yields u64 0, rejected as typed Snowflake
        assert_eq!(timestamp_ms_to_snowflake_u64(DISCORD_EPOCH_MS)?, 0);
        assert_eq!(
            timestamp_ms_to_snowflake(DISCORD_EPOCH_MS),
            Err(SnowflakeError::ZeroSnowflake {
                timestamp_ms: DISCORD_EPOCH_MS
            })
        );

        assert!(is_older_than_14_days(&sf, ts + FOURTEEN_DAYS_MS)?);
        assert!(!is_older_than_14_days(&sf, ts + FOURTEEN_DAYS_MS - 1)?);
        Ok(())
    }

    #[test]
    fn pager_rejects_foreign_guild_before_fetching_messages(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let vault = test_vault("111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let transport = MockTransport::with_responses(vec![json_response(
            200,
            r#"{"id":"222222222222222222","guild_id":"999999999999999999","name":"secret","type":0}"#,
        )]);
        let client = DiscordRestClient::new(
            transport.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        let channel_id = Snowflake::parse("222222222222222222")?;
        let req = PageRequest::new(&channel_id, snap.lease_epoch);
        let err = paginate_channel_messages(&client, lease, &req, || false);

        assert_eq!(
            err,
            Err(PagerError::Firewall(FirewallViolation::ForeignGuild {
                active_guild_id: "111111111111114821".to_string(),
                attempted_guild_id: "999999999999999999".to_string(),
            }))
        );
        // Must only issue GET /channels/{id}, never /messages
        let sent = transport.requests();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].url.ends_with("/channels/222222222222222222"));
        Ok(())
    }

    #[test]
    fn pager_rejects_dm_channel_without_guild_id() -> Result<(), Box<dyn std::error::Error>> {
        let vault = test_vault("111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let transport = MockTransport::with_responses(vec![json_response(
            200,
            r#"{"id":"222222222222222222","type":1}"#,
        )]);
        let client = DiscordRestClient::new(
            transport.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        let channel_id = Snowflake::parse("222222222222222222")?;
        let req = PageRequest::new(&channel_id, snap.lease_epoch);
        let err = paginate_channel_messages(&client, lease, &req, || false);

        assert!(matches!(
            err,
            Err(PagerError::Firewall(FirewallViolation::ForeignGuild { .. }))
        ));
        assert_eq!(transport.requests().len(), 1);
        Ok(())
    }

    #[test]
    fn pager_paginates_reverse_before_cursors_deterministically(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let vault = test_vault("111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let ch = "222222222222222222";
        let page1 = format!("[{},{}]", msg_json("500", ch), msg_json("400", ch));
        let page2 = format!("[{}]", msg_json("300", ch));
        let transport = MockTransport::with_responses(vec![
            json_response(
                200,
                r#"{"id":"222222222222222222","guild_id":"111111111111114821","name":"general","type":0}"#,
            ),
            json_response(200, &page1),
            json_response(200, &page2),
        ]);
        let client = DiscordRestClient::new(
            transport.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        let channel_id = Snowflake::parse(ch)?;
        let mut req = PageRequest::new(&channel_id, snap.lease_epoch);
        req.limit = 2;

        let result = paginate_channel_messages(&client, lease, &req, || false)?;
        let ids: Vec<&str> = result.messages.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, vec!["500", "400", "300"]);
        assert_eq!(result.pages_fetched, 2);
        assert!(result.exhausted);
        assert_eq!(result.channel_name.as_deref(), Some("general"));

        let sent = transport.requests();
        assert_eq!(sent.len(), 3);
        assert!(sent[1]
            .url
            .ends_with("/channels/222222222222222222/messages?limit=2"));
        assert!(sent[2]
            .url
            .ends_with("/channels/222222222222222222/messages?limit=2&before=400"));
        Ok(())
    }

    #[test]
    fn pager_rejects_non_monotonic_cursor_and_respects_lower_bound(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let vault = test_vault("111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let ch = "222222222222222222";
        // Non-monotonic response returns id == before cursor
        let transport = MockTransport::with_responses(vec![
            json_response(
                200,
                r#"{"id":"222222222222222222","guild_id":"111111111111114821","name":"general","type":0}"#,
            ),
            json_response(200, &format!("[{}]", msg_json("500", ch))),
            json_response(200, &format!("[{}]", msg_json("500", ch))),
        ]);
        let client = DiscordRestClient::new(
            transport,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        let channel_id = Snowflake::parse(ch)?;
        let mut req = PageRequest::new(&channel_id, snap.lease_epoch);
        req.limit = 1;
        let err = paginate_channel_messages(&client, lease, &req, || false);
        assert!(matches!(err, Err(PagerError::NonMonotonicPage { .. })));

        // Lower-bound stops cleanly
        let transport2 = MockTransport::with_responses(vec![
            json_response(
                200,
                r#"{"id":"222222222222222222","guild_id":"111111111111114821","name":"general","type":0}"#,
            ),
            json_response(
                200,
                &format!("[{},{}]", msg_json("500", ch), msg_json("300", ch)),
            ),
        ]);
        let client2 = DiscordRestClient::new(
            transport2,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;
        let mut req2 = PageRequest::new(&channel_id, snap.lease_epoch);
        req2.limit = 2;
        req2.after_inclusive_id = Some(400);
        let bounded = paginate_channel_messages(&client2, lease, &req2, || false)?;
        let ids: Vec<&str> = bounded.messages.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, vec!["500"]);
        assert!(bounded.exhausted);
        Ok(())
    }

    #[test]
    fn pager_rejects_stale_epoch_before_transport() -> Result<(), Box<dyn std::error::Error>> {
        let vault = test_vault("111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let transport = MockTransport::with_responses(vec![]);
        let client = DiscordRestClient::new(
            transport.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        let channel_id = Snowflake::parse("222222222222222222")?;
        let req = PageRequest::new(&channel_id, snap.lease_epoch + 99);
        let err = paginate_channel_messages(&client, lease, &req, || false);
        assert!(matches!(
            err,
            Err(PagerError::Firewall(FirewallViolation::StaleEpoch { .. }))
        ));
        assert!(transport.requests().is_empty());
        Ok(())
    }
}
