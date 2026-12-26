//! Guild-scoped Discord permission calculator covering categories, channels, active threads,
//! and channel-level permission overwrites.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - Every channel and active thread is verified against `&ContextLease::verify_guild` before
//!   permissions are computed (`Err(FirewallViolation::ForeignGuild)` on any mismatch).
//! - All 64-bit Discord permission bitmasks and Snowflakes serialize strictly as decimal strings
//!   so IEEE-754 precision is preserved across JavaScript/WebView IPC boundaries.
//! - Overwrite precedence strictly matches Discord API v10:
//!   1. Base guild permissions (`@everyone` role OR all member roles).
//!   2. `ADMINISTRATOR` (`1 << 3`) short-circuits to `u64::MAX`, bypassing all overwrites.
//!   3. `@everyone` channel overwrite (`id == guild_id`).
//!   4. Union of all matching role overwrites (`deny` union applied before `allow` union).
//!   5. Bot member-specific overwrite (`id == bot_user_id`).
//!   6. Active threads (`10`, `11`, `12`) inherit overwrites from their same-guild `parent_id`.

use crate::discord_core::client::{
    AuthorizedRequest, ClientError, Clock, DiscordRestClient, HttpMethod, HttpTransport, MajorParam,
};
use crate::discord_core::lease::{ContextLease, FirewallViolation};
use crate::discord_core::vault_registry::Snowflake;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// `ADMINISTRATOR` (`1 << 3`) — bypasses all channel overwrites.
pub const PERM_ADMINISTRATOR: u64 = 1 << 3;

/// `VIEW_AUDIT_LOG` (`1 << 7` = `128`).
pub const PERM_VIEW_AUDIT_LOG: u64 = 1 << 7;

/// `VIEW_CHANNEL` (`1 << 10` = `1_024`).
pub const PERM_VIEW_CHANNEL: u64 = 1 << 10;

/// `MANAGE_MESSAGES` (`1 << 13` = `8_192`).
pub const PERM_MANAGE_MESSAGES: u64 = 1 << 13;

/// `READ_MESSAGE_HISTORY` (`1 << 16` = `65_536`).
pub const PERM_READ_MESSAGE_HISTORY: u64 = 1 << 16;

/// `CONNECT` (`1 << 20` = `1_048_576`) — required for voice-channel text access.
pub const PERM_CONNECT: u64 = 1 << 20;

/// `MANAGE_THREADS` (`1 << 34` = `17_179_869_184`).
pub const PERM_MANAGE_THREADS: u64 = 1 << 34;

/// Combined `MessageEraserBot` permission mask (`17_180_992_512`).
pub const MESSAGE_ERASER_PERMISSIONS: u64 = PERM_VIEW_CHANNEL
    | PERM_MANAGE_MESSAGES
    | PERM_READ_MESSAGE_HISTORY
    | PERM_CONNECT
    | PERM_MANAGE_THREADS;

/// Combined single-bot OAuth2 permission mask (`17_180_992_640` = `17_180_992_512 | 128`).
pub const COMBINED_BOT_PERMISSIONS: u64 = MESSAGE_ERASER_PERMISSIONS | PERM_VIEW_AUDIT_LOG;

/// Discord channel type identifiers relevant to the workbench tree.
pub const CHANNEL_TYPE_GUILD_TEXT: u8 = 0;
pub const CHANNEL_TYPE_GUILD_VOICE: u8 = 2;
pub const CHANNEL_TYPE_GUILD_CATEGORY: u8 = 4;
pub const CHANNEL_TYPE_GUILD_ANNOUNCEMENT: u8 = 5;
pub const CHANNEL_TYPE_ANNOUNCEMENT_THREAD: u8 = 10;
pub const CHANNEL_TYPE_PUBLIC_THREAD: u8 = 11;
pub const CHANNEL_TYPE_PRIVATE_THREAD: u8 = 12;
pub const CHANNEL_TYPE_GUILD_STAGE_VOICE: u8 = 13;
pub const CHANNEL_TYPE_GUILD_FORUM: u8 = 15;

/// Returns `true` if `channel_type` is an active/archived thread channel.
pub fn is_thread_channel_type(channel_type: u8) -> bool {
    matches!(
        channel_type,
        CHANNEL_TYPE_ANNOUNCEMENT_THREAD | CHANNEL_TYPE_PUBLIC_THREAD | CHANNEL_TYPE_PRIVATE_THREAD
    )
}

/// Returns `true` if `channel_type` is a message-bearing guild channel supported by the tree.
pub fn is_supported_message_channel(channel_type: u8) -> bool {
    matches!(
        channel_type,
        CHANNEL_TYPE_GUILD_TEXT
            | CHANNEL_TYPE_GUILD_VOICE
            | CHANNEL_TYPE_GUILD_ANNOUNCEMENT
            | CHANNEL_TYPE_GUILD_STAGE_VOICE
            | CHANNEL_TYPE_ANNOUNCEMENT_THREAD
            | CHANNEL_TYPE_PUBLIC_THREAD
            | CHANNEL_TYPE_PRIVATE_THREAD
    )
}

mod decimal_u64 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(serde::de::Error::custom(format!(
                "invalid decimal permission bitmask '{raw}'"
            )));
        }
        raw.parse::<u64>().map_err(serde::de::Error::custom)
    }
}

/// Discord overwrite target discriminator (`0` = role, `1` = member).
///
/// Serializes as `snake_case` (`"role"` / `"member"`) for IPC and deserializes both Discord
/// API v10 integer discriminators (`0` / `1`) and `snake_case` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverwriteKind {
    Role,
    Member,
}

impl<'de> Deserialize<'de> for OverwriteKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OverwriteKindVisitor;

        impl serde::de::Visitor<'_> for OverwriteKindVisitor {
            type Value = OverwriteKind;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("overwrite type 0/1 or \"role\"/\"member\"")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                match v {
                    0 => Ok(OverwriteKind::Role),
                    1 => Ok(OverwriteKind::Member),
                    other => Err(E::custom(format!("invalid Discord overwrite type {other}"))),
                }
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                match v {
                    0 => Ok(OverwriteKind::Role),
                    1 => Ok(OverwriteKind::Member),
                    other => Err(E::custom(format!("invalid Discord overwrite type {other}"))),
                }
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "role" | "0" => Ok(OverwriteKind::Role),
                    "member" | "1" => Ok(OverwriteKind::Member),
                    other => Err(E::custom(format!("invalid overwrite kind '{other}'"))),
                }
            }
        }

        deserializer.deserialize_any(OverwriteKindVisitor)
    }
}

/// Minimal role record used to compute base guild permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuildRole {
    pub id: Snowflake,
    #[serde(with = "decimal_u64")]
    pub permissions: u64,
}

/// Channel permission overwrite entry for a role or individual member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionOverwrite {
    pub id: Snowflake,
    #[serde(alias = "type")]
    pub kind: OverwriteKind,
    #[serde(with = "decimal_u64")]
    pub allow: u64,
    #[serde(with = "decimal_u64")]
    pub deny: u64,
}

fn deserialize_nullable_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// Guild-scoped channel or active thread descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuildChannel {
    pub id: Snowflake,
    pub guild_id: Snowflake,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    pub name: String,
    #[serde(alias = "type")]
    pub channel_type: u8,
    #[serde(default)]
    pub parent_id: Option<Snowflake>,
    #[serde(default)]
    pub position: i32,
    #[serde(default)]
    pub permission_overwrites: Vec<PermissionOverwrite>,
}

/// Bot member identity and assigned role IDs inside the active guild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotMemberContext {
    pub bot_user_id: Snowflake,
    #[serde(default)]
    pub role_ids: Vec<Snowflake>,
}

/// Pre-flight effective permission report for a single channel or thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPermissionReport {
    pub channel_id: Snowflake,
    pub guild_id: Snowflake,
    pub effective_bits: String,
    pub is_administrator: bool,
    pub can_view_channel: bool,
    pub can_read_history: bool,
    pub can_manage_messages: bool,
    pub can_manage_threads: bool,
    pub inherited_from_parent_id: Option<Snowflake>,
    pub missing_for_scan: Vec<String>,
    pub missing_for_purge: Vec<String>,
}

/// Channel entry enriched with its computed permission report and nested active threads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelWithPermissions {
    pub channel: GuildChannel,
    pub permissions: ChannelPermissionReport,
    pub threads: Vec<ThreadWithPermissions>,
}

/// Active thread entry enriched with its inherited permission report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadWithPermissions {
    pub thread: GuildChannel,
    pub permissions: ChannelPermissionReport,
}

/// Category grouping node for the guild-scoped channel tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryGroup {
    pub category_id: Option<Snowflake>,
    pub category_name: String,
    pub position: i32,
    pub channels: Vec<ChannelWithPermissions>,
}

/// Complete guild-scoped channel and permission tree for the active `ContextLease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuildChannelTree {
    pub guild_id: Snowflake,
    pub lease_epoch: u64,
    pub base_permissions: String,
    pub has_view_audit_log: bool,
    pub categories: Vec<CategoryGroup>,
    pub orphan_threads: Vec<ThreadWithPermissions>,
}

/// Computes base guild-level permissions for `member` before channel overwrites.
pub fn compute_base_permissions(
    guild_id: &Snowflake,
    roles: &[GuildRole],
    member: &BotMemberContext,
) -> u64 {
    let member_roles: HashSet<&str> = member.role_ids.iter().map(Snowflake::as_str).collect();
    let mut perms = 0u64;

    for role in roles {
        if role.id == *guild_id || member_roles.contains(role.id.as_str()) {
            perms |= role.permissions;
        }
    }

    if perms & PERM_ADMINISTRATOR != 0 {
        return u64::MAX;
    }

    perms
}

/// Applies Discord API v10 channel overwrite precedence onto `base_permissions`.
pub fn apply_channel_overwrites(
    base_permissions: u64,
    guild_id: &Snowflake,
    member: &BotMemberContext,
    overwrites: &[PermissionOverwrite],
) -> u64 {
    if base_permissions & PERM_ADMINISTRATOR != 0 {
        return u64::MAX;
    }

    let mut perms = base_permissions;

    // 1. Apply @everyone overwrite (where overwrite ID equals guild_id).
    if let Some(everyone_ow) = overwrites
        .iter()
        .find(|ow| ow.kind == OverwriteKind::Role && ow.id == *guild_id)
    {
        perms &= !everyone_ow.deny;
        perms |= everyone_ow.allow;
    }

    // 2. Apply union of all matching role overwrites (excluding @everyone already applied).
    let member_roles: HashSet<&str> = member.role_ids.iter().map(Snowflake::as_str).collect();
    let mut role_allow = 0u64;
    let mut role_deny = 0u64;
    for ow in overwrites {
        if ow.kind == OverwriteKind::Role
            && ow.id != *guild_id
            && member_roles.contains(ow.id.as_str())
        {
            role_allow |= ow.allow;
            role_deny |= ow.deny;
        }
    }
    perms &= !role_deny;
    perms |= role_allow;

    // 3. Apply member-specific overwrite for the bot user.
    if let Some(member_ow) = overwrites
        .iter()
        .find(|ow| ow.kind == OverwriteKind::Member && ow.id == member.bot_user_id)
    {
        perms &= !member_ow.deny;
        perms |= member_ow.allow;
    }

    perms
}

/// Computes the effective permission report for a single channel or thread, enforcing `lease`.
///
/// Active threads (`10`, `11`, `12`) inherit permission overwrites from `parent_channel` when
/// supplied. Both `channel` and `parent_channel` must belong to `lease.guild_id`.
pub fn evaluate_channel_permissions(
    lease: &ContextLease,
    channel: &GuildChannel,
    parent_channel: Option<&GuildChannel>,
    roles: &[GuildRole],
    member: &BotMemberContext,
) -> Result<ChannelPermissionReport, FirewallViolation> {
    lease.verify_guild(&channel.guild_id)?;
    if let Some(parent) = parent_channel {
        lease.verify_guild(&parent.guild_id)?;
    }

    let base = compute_base_permissions(lease.guild_id(), roles, member);
    let (overwrites, inherited_from_parent_id) = if is_thread_channel_type(channel.channel_type) {
        if let Some(parent) = parent_channel {
            (
                parent.permission_overwrites.as_slice(),
                Some(parent.id.clone()),
            )
        } else {
            (channel.permission_overwrites.as_slice(), None)
        }
    } else {
        (channel.permission_overwrites.as_slice(), None)
    };

    let effective = apply_channel_overwrites(base, lease.guild_id(), member, overwrites);
    let is_administrator = effective & PERM_ADMINISTRATOR != 0;
    let can_view_channel = is_administrator || (effective & PERM_VIEW_CHANNEL != 0);
    let requires_connect = matches!(
        channel.channel_type,
        CHANNEL_TYPE_GUILD_VOICE | CHANNEL_TYPE_GUILD_STAGE_VOICE
    );
    let has_connect = is_administrator || !requires_connect || (effective & PERM_CONNECT != 0);
    // Discord implicitly blocks channel reads/writes when VIEW_CHANNEL is denied,
    // and blocks voice/stage text access when CONNECT is denied.
    let can_read_history = is_administrator
        || (can_view_channel && has_connect && effective & PERM_READ_MESSAGE_HISTORY != 0);
    let can_manage_messages = is_administrator
        || (can_view_channel && has_connect && effective & PERM_MANAGE_MESSAGES != 0);
    let can_manage_threads = is_administrator
        || (can_view_channel && has_connect && effective & PERM_MANAGE_THREADS != 0);

    let mut missing_for_scan = Vec::new();
    let mut missing_for_purge = Vec::new();

    if !can_view_channel {
        missing_for_scan.push("VIEW_CHANNEL".to_string());
        missing_for_purge.push("VIEW_CHANNEL".to_string());
    }
    if requires_connect && !has_connect {
        missing_for_scan.push("CONNECT".to_string());
        missing_for_purge.push("CONNECT".to_string());
    }
    if !can_read_history {
        missing_for_scan.push("READ_MESSAGE_HISTORY".to_string());
        missing_for_purge.push("READ_MESSAGE_HISTORY".to_string());
    }
    if !can_manage_messages {
        missing_for_purge.push("MANAGE_MESSAGES".to_string());
    }

    Ok(ChannelPermissionReport {
        channel_id: channel.id.clone(),
        guild_id: channel.guild_id.clone(),
        effective_bits: effective.to_string(),
        is_administrator,
        can_view_channel,
        can_read_history,
        can_manage_messages,
        can_manage_threads,
        inherited_from_parent_id,
        missing_for_scan,
        missing_for_purge,
    })
}

/// Validates every guild channel and active thread against `lease` and returns a
/// category-grouped tree enriched with effective permission reports.
///
/// Fails closed with `Err(FirewallViolation::ForeignGuild)` if any channel, category, or
/// active thread belongs to a guild other than `lease.guild_id`.
pub fn build_guild_channel_tree(
    lease: &ContextLease,
    guild_channels: &[GuildChannel],
    active_threads: &[GuildChannel],
    roles: &[GuildRole],
    member: &BotMemberContext,
) -> Result<GuildChannelTree, FirewallViolation> {
    // Pass 1: Enforce Server Context Firewall on EVERY supplied record before processing.
    for ch in guild_channels {
        lease.verify_guild(&ch.guild_id)?;
    }
    for th in active_threads {
        lease.verify_guild(&th.guild_id)?;
    }

    let base = compute_base_permissions(lease.guild_id(), roles, member);
    let has_view_audit_log = base & PERM_ADMINISTRATOR != 0 || base & PERM_VIEW_AUDIT_LOG != 0;

    let channel_by_id: HashMap<&str, &GuildChannel> = guild_channels
        .iter()
        .map(|ch| (ch.id.as_str(), ch))
        .collect();

    // Map active threads to their parent channel ID (or orphan bucket if parent missing).
    let mut threads_by_parent: HashMap<String, Vec<ThreadWithPermissions>> = HashMap::new();
    let mut orphan_threads = Vec::new();
    for thread in active_threads {
        let parent = thread
            .parent_id
            .as_ref()
            .and_then(|pid| channel_by_id.get(pid.as_str()).copied());
        let permissions = evaluate_channel_permissions(lease, thread, parent, roles, member)?;
        let entry = ThreadWithPermissions {
            thread: thread.clone(),
            permissions,
        };
        if let Some(p) = parent {
            threads_by_parent
                .entry(p.id.as_str().to_string())
                .or_default()
                .push(entry);
        } else {
            orphan_threads.push(entry);
        }
    }

    // Collect categories (`channel_type == 4`).
    let mut category_lookup: HashMap<String, (String, i32)> = HashMap::new();
    for ch in guild_channels {
        if ch.channel_type == CHANNEL_TYPE_GUILD_CATEGORY {
            category_lookup.insert(ch.id.as_str().to_string(), (ch.name.clone(), ch.position));
        }
    }

    // Group supported message channels under their parent category (or uncategorized).
    let mut grouped: HashMap<Option<String>, Vec<ChannelWithPermissions>> = HashMap::new();
    for ch in guild_channels {
        if !is_supported_message_channel(ch.channel_type) || is_thread_channel_type(ch.channel_type)
        {
            continue;
        }
        let permissions = evaluate_channel_permissions(lease, ch, None, roles, member)?;
        let mut threads = threads_by_parent.remove(ch.id.as_str()).unwrap_or_default();
        threads.sort_by(|a, b| a.thread.name.cmp(&b.thread.name));

        let cat_key = ch
            .parent_id
            .as_ref()
            .map(|pid| pid.as_str().to_string())
            .filter(|pid| category_lookup.contains_key(pid));

        grouped
            .entry(cat_key)
            .or_default()
            .push(ChannelWithPermissions {
                channel: ch.clone(),
                permissions,
                threads,
            });
    }

    // Any threads attached to unsupported parents (e.g., forum channels) are surfaced as orphans.
    for (_, mut remaining) in threads_by_parent {
        orphan_threads.append(&mut remaining);
    }
    orphan_threads.sort_by(|a, b| a.thread.name.cmp(&b.thread.name));

    let mut categories: Vec<CategoryGroup> = Vec::new();
    for (cat_id_opt, mut channels) in grouped {
        channels.sort_by(|a, b| {
            a.channel
                .position
                .cmp(&b.channel.position)
                .then_with(|| a.channel.name.cmp(&b.channel.name))
        });
        match cat_id_opt {
            Some(cat_id) => {
                let (name, pos) = category_lookup
                    .get(&cat_id)
                    .cloned()
                    .unwrap_or_else(|| ("Category".to_string(), i32::MAX));
                let category_id = Snowflake::parse(cat_id).ok();
                categories.push(CategoryGroup {
                    category_id,
                    category_name: name,
                    position: pos,
                    channels,
                });
            }
            None => {
                categories.push(CategoryGroup {
                    category_id: None,
                    category_name: "Uncategorized".to_string(),
                    position: -1,
                    channels,
                });
            }
        }
    }

    categories.sort_by(|a, b| {
        a.position
            .cmp(&b.position)
            .then_with(|| a.category_name.cmp(&b.category_name))
    });

    Ok(GuildChannelTree {
        guild_id: lease.guild_id().clone(),
        lease_epoch: lease.lease_epoch(),
        base_permissions: base.to_string(),
        has_view_audit_log,
        categories,
        orphan_threads,
    })
}

/// Errors produced when fetching guild channels, threads, roles, and member context via REST.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PermissionFetchError {
    #[error(transparent)]
    Firewall(#[from] FirewallViolation),

    #[error(transparent)]
    Client(#[from] ClientError),

    #[error("bot lost access to guild on '{endpoint}' (HTTP {status})")]
    AccessLost { endpoint: &'static str, status: u16 },

    #[error("Discord API request failed for '{endpoint}' with HTTP {status}")]
    UnexpectedHttpStatus { endpoint: &'static str, status: u16 },

    #[error("failed to parse Discord response from '{endpoint}': {reason}")]
    InvalidResponse {
        endpoint: &'static str,
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
struct ActiveThreadsPayload {
    #[serde(default)]
    threads: Vec<GuildChannel>,
}

#[derive(Debug, Deserialize)]
struct BotUserIdPayload {
    id: Snowflake,
}

#[derive(Debug, Deserialize)]
struct GuildMemberRolesPayload {
    #[serde(default)]
    roles: Vec<Snowflake>,
}

fn fetch_authorized_json<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    endpoint: &'static str,
    req: &AuthorizedRequest,
) -> Result<String, PermissionFetchError> {
    let resp = client.execute_authorized(lease, req)?;
    match resp.status {
        200..=299 => Ok(resp.body),
        401 | 403 | 404 => Err(PermissionFetchError::AccessLost {
            endpoint,
            status: resp.status,
        }),
        status => Err(PermissionFetchError::UnexpectedHttpStatus { endpoint, status }),
    }
}

/// Fetches guild channels, active threads, roles, and the bot's guild member roles through
/// `DiscordRestClient::execute_authorized` and computes the guild-scoped permission tree.
pub fn fetch_guild_channel_tree<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    expected_epoch: u64,
) -> Result<GuildChannelTree, PermissionFetchError> {
    lease.verify_epoch(expected_epoch)?;
    let guild_id = lease.guild_id().clone();

    let channels_body = fetch_authorized_json(
        client,
        lease,
        "/guilds/{guild_id}/channels",
        &AuthorizedRequest {
            method: HttpMethod::Get,
            route: "GET /guilds/{guild_id}/channels".to_string(),
            path: format!("/guilds/{guild_id}/channels"),
            major_param: MajorParam::Guild(guild_id.clone()),
            target_guild_id: Some(guild_id.clone()),
            expected_epoch,
            body: None,
            audit_log_reason: None,
        },
    )?;
    let channels: Vec<GuildChannel> = serde_json::from_str(&channels_body).map_err(|err| {
        PermissionFetchError::InvalidResponse {
            endpoint: "/guilds/{guild_id}/channels",
            reason: err.to_string(),
        }
    })?;

    let threads_body = fetch_authorized_json(
        client,
        lease,
        "/guilds/{guild_id}/threads/active",
        &AuthorizedRequest {
            method: HttpMethod::Get,
            route: "GET /guilds/{guild_id}/threads/active".to_string(),
            path: format!("/guilds/{guild_id}/threads/active"),
            major_param: MajorParam::Guild(guild_id.clone()),
            target_guild_id: Some(guild_id.clone()),
            expected_epoch,
            body: None,
            audit_log_reason: None,
        },
    )?;
    let active_threads: ActiveThreadsPayload =
        serde_json::from_str(&threads_body).map_err(|err| {
            PermissionFetchError::InvalidResponse {
                endpoint: "/guilds/{guild_id}/threads/active",
                reason: err.to_string(),
            }
        })?;

    let roles_body = fetch_authorized_json(
        client,
        lease,
        "/guilds/{guild_id}/roles",
        &AuthorizedRequest {
            method: HttpMethod::Get,
            route: "GET /guilds/{guild_id}/roles".to_string(),
            path: format!("/guilds/{guild_id}/roles"),
            major_param: MajorParam::Guild(guild_id.clone()),
            target_guild_id: Some(guild_id.clone()),
            expected_epoch,
            body: None,
            audit_log_reason: None,
        },
    )?;
    let roles: Vec<GuildRole> =
        serde_json::from_str(&roles_body).map_err(|err| PermissionFetchError::InvalidResponse {
            endpoint: "/guilds/{guild_id}/roles",
            reason: err.to_string(),
        })?;

    let me_body = fetch_authorized_json(
        client,
        lease,
        "/users/@me",
        &AuthorizedRequest {
            method: HttpMethod::Get,
            route: "GET /users/@me".to_string(),
            path: "/users/@me".to_string(),
            major_param: MajorParam::None,
            target_guild_id: None,
            expected_epoch,
            body: None,
            audit_log_reason: None,
        },
    )?;
    let bot_user: BotUserIdPayload =
        serde_json::from_str(&me_body).map_err(|err| PermissionFetchError::InvalidResponse {
            endpoint: "/users/@me",
            reason: err.to_string(),
        })?;

    let member_body = fetch_authorized_json(
        client,
        lease,
        "/guilds/{guild_id}/members/{user_id}",
        &AuthorizedRequest {
            method: HttpMethod::Get,
            route: "GET /guilds/{guild_id}/members/{user_id}".to_string(),
            path: format!("/guilds/{guild_id}/members/{}", bot_user.id),
            major_param: MajorParam::Guild(guild_id.clone()),
            target_guild_id: Some(guild_id),
            expected_epoch,
            body: None,
            audit_log_reason: None,
        },
    )?;
    let member_payload: GuildMemberRolesPayload =
        serde_json::from_str(&member_body).map_err(|err| {
            PermissionFetchError::InvalidResponse {
                endpoint: "/guilds/{guild_id}/members/{user_id}",
                reason: err.to_string(),
            }
        })?;

    let member = BotMemberContext {
        bot_user_id: bot_user.id,
        role_ids: member_payload.roles,
    };

    build_guild_channel_tree(lease, &channels, &active_threads.threads, &roles, &member)
        .map_err(PermissionFetchError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discord_core::lease::LeaseManager;
    use crate::discord_core::vault_registry::{CredentialStatus, ServerVault};
    use std::path::PathBuf;
    use zeroize::Zeroizing;

    const GUILD_A: &str = "18446744073709551615";
    const GUILD_B: &str = "987654321098765432";
    const APP_A: &str = "111222333444555666";
    const BOT_USER: &str = "555666777888999000";
    const ROLE_MOD: &str = "100000000000000001";
    const ROLE_READER: &str = "100000000000000002";
    const CAT_1: &str = "200000000000000001";
    const CHAN_GENERAL: &str = "300000000000000001";
    const THREAD_1: &str = "400000000000000001";
    const CHAN_FORUM: &str = "300000000000000099";

    fn sf(raw: &str) -> Result<Snowflake, String> {
        Snowflake::parse(raw).map_err(|e| e.to_string())
    }

    fn open_lease(guild_id: &str) -> Result<LeaseManager, String> {
        let mut mgr = LeaseManager::new();
        let vault = ServerVault {
            context_id: "ctx-perm".to_string(),
            guild_id: sf(guild_id)?,
            guild_name: "Perm Test".to_string(),
            bot_app_id: sf(APP_A)?,
            harvest_folder_name: format!("perm-test_{guild_id}"),
            harvest_base_dir: PathBuf::from("C:/vault/harvest"),
            audit_export_dir: PathBuf::from("C:/vault/audit"),
            credential_status: CredentialStatus::Present,
            enrolled_at_unix_ms: 1,
            token_rotated_at_unix_ms: 1,
        };
        mgr.open_lease(&vault, Zeroizing::new("a.b.c".to_string()))
            .map_err(|e| e.to_string())?;
        Ok(mgr)
    }

    #[test]
    fn combined_permission_bitmask_matches_exact_contract() {
        assert_eq!(MESSAGE_ERASER_PERMISSIONS, 17_180_992_512);
        assert_eq!(PERM_VIEW_AUDIT_LOG, 128);
        assert_eq!(COMBINED_BOT_PERMISSIONS, 17_180_992_640);
    }

    #[test]
    fn overwrite_precedence_applies_everyone_roles_then_member() -> Result<(), String> {
        let mgr = open_lease(GUILD_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;

        let roles = vec![
            GuildRole {
                id: sf(GUILD_A)?,
                permissions: PERM_VIEW_CHANNEL,
            },
            GuildRole {
                id: sf(ROLE_MOD)?,
                permissions: PERM_READ_MESSAGE_HISTORY,
            },
            GuildRole {
                id: sf(ROLE_READER)?,
                permissions: 0,
            },
        ];
        let member = BotMemberContext {
            bot_user_id: sf(BOT_USER)?,
            role_ids: vec![sf(ROLE_MOD)?, sf(ROLE_READER)?],
        };

        let channel = GuildChannel {
            id: sf(CHAN_GENERAL)?,
            guild_id: sf(GUILD_A)?,
            name: "general".to_string(),
            channel_type: CHANNEL_TYPE_GUILD_TEXT,
            parent_id: Some(sf(CAT_1)?),
            position: 1,
            permission_overwrites: vec![
                // @everyone denies VIEW_CHANNEL and MANAGE_MESSAGES.
                PermissionOverwrite {
                    id: sf(GUILD_A)?,
                    kind: OverwriteKind::Role,
                    allow: 0,
                    deny: PERM_VIEW_CHANNEL | PERM_MANAGE_MESSAGES,
                },
                // ROLE_READER denies READ_MESSAGE_HISTORY, while ROLE_MOD allows VIEW_CHANNEL
                // and MANAGE_MESSAGES; role allow union beats role deny union!
                PermissionOverwrite {
                    id: sf(ROLE_READER)?,
                    kind: OverwriteKind::Role,
                    allow: 0,
                    deny: PERM_READ_MESSAGE_HISTORY | PERM_MANAGE_MESSAGES,
                },
                PermissionOverwrite {
                    id: sf(ROLE_MOD)?,
                    kind: OverwriteKind::Role,
                    allow: PERM_VIEW_CHANNEL | PERM_MANAGE_MESSAGES,
                    deny: 0,
                },
                // Member overwrite re-allows READ_MESSAGE_HISTORY explicitly.
                PermissionOverwrite {
                    id: sf(BOT_USER)?,
                    kind: OverwriteKind::Member,
                    allow: PERM_READ_MESSAGE_HISTORY,
                    deny: 0,
                },
            ],
        };

        let report = evaluate_channel_permissions(lease, &channel, None, &roles, &member)
            .map_err(|e| e.to_string())?;
        assert!(report.can_view_channel);
        assert!(report.can_read_history);
        assert!(report.can_manage_messages);
        assert!(report.missing_for_scan.is_empty());
        assert!(report.missing_for_purge.is_empty());
        Ok(())
    }

    #[test]
    fn administrator_bypasses_all_channel_denies() -> Result<(), String> {
        let mgr = open_lease(GUILD_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let roles = vec![GuildRole {
            id: sf(ROLE_MOD)?,
            permissions: PERM_ADMINISTRATOR,
        }];
        let member = BotMemberContext {
            bot_user_id: sf(BOT_USER)?,
            role_ids: vec![sf(ROLE_MOD)?],
        };
        let channel = GuildChannel {
            id: sf(CHAN_GENERAL)?,
            guild_id: sf(GUILD_A)?,
            name: "locked".to_string(),
            channel_type: CHANNEL_TYPE_GUILD_TEXT,
            parent_id: None,
            position: 0,
            permission_overwrites: vec![PermissionOverwrite {
                id: sf(BOT_USER)?,
                kind: OverwriteKind::Member,
                allow: 0,
                deny: PERM_VIEW_CHANNEL | PERM_READ_MESSAGE_HISTORY | PERM_MANAGE_MESSAGES,
            }],
        };

        let report = evaluate_channel_permissions(lease, &channel, None, &roles, &member)
            .map_err(|e| e.to_string())?;
        assert!(report.is_administrator);
        assert!(report.can_view_channel);
        assert!(report.can_read_history);
        assert!(report.can_manage_messages);
        assert!(report.can_manage_threads);
        assert!(report.missing_for_purge.is_empty());
        Ok(())
    }

    #[test]
    fn missing_view_channel_blocks_scan_and_purge_flags_and_threads_inherit_parent(
    ) -> Result<(), String> {
        let mgr = open_lease(GUILD_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let roles = vec![GuildRole {
            id: sf(GUILD_A)?,
            permissions: PERM_VIEW_CHANNEL | PERM_READ_MESSAGE_HISTORY | PERM_MANAGE_MESSAGES,
        }];
        let member = BotMemberContext {
            bot_user_id: sf(BOT_USER)?,
            role_ids: Vec::new(),
        };

        let parent = GuildChannel {
            id: sf(CHAN_GENERAL)?,
            guild_id: sf(GUILD_A)?,
            name: "secret".to_string(),
            channel_type: CHANNEL_TYPE_GUILD_TEXT,
            parent_id: Some(sf(CAT_1)?),
            position: 0,
            permission_overwrites: vec![PermissionOverwrite {
                id: sf(GUILD_A)?,
                kind: OverwriteKind::Role,
                allow: 0,
                deny: PERM_VIEW_CHANNEL,
            }],
        };
        let thread = GuildChannel {
            id: sf(THREAD_1)?,
            guild_id: sf(GUILD_A)?,
            name: "secret-thread".to_string(),
            channel_type: CHANNEL_TYPE_PUBLIC_THREAD,
            parent_id: Some(sf(CHAN_GENERAL)?),
            position: 0,
            permission_overwrites: Vec::new(),
        };

        let report = evaluate_channel_permissions(lease, &thread, Some(&parent), &roles, &member)
            .map_err(|e| e.to_string())?;
        assert!(!report.can_view_channel);
        assert!(!report.can_read_history);
        assert!(!report.can_manage_messages);
        assert_eq!(
            report
                .inherited_from_parent_id
                .as_ref()
                .map(Snowflake::as_str),
            Some(CHAN_GENERAL)
        );
        assert_eq!(
            report.missing_for_scan,
            vec!["VIEW_CHANNEL", "READ_MESSAGE_HISTORY"]
        );
        assert_eq!(
            report.missing_for_purge,
            vec!["VIEW_CHANNEL", "READ_MESSAGE_HISTORY", "MANAGE_MESSAGES"]
        );
        Ok(())
    }

    #[test]
    fn channel_tree_groups_categories_attaches_threads_and_rejects_foreign_guild(
    ) -> Result<(), String> {
        let mgr = open_lease(GUILD_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let roles = vec![GuildRole {
            id: sf(GUILD_A)?,
            permissions: COMBINED_BOT_PERMISSIONS,
        }];
        let member = BotMemberContext {
            bot_user_id: sf(BOT_USER)?,
            role_ids: Vec::new(),
        };

        let channels = vec![
            GuildChannel {
                id: sf(CAT_1)?,
                guild_id: sf(GUILD_A)?,
                name: "General".to_string(),
                channel_type: CHANNEL_TYPE_GUILD_CATEGORY,
                parent_id: None,
                position: 0,
                permission_overwrites: Vec::new(),
            },
            GuildChannel {
                id: sf(CHAN_GENERAL)?,
                guild_id: sf(GUILD_A)?,
                name: "chat".to_string(),
                channel_type: CHANNEL_TYPE_GUILD_TEXT,
                parent_id: Some(sf(CAT_1)?),
                position: 1,
                permission_overwrites: Vec::new(),
            },
            GuildChannel {
                id: sf(CHAN_FORUM)?,
                guild_id: sf(GUILD_A)?,
                name: "forum".to_string(),
                channel_type: CHANNEL_TYPE_GUILD_FORUM,
                parent_id: Some(sf(CAT_1)?),
                position: 2,
                permission_overwrites: Vec::new(),
            },
        ];
        let threads = vec![
            GuildChannel {
                id: sf(THREAD_1)?,
                guild_id: sf(GUILD_A)?,
                name: "active-discussion".to_string(),
                channel_type: CHANNEL_TYPE_PUBLIC_THREAD,
                parent_id: Some(sf(CHAN_GENERAL)?),
                position: 0,
                permission_overwrites: Vec::new(),
            },
            GuildChannel {
                id: sf("400000000000000002")?,
                guild_id: sf(GUILD_A)?,
                name: "forum-post".to_string(),
                channel_type: CHANNEL_TYPE_PUBLIC_THREAD,
                parent_id: Some(sf(CHAN_FORUM)?),
                position: 0,
                permission_overwrites: Vec::new(),
            },
        ];

        let tree = build_guild_channel_tree(lease, &channels, &threads, &roles, &member)
            .map_err(|e| e.to_string())?;
        assert!(tree.has_view_audit_log);
        assert_eq!(tree.categories.len(), 1);
        assert_eq!(tree.categories[0].category_name, "General");
        assert_eq!(tree.categories[0].channels.len(), 1);
        assert_eq!(tree.categories[0].channels[0].threads.len(), 1);
        assert_eq!(tree.orphan_threads.len(), 1);
        assert_eq!(tree.orphan_threads[0].thread.name, "forum-post");

        // Foreign guild in thread list must fail closed.
        let mut foreign_threads = threads;
        foreign_threads[0].guild_id = sf(GUILD_B)?;
        let err = build_guild_channel_tree(lease, &channels, &foreign_threads, &roles, &member);
        assert!(matches!(err, Err(FirewallViolation::ForeignGuild { .. })));
        Ok(())
    }

    #[test]
    fn permission_bitmask_serializes_as_decimal_string_and_rejects_numbers() -> Result<(), String> {
        let role = GuildRole {
            id: sf(GUILD_A)?,
            permissions: COMBINED_BOT_PERMISSIONS,
        };
        let json = serde_json::to_string(&role).map_err(|e| e.to_string())?;
        assert_eq!(
            json,
            format!(r#"{{"id":"{GUILD_A}","permissions":"17180992640"}}"#)
        );

        let numeric_err = serde_json::from_str::<GuildRole>(&format!(
            r#"{{"id":"{GUILD_A}","permissions":17180992640}}"#
        ));
        assert!(numeric_err.is_err());
        Ok(())
    }

    #[test]
    fn discord_v10_wire_payload_deserializes_integer_type_and_overwrite_discriminators(
    ) -> Result<(), String> {
        let v10_channel_json = format!(
            r#"{{
                "id": "{CHAN_GENERAL}",
                "guild_id": "{GUILD_A}",
                "name": "voice-lounge",
                "type": 2,
                "parent_id": "{CAT_1}",
                "position": 3,
                "permission_overwrites": [
                    {{"id": "{GUILD_A}", "type": 0, "allow": "1024", "deny": "1048576"}},
                    {{"id": "{BOT_USER}", "type": 1, "allow": "1048576", "deny": "0"}}
                ]
            }}"#
        );
        let ch: GuildChannel =
            serde_json::from_str(&v10_channel_json).map_err(|e| e.to_string())?;
        assert_eq!(ch.channel_type, CHANNEL_TYPE_GUILD_VOICE);
        assert_eq!(ch.permission_overwrites.len(), 2);
        assert_eq!(ch.permission_overwrites[0].kind, OverwriteKind::Role);
        assert_eq!(ch.permission_overwrites[0].deny, PERM_CONNECT);
        assert_eq!(ch.permission_overwrites[1].kind, OverwriteKind::Member);
        assert_eq!(ch.permission_overwrites[1].allow, PERM_CONNECT);

        // Invalid Discord overwrite type discriminator must be rejected.
        let bad_ow = format!(r#"{{"id":"{GUILD_A}","type":99,"allow":"0","deny":"0"}}"#);
        assert!(serde_json::from_str::<PermissionOverwrite>(&bad_ow).is_err());
        Ok(())
    }

    #[test]
    fn voice_and_stage_channels_require_connect_permission_unless_administrator(
    ) -> Result<(), String> {
        let mgr = open_lease(GUILD_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;
        let roles = vec![GuildRole {
            id: sf(GUILD_A)?,
            permissions: PERM_VIEW_CHANNEL | PERM_READ_MESSAGE_HISTORY | PERM_MANAGE_MESSAGES,
        }];
        let member = BotMemberContext {
            bot_user_id: sf(BOT_USER)?,
            role_ids: Vec::new(),
        };

        for channel_type in [CHANNEL_TYPE_GUILD_VOICE, CHANNEL_TYPE_GUILD_STAGE_VOICE] {
            let voice = GuildChannel {
                id: sf(CHAN_GENERAL)?,
                guild_id: sf(GUILD_A)?,
                name: "voice-chat".to_string(),
                channel_type,
                parent_id: None,
                position: 0,
                permission_overwrites: Vec::new(),
            };
            let report = evaluate_channel_permissions(lease, &voice, None, &roles, &member)
                .map_err(|e| e.to_string())?;
            assert!(report.can_view_channel);
            assert!(!report.can_read_history);
            assert!(!report.can_manage_messages);
            assert!(report.missing_for_scan.contains(&"CONNECT".to_string()));
            assert!(report.missing_for_purge.contains(&"CONNECT".to_string()));

            // Granting CONNECT unlocks scan and purge.
            let mut voice_with_connect = voice;
            voice_with_connect
                .permission_overwrites
                .push(PermissionOverwrite {
                    id: sf(BOT_USER)?,
                    kind: OverwriteKind::Member,
                    allow: PERM_CONNECT,
                    deny: 0,
                });
            let ok_report =
                evaluate_channel_permissions(lease, &voice_with_connect, None, &roles, &member)
                    .map_err(|e| e.to_string())?;
            assert!(ok_report.can_read_history);
            assert!(ok_report.can_manage_messages);
            assert!(ok_report.missing_for_scan.is_empty());
            assert!(ok_report.missing_for_purge.is_empty());
        }
        Ok(())
    }

    #[test]
    fn fetch_guild_channel_tree_parses_v10_rest_responses_under_active_lease() -> Result<(), String>
    {
        use crate::discord_core::client::{
            Clock, GovernorConfig, HttpRequest, HttpResponse, HttpTransport, TransportError,
        };
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        #[derive(Clone)]
        struct FixedClock(Instant);
        impl Clock for FixedClock {
            fn now(&self) -> Instant {
                self.0
            }
            fn sleep(&self, _d: Duration) {}
        }

        #[derive(Clone, Default)]
        struct QueueTransport(Arc<Mutex<VecDeque<(u16, String)>>>);
        impl QueueTransport {
            fn push(&self, status: u16, body: String) {
                if let Ok(mut g) = self.0.lock() {
                    g.push_back((status, body));
                }
            }
        }
        impl HttpTransport for QueueTransport {
            fn execute(&self, _req: &HttpRequest) -> Result<HttpResponse, TransportError> {
                let (status, body) = self
                    .0
                    .lock()
                    .map_err(|_| TransportError::Connection("poisoned".to_string()))?
                    .pop_front()
                    .unwrap_or((404, "{}".to_string()));
                Ok(HttpResponse {
                    status,
                    headers: Vec::new(),
                    body,
                })
            }
        }

        let mgr = open_lease(GUILD_A)?;
        let lease = mgr.active_lease().map_err(|e| e.to_string())?;

        let transport = QueueTransport::default();
        // 1. GET /guilds/{id}/channels
        transport.push(
            200,
            format!(
                r#"[
                    {{"id":"{CAT_1}","guild_id":"{GUILD_A}","name":"Main","type":4,"position":0}},
                    {{"id":"{CHAN_GENERAL}","guild_id":"{GUILD_A}","name":"voice-text","type":2,"parent_id":"{CAT_1}","position":1,"permission_overwrites":[{{"id":"{GUILD_A}","type":0,"allow":"0","deny":"1048576"}}]}}
                ]"#
            ),
        );
        // 2. GET /guilds/{id}/threads/active
        transport.push(200, r#"{"threads":[],"members":[]}"#.to_string());
        // 3. GET /guilds/{id}/roles
        transport.push(
            200,
            format!(r#"[{{"id":"{GUILD_A}","permissions":"17180992640"}}]"#),
        );
        // 4. GET /users/@me
        transport.push(200, format!(r#"{{"id":"{BOT_USER}"}}"#));
        // 5. GET /guilds/{id}/members/{bot_user}
        transport.push(200, r#"{"roles":[]}"#.to_string());

        let client = DiscordRestClient::new(
            transport,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )
        .map_err(|e| e.to_string())?;

        let tree = fetch_guild_channel_tree(&client, lease, lease.lease_epoch())
            .map_err(|e| e.to_string())?;
        assert_eq!(tree.guild_id.as_str(), GUILD_A);
        assert_eq!(tree.categories.len(), 1);
        assert_eq!(tree.categories[0].channels.len(), 1);
        let voice_perms = &tree.categories[0].channels[0].permissions;
        assert!(!voice_perms.can_read_history);
        assert!(voice_perms
            .missing_for_scan
            .contains(&"CONNECT".to_string()));
        Ok(())
    }

    #[test]
    fn guild_channel_deserializes_null_and_omitted_name_as_empty_string() -> Result<(), String> {
        let null_name_json = format!(
            r#"{{"id":"{CHAN_GENERAL}","guild_id":"{GUILD_A}","name":null,"type":0,"position":1}}"#
        );
        let null_chan: GuildChannel =
            serde_json::from_str(&null_name_json).map_err(|e| e.to_string())?;
        assert_eq!(null_chan.name, "");

        let omitted_name_json =
            format!(r#"{{"id":"{CHAN_GENERAL}","guild_id":"{GUILD_A}","type":0,"position":1}}"#);
        let omitted_chan: GuildChannel =
            serde_json::from_str(&omitted_name_json).map_err(|e| e.to_string())?;
        assert_eq!(omitted_chan.name, "");
        Ok(())
    }
}
