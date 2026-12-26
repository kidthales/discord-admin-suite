//! `&ContextLease`-scoped Discord Audit Log entity resolver and plain-English diff formatter.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - Every query and decode pass asserts `guild_id == lease.guild_id` and `expected_epoch ==
//!   lease.lease_epoch` via `ContextLease`, failing closed with `FirewallViolation`.
//! - Embedded `webhooks`, `threads`, and caller-supplied `guild_channels` carrying a foreign
//!   `guild_id` fail closed with `FirewallViolation::ForeignGuild` so cross-server names can
//!   never leak into another server's audit timeline.
//! - All 64-bit Discord Snowflakes and permission bitmasks serialize strictly as decimal strings.

use crate::discord_core::client::{
    AuthorizedRequest, ClientError, Clock, DiscordRestClient, HttpMethod, HttpTransport, MajorParam,
};
use crate::discord_core::harvester::unix_ms_to_utc;
use crate::discord_core::lease::{ContextLease, FirewallViolation};
use crate::discord_core::permissions::GuildChannel;
use crate::discord_core::snowflake::{snowflake_to_timestamp_ms, SnowflakeError};
use crate::discord_core::vault_registry::{
    slugify_guild_name, validate_dir_path, ServerVault, Snowflake, VaultError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, PathBuf};
use thiserror::Error;
use uuid::Uuid;

/// Current on-disk schema version for provenance-stamped audit log JSON exports.
pub const AUDIT_EXPORT_SCHEMA_VERSION: u32 = 1;

/// Default number of audit log entries requested per page.
pub const DEFAULT_AUDIT_PAGE_LIMIT: u8 = 50;

/// Maximum number of audit log entries returned by Discord REST API v10 per page.
pub const MAX_AUDIT_PAGE_LIMIT: u8 = 100;

/// Grouped audit log filter categories exposed in the workbench UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActionCategory {
    All,
    MessagesAndPins,
    MembersAndBans,
    RolesAndPermissions,
    ChannelsAndThreads,
    BotsAndWebhooks,
    Other,
}

impl AuditActionCategory {
    /// Human-readable category label for pills and exports.
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::MessagesAndPins => "Messages & Pins",
            Self::MembersAndBans => "Members & Bans",
            Self::RolesAndPermissions => "Roles & Permissions",
            Self::ChannelsAndThreads => "Channels & Threads",
            Self::BotsAndWebhooks => "Bots & Webhooks",
            Self::Other => "Other",
        }
    }

    /// Maps a Discord API v10 numeric `action_type` to its logical category.
    pub fn from_action_type(action_type: u16) -> Self {
        match action_type {
            72..=75 => Self::MessagesAndPins,
            20..=27 => Self::MembersAndBans,
            13..=15 | 30..=32 => Self::RolesAndPermissions,
            1 | 10..=12 | 40..=42 | 110..=112 => Self::ChannelsAndThreads,
            28 | 50..=52 | 80..=82 | 121 => Self::BotsAndWebhooks,
            _ => Self::Other,
        }
    }

    /// Returns `true` when `action_type` belongs to this category (`All` matches everything).
    pub fn matches_action_type(self, action_type: u16) -> bool {
        match self {
            Self::All => true,
            category => Self::from_action_type(action_type) == category,
        }
    }
}

/// Returns a concise plain-English label for a Discord Audit Log `action_type`.
pub fn action_type_label(action_type: u16) -> String {
    let label = match action_type {
        1 => "Server Updated",
        10 => "Channel Created",
        11 => "Channel Updated",
        12 => "Channel Deleted",
        13 => "Channel Permission Overwrite Created",
        14 => "Channel Permission Overwrite Updated",
        15 => "Channel Permission Overwrite Deleted",
        20 => "Member Kicked",
        21 => "Members Pruned",
        22 => "Member Banned",
        23 => "Member Unbanned",
        24 => "Member Updated",
        25 => "Member Roles Updated",
        26 => "Member Moved",
        27 => "Member Disconnected",
        28 => "Bot Added",
        30 => "Role Created",
        31 => "Role Updated",
        32 => "Role Deleted",
        40 => "Invite Created",
        41 => "Invite Updated",
        42 => "Invite Deleted",
        50 => "Webhook Created",
        51 => "Webhook Updated",
        52 => "Webhook Deleted",
        72 => "Message Deleted",
        73 => "Messages Bulk Deleted",
        74 => "Message Pinned",
        75 => "Message Unpinned",
        80 => "Integration Created",
        81 => "Integration Updated",
        82 => "Integration Deleted",
        110 => "Thread Created",
        111 => "Thread Updated",
        112 => "Thread Deleted",
        121 => "Command Permissions Updated",
        other => return format!("Audit Action #{other}"),
    };
    label.to_string()
}

/// User entry bundled inside `GET /guilds/{guild_id}/audit-logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditUser {
    pub id: Snowflake,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub global_name: Option<String>,
    #[serde(default)]
    pub discriminator: Option<String>,
    #[serde(default)]
    pub bot: bool,
}

impl AuditUser {
    /// Returns the preferred human-readable display name.
    pub fn display_name(&self) -> String {
        if let Some(global) = &self.global_name {
            let trimmed = global.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let username = self.username.trim();
        if !username.is_empty() {
            return username.to_string();
        }
        format!("user:{}", self.id)
    }
}

/// Webhook entry bundled inside `GET /guilds/{guild_id}/audit-logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditWebhook {
    pub id: Snowflake,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub channel_id: Option<Snowflake>,
    #[serde(default)]
    pub guild_id: Option<Snowflake>,
}

/// Thread channel entry bundled inside `GET /guilds/{guild_id}/audit-logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditThread {
    pub id: Snowflake,
    #[serde(default)]
    pub guild_id: Option<Snowflake>,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub channel_type: u8,
    #[serde(default)]
    pub parent_id: Option<Snowflake>,
}

/// Raw `changes[]` entry on a Discord Audit Log item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawAuditLogChange {
    pub key: String,
    #[serde(default)]
    pub old_value: Option<Value>,
    #[serde(default)]
    pub new_value: Option<Value>,
}

/// Raw `options` metadata on a Discord Audit Log item.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RawAuditEntryInfo {
    #[serde(default)]
    pub channel_id: Option<Snowflake>,
    #[serde(default)]
    pub message_id: Option<Snowflake>,
    #[serde(default)]
    pub count: Option<String>,
    #[serde(default)]
    pub delete_member_days: Option<String>,
    #[serde(default)]
    pub members_removed: Option<String>,
    #[serde(default)]
    pub role_name: Option<String>,
    #[serde(rename = "type", default)]
    pub overwrite_type: Option<String>,
    #[serde(default)]
    pub id: Option<Snowflake>,
    #[serde(default)]
    pub integration_type: Option<String>,
    #[serde(default)]
    pub application_id: Option<Snowflake>,
}

/// Raw entry inside `GuildAuditLogResponse::audit_log_entries`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawAuditLogEntry {
    pub id: Snowflake,
    pub action_type: u16,
    #[serde(default)]
    pub user_id: Option<Snowflake>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub changes: Vec<RawAuditLogChange>,
    #[serde(default)]
    pub options: Option<RawAuditEntryInfo>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Raw Discord API v10 response from `GET /guilds/{guild_id}/audit-logs`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GuildAuditLogResponse {
    #[serde(default)]
    pub audit_log_entries: Vec<RawAuditLogEntry>,
    #[serde(default)]
    pub users: Vec<AuditUser>,
    #[serde(default)]
    pub webhooks: Vec<AuditWebhook>,
    #[serde(default)]
    pub threads: Vec<AuditThread>,
}

/// Entity classification for resolved actor/target/channel references.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedEntityKind {
    User,
    Webhook,
    Thread,
    Channel,
    Role,
    Message,
    Guild,
    Unknown,
}

/// Human-readable resolved entity reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedEntity {
    pub id: Option<String>,
    pub kind: ResolvedEntityKind,
    pub display_name: String,
    pub is_bot: bool,
}

/// Typed representation of a single before/after value inside `changes[]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditDiffValue {
    None,
    Text {
        value: String,
    },
    Bool {
        value: bool,
    },
    Integer {
        value: i64,
    },
    Unsigned {
        value: u64,
    },
    Float {
        value: f64,
    },
    PermissionBitmask {
        raw: String,
    },
    ColorHex {
        value: String,
    },
    EntityRef {
        id: String,
        display_name: String,
        entity_kind: ResolvedEntityKind,
    },
    List {
        items: Vec<String>,
    },
    Json {
        value: String,
    },
}

impl AuditDiffValue {
    /// Returns `true` when the value represents an absent/null field.
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Formats the typed value as concise plain text for summaries and exports.
    pub fn to_plain_text(&self) -> String {
        match self {
            Self::None => "(none)".to_string(),
            Self::Text { value } => value.clone(),
            Self::Bool { value } => value.to_string(),
            Self::Integer { value } => value.to_string(),
            Self::Unsigned { value } => value.to_string(),
            Self::Float { value } => value.to_string(),
            Self::PermissionBitmask { raw } => format!("mask:{raw}"),
            Self::ColorHex { value } => value.clone(),
            Self::EntityRef { display_name, .. } => display_name.clone(),
            Self::List { items } => {
                if items.is_empty() {
                    "(empty)".to_string()
                } else {
                    items.join(", ")
                }
            }
            Self::Json { value } => value.clone(),
        }
    }
}

/// Formatted before/after diff item for an audit log entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditChangeDiff {
    pub key: String,
    pub label: String,
    pub old_value: AuditDiffValue,
    pub new_value: AuditDiffValue,
    pub summary: String,
}

/// Selectable actor option derived from the resolved audit log page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActorOption {
    pub id: Snowflake,
    pub display_name: String,
    pub username: String,
    pub is_bot: bool,
}

/// Fully resolved, lease-scoped Discord audit log entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedAuditEntry {
    pub id: Snowflake,
    pub guild_id: Snowflake,
    pub timestamp_ms: u64,
    pub action_type: u16,
    pub action_label: String,
    pub category: AuditActionCategory,
    pub actor: Option<ResolvedEntity>,
    pub target: Option<ResolvedEntity>,
    pub channel: Option<ResolvedEntity>,
    pub summary: String,
    pub reason: Option<String>,
    pub message_id: Option<Snowflake>,
    pub count: Option<u64>,
    pub changes: Vec<AuditChangeDiff>,
}

/// Paginated, decoded audit log payload scoped strictly to a single active guild lease.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedAuditLogPage {
    pub guild_id: Snowflake,
    pub entries: Vec<DecodedAuditEntry>,
    pub actors: Vec<AuditActorOption>,
    pub next_before: Option<Snowflake>,
    pub has_more: bool,
}

/// Parameters for a `&ContextLease`-scoped audit log query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogQuery {
    pub guild_id: Snowflake,
    pub expected_epoch: u64,
    pub user_id: Option<Snowflake>,
    pub action_type: Option<u16>,
    pub category: Option<AuditActionCategory>,
    pub before: Option<Snowflake>,
    pub limit: u8,
}

impl AuditLogQuery {
    /// Creates a default page-1 audit log query bound to `guild_id` and `expected_epoch`.
    pub fn new(guild_id: Snowflake, expected_epoch: u64) -> Self {
        Self {
            guild_id,
            expected_epoch,
            user_id: None,
            action_type: None,
            category: None,
            before: None,
            limit: DEFAULT_AUDIT_PAGE_LIMIT,
        }
    }
}

/// Errors produced by `&ContextLease`-scoped audit log fetching and decoding.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditError {
    #[error(transparent)]
    Firewall(#[from] FirewallViolation),

    #[error(transparent)]
    Client(#[from] ClientError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error(transparent)]
    Snowflake(#[from] SnowflakeError),

    #[error("audit page limit {limit} is invalid; expected 1..={MAX_AUDIT_PAGE_LIMIT}")]
    InvalidPageSize { limit: u8 },

    #[error("Discord API route '{route}' returned unexpected HTTP {status}: {body}")]
    HttpStatus {
        route: String,
        status: u16,
        body: String,
    },

    #[error("failed to parse Discord API response for route '{route}': {reason}")]
    InvalidResponse { route: String, reason: String },

    #[error("audit export path escaped configured directory: '{path}'")]
    PathEscape { path: String },

    #[error("audit export I/O error: {0}")]
    Io(String),

    #[error("audit export serialization error: {0}")]
    Serialization(String),
}

struct EntityIndex<'a> {
    users: HashMap<&'a str, &'a AuditUser>,
    webhooks: HashMap<&'a str, &'a AuditWebhook>,
    threads: HashMap<&'a str, &'a AuditThread>,
    channels: HashMap<&'a str, &'a GuildChannel>,
}

impl<'a> EntityIndex<'a> {
    fn build_checked(
        lease: &ContextLease,
        raw: &'a GuildAuditLogResponse,
        guild_channels: &'a [GuildChannel],
    ) -> Result<Self, FirewallViolation> {
        let mut users = HashMap::with_capacity(raw.users.len());
        for user in &raw.users {
            users.insert(user.id.as_str(), user);
        }

        let mut webhooks = HashMap::with_capacity(raw.webhooks.len());
        for webhook in &raw.webhooks {
            if let Some(guild_id) = &webhook.guild_id {
                lease.verify_guild(guild_id)?;
            }
            webhooks.insert(webhook.id.as_str(), webhook);
        }

        let mut threads = HashMap::with_capacity(raw.threads.len());
        for thread in &raw.threads {
            if let Some(guild_id) = &thread.guild_id {
                lease.verify_guild(guild_id)?;
            }
            threads.insert(thread.id.as_str(), thread);
        }

        let mut channels = HashMap::with_capacity(guild_channels.len());
        for channel in guild_channels {
            lease.verify_guild(&channel.guild_id)?;
            channels.insert(channel.id.as_str(), channel);
        }

        Ok(Self {
            users,
            webhooks,
            threads,
            channels,
        })
    }

    fn resolve_user(&self, id: &Snowflake) -> ResolvedEntity {
        if let Some(user) = self.users.get(id.as_str()) {
            ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::User,
                display_name: user.display_name(),
                is_bot: user.bot,
            }
        } else {
            ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::User,
                display_name: format!("User {id}"),
                is_bot: false,
            }
        }
    }

    fn resolve_channel_or_thread(&self, id: &str) -> ResolvedEntity {
        if let Some(channel) = self.channels.get(id) {
            let display = if channel.name.trim().is_empty() {
                format!("#{id}")
            } else {
                format!("#{}", channel.name.trim())
            };
            return ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::Channel,
                display_name: display,
                is_bot: false,
            };
        }
        if let Some(thread) = self.threads.get(id) {
            let display = if thread.name.trim().is_empty() {
                format!("Thread {id}")
            } else {
                format!("#{}", thread.name.trim())
            };
            return ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::Thread,
                display_name: display,
                is_bot: false,
            };
        }
        ResolvedEntity {
            id: Some(id.to_string()),
            kind: ResolvedEntityKind::Channel,
            display_name: format!("#{id}"),
            is_bot: false,
        }
    }

    fn resolve_target(&self, entry: &RawAuditLogEntry) -> Option<ResolvedEntity> {
        let target_id = entry.target_id.as_deref()?;
        if let Some(user) = self.users.get(target_id) {
            return Some(ResolvedEntity {
                id: Some(target_id.to_string()),
                kind: ResolvedEntityKind::User,
                display_name: user.display_name(),
                is_bot: user.bot,
            });
        }
        if let Some(webhook) = self.webhooks.get(target_id) {
            let name = webhook.name.trim();
            return Some(ResolvedEntity {
                id: Some(target_id.to_string()),
                kind: ResolvedEntityKind::Webhook,
                display_name: if name.is_empty() {
                    format!("Webhook {target_id}")
                } else {
                    name.to_string()
                },
                is_bot: true,
            });
        }
        if let Some(thread) = self.threads.get(target_id) {
            let name = thread.name.trim();
            return Some(ResolvedEntity {
                id: Some(target_id.to_string()),
                kind: ResolvedEntityKind::Thread,
                display_name: if name.is_empty() {
                    format!("Thread {target_id}")
                } else {
                    format!("#{name}")
                },
                is_bot: false,
            });
        }
        if let Some(channel) = self.channels.get(target_id) {
            let name = channel.name.trim();
            return Some(ResolvedEntity {
                id: Some(target_id.to_string()),
                kind: ResolvedEntityKind::Channel,
                display_name: if name.is_empty() {
                    format!("#{target_id}")
                } else {
                    format!("#{name}")
                },
                is_bot: false,
            });
        }

        // Fall back to action-type hint + options metadata when target object is not embedded.
        let (kind, display_name) = match entry.action_type {
            1 => (ResolvedEntityKind::Guild, format!("Server {target_id}")),
            10..=15 => (ResolvedEntityKind::Channel, format!("#{target_id}")),
            30..=32 => {
                let role_name = entry
                    .options
                    .as_ref()
                    .and_then(|o| o.role_name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match role_name {
                    Some(name) => (ResolvedEntityKind::Role, format!("@{name}")),
                    None => (ResolvedEntityKind::Role, format!("Role {target_id}")),
                }
            }
            50..=52 => (ResolvedEntityKind::Webhook, format!("Webhook {target_id}")),
            72..=75 => (ResolvedEntityKind::User, format!("User {target_id}")),
            110..=112 => (ResolvedEntityKind::Thread, format!("Thread {target_id}")),
            _ => (ResolvedEntityKind::Unknown, format!("ID {target_id}")),
        };

        Some(ResolvedEntity {
            id: Some(target_id.to_string()),
            kind,
            display_name,
            is_bot: false,
        })
    }

    fn resolve_entity_ref(&self, id: &str) -> Option<ResolvedEntity> {
        if let Some(user) = self.users.get(id) {
            return Some(ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::User,
                display_name: user.display_name(),
                is_bot: user.bot,
            });
        }
        if let Some(channel) = self.channels.get(id) {
            let name = channel.name.trim();
            return Some(ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::Channel,
                display_name: if name.is_empty() {
                    format!("#{id}")
                } else {
                    format!("#{name}")
                },
                is_bot: false,
            });
        }
        if let Some(thread) = self.threads.get(id) {
            let name = thread.name.trim();
            return Some(ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::Thread,
                display_name: if name.is_empty() {
                    format!("Thread {id}")
                } else {
                    format!("#{name}")
                },
                is_bot: false,
            });
        }
        if let Some(webhook) = self.webhooks.get(id) {
            let name = webhook.name.trim();
            return Some(ResolvedEntity {
                id: Some(id.to_string()),
                kind: ResolvedEntityKind::Webhook,
                display_name: if name.is_empty() {
                    format!("Webhook {id}")
                } else {
                    name.to_string()
                },
                is_bot: true,
            });
        }
        None
    }
}

fn change_key_label(key: &str) -> String {
    let label = match key {
        "name" => "Name",
        "topic" => "Topic",
        "nsfw" => "NSFW",
        "rate_limit_per_user" => "Slowmode (seconds)",
        "position" => "Position",
        "bitrate" => "Bitrate",
        "user_limit" => "User Limit",
        "color" => "Color",
        "hoist" => "Display Separately",
        "mentionable" => "Mentionable",
        "permissions" => "Permissions",
        "allow" => "Allowed Permissions",
        "deny" => "Denied Permissions",
        "nick" => "Nickname",
        "mute" => "Server Muted",
        "deaf" => "Server Deafened",
        "channel_id" => "Channel",
        "parent_id" => "Parent Channel",
        "owner_id" => "Owner",
        "archived" => "Archived",
        "locked" => "Locked",
        "auto_archive_duration" => "Auto-Archive Duration (min)",
        "communication_disabled_until" => "Timeout Until",
        "$add" => "Roles Added",
        "$remove" => "Roles Removed",
        other => return other.replace('_', " "),
    };
    label.to_string()
}

fn format_diff_value(key: &str, value: Option<&Value>, index: &EntityIndex<'_>) -> AuditDiffValue {
    let Some(val) = value else {
        return AuditDiffValue::None;
    };
    match val {
        Value::Null => AuditDiffValue::None,
        Value::Bool(b) => AuditDiffValue::Bool { value: *b },
        Value::Number(num) => {
            if key == "color" {
                if let Some(rgb) = num.as_u64() {
                    return AuditDiffValue::ColorHex {
                        value: format!("#{rgb:06X}"),
                    };
                }
            }
            if let Some(u) = num.as_u64() {
                AuditDiffValue::Unsigned { value: u }
            } else if let Some(i) = num.as_i64() {
                AuditDiffValue::Integer { value: i }
            } else if let Some(f) = num.as_f64() {
                AuditDiffValue::Float { value: f }
            } else {
                AuditDiffValue::Json {
                    value: num.to_string(),
                }
            }
        }
        Value::String(s) => {
            if matches!(key, "permissions" | "allow" | "deny")
                && !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
            {
                return AuditDiffValue::PermissionBitmask { raw: s.clone() };
            }
            if key.ends_with("_id") {
                if let Some(entity) = index.resolve_entity_ref(s) {
                    return AuditDiffValue::EntityRef {
                        id: s.clone(),
                        display_name: entity.display_name,
                        entity_kind: entity.kind,
                    };
                }
            }
            AuditDiffValue::Text { value: s.clone() }
        }
        Value::Array(items) => {
            let mut labels = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(map) => {
                        if let Some(Value::String(name)) = map.get("name") {
                            labels.push(if matches!(key, "$add" | "$remove") {
                                format!("@{name}")
                            } else {
                                name.clone()
                            });
                        } else if let Some(Value::String(id)) = map.get("id") {
                            if let Some(entity) = index.resolve_entity_ref(id) {
                                labels.push(entity.display_name);
                            } else {
                                labels.push(id.clone());
                            }
                        } else {
                            labels.push(item.to_string());
                        }
                    }
                    Value::String(s) => labels.push(s.clone()),
                    other => labels.push(other.to_string()),
                }
            }
            AuditDiffValue::List { items: labels }
        }
        Value::Object(_) => AuditDiffValue::Json {
            value: val.to_string(),
        },
    }
}

fn format_change_diff(raw: &RawAuditLogChange, index: &EntityIndex<'_>) -> AuditChangeDiff {
    let label = change_key_label(&raw.key);
    let old_value = format_diff_value(&raw.key, raw.old_value.as_ref(), index);
    let new_value = format_diff_value(&raw.key, raw.new_value.as_ref(), index);
    let summary = match (&old_value, &new_value) {
        (AuditDiffValue::None, AuditDiffValue::None) => format!("{label}: unchanged"),
        (AuditDiffValue::None, new_v) => format!("{label}: set to {}", new_v.to_plain_text()),
        (old_v, AuditDiffValue::None) => {
            format!("{label}: cleared {}", old_v.to_plain_text())
        }
        (old_v, new_v) => format!(
            "{label}: {} -> {}",
            old_v.to_plain_text(),
            new_v.to_plain_text()
        ),
    };

    AuditChangeDiff {
        key: raw.key.clone(),
        label,
        old_value,
        new_value,
        summary,
    }
}

fn format_entry_summary(
    action_type: u16,
    actor: Option<&ResolvedEntity>,
    target: Option<&ResolvedEntity>,
    channel: Option<&ResolvedEntity>,
    count: Option<u64>,
    reason: Option<&str>,
) -> String {
    let actor_name = actor.map(|a| a.display_name.as_str()).unwrap_or("System");
    let target_name = target.map(|t| t.display_name.as_str()).unwrap_or("target");
    let in_channel = channel
        .map(|c| format!(" in {}", c.display_name))
        .unwrap_or_default();

    let mut base = match action_type {
        72 => {
            let n = count.unwrap_or(1);
            let noun = if n == 1 { "message" } else { "messages" };
            format!("{actor_name} deleted {n} {noun} by {target_name}{in_channel}")
        }
        73 => {
            let n = count.unwrap_or(0);
            if n > 0 {
                format!("{actor_name} bulk deleted {n} messages{in_channel}")
            } else {
                format!("{actor_name} bulk deleted messages{in_channel}")
            }
        }
        74 => format!("{actor_name} pinned a message by {target_name}{in_channel}"),
        75 => format!("{actor_name} unpinned a message by {target_name}{in_channel}"),
        20 => format!("{actor_name} kicked {target_name}"),
        22 => format!("{actor_name} banned {target_name}"),
        23 => format!("{actor_name} unbanned {target_name}"),
        25 => format!("{actor_name} updated roles for {target_name}"),
        28 => format!("{actor_name} added bot {target_name}"),
        10 => format!("{actor_name} created channel {target_name}"),
        11 => format!("{actor_name} updated channel {target_name}"),
        12 => format!("{actor_name} deleted channel {target_name}"),
        13..=15 => format!("{actor_name} updated permissions on {target_name}"),
        30 => format!("{actor_name} created role {target_name}"),
        31 => format!("{actor_name} updated role {target_name}"),
        32 => format!("{actor_name} deleted role {target_name}"),
        50 => format!("{actor_name} created webhook {target_name}"),
        51 => format!("{actor_name} updated webhook {target_name}"),
        52 => format!("{actor_name} deleted webhook {target_name}"),
        110 => format!("{actor_name} created thread {target_name}"),
        111 => format!("{actor_name} updated thread {target_name}"),
        112 => format!("{actor_name} deleted thread {target_name}"),
        1 => format!("{actor_name} updated server settings"),
        _ => {
            let action = action_type_label(action_type);
            if target.is_some() {
                format!("{actor_name}: {action} ({target_name}){in_channel}")
            } else {
                format!("{actor_name}: {action}{in_channel}")
            }
        }
    };

    if let Some(reason_text) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        base.push_str(&format!(" (reason: {reason_text})"));
    }

    base
}

/// Decodes a `GuildAuditLogResponse` strictly under `&ContextLease`, joining `users`, `webhooks`,
/// `threads`, and lease-scoped `guild_channels`.
pub fn decode_audit_log_response(
    lease: &ContextLease,
    target_guild_id: &Snowflake,
    raw: &GuildAuditLogResponse,
    guild_channels: &[GuildChannel],
    category_filter: Option<AuditActionCategory>,
    requested_limit: u8,
) -> Result<DecodedAuditLogPage, AuditError> {
    lease.verify_guild(target_guild_id)?;
    let index = EntityIndex::build_checked(lease, raw, guild_channels)?;

    let mut actor_map: BTreeMap<String, AuditActorOption> = BTreeMap::new();
    for user in &raw.users {
        actor_map.insert(
            user.id.to_string(),
            AuditActorOption {
                id: user.id.clone(),
                display_name: user.display_name(),
                username: user.username.clone(),
                is_bot: user.bot,
            },
        );
    }

    let next_before = raw.audit_log_entries.last().map(|entry| entry.id.clone());
    let has_more = raw.audit_log_entries.len() >= requested_limit as usize;

    let filter = category_filter.unwrap_or(AuditActionCategory::All);
    let mut entries = Vec::with_capacity(raw.audit_log_entries.len());

    for raw_entry in &raw.audit_log_entries {
        let category = AuditActionCategory::from_action_type(raw_entry.action_type);
        if filter != AuditActionCategory::All && category != filter {
            continue;
        }

        let timestamp_ms = snowflake_to_timestamp_ms(&raw_entry.id)?;
        let actor = raw_entry.user_id.as_ref().map(|uid| index.resolve_user(uid));
        let target = index.resolve_target(raw_entry);

        let channel = if let Some(ch_id) = raw_entry
            .options
            .as_ref()
            .and_then(|o| o.channel_id.as_ref())
        {
            Some(index.resolve_channel_or_thread(ch_id.as_str()))
        } else if matches!(
            target.as_ref().map(|t| t.kind),
            Some(ResolvedEntityKind::Channel | ResolvedEntityKind::Thread)
        ) {
            target.clone()
        } else {
            None
        };

        let message_id = raw_entry
            .options
            .as_ref()
            .and_then(|o| o.message_id.clone());
        let count = raw_entry
            .options
            .as_ref()
            .and_then(|o| o.count.as_deref())
            .and_then(|s| s.parse::<u64>().ok());

        let changes: Vec<AuditChangeDiff> = raw_entry
            .changes
            .iter()
            .map(|c| format_change_diff(c, &index))
            .collect();

        let reason = raw_entry
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let summary = format_entry_summary(
            raw_entry.action_type,
            actor.as_ref(),
            target.as_ref(),
            channel.as_ref(),
            count,
            reason.as_deref(),
        );

        entries.push(DecodedAuditEntry {
            id: raw_entry.id.clone(),
            guild_id: lease.guild_id().clone(),
            timestamp_ms,
            action_type: raw_entry.action_type,
            action_label: action_type_label(raw_entry.action_type),
            category,
            actor,
            target,
            channel,
            summary,
            reason,
            message_id,
            count,
            changes,
        });
    }

    let mut actors: Vec<AuditActorOption> = actor_map.into_values().collect();
    actors.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(DecodedAuditLogPage {
        guild_id: lease.guild_id().clone(),
        entries,
        actors,
        next_before,
        has_more,
    })
}

/// Fetches `GET /guilds/{guild_id}/audit-logs` under `&ContextLease` and decodes entries,
/// joining `users`, `webhooks`, `threads`, and lease-scoped `guild_channels`.
pub fn fetch_and_decode_audit_log<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    query: &AuditLogQuery,
    guild_channels: &[GuildChannel],
) -> Result<DecodedAuditLogPage, AuditError> {
    lease.verify_request(&query.guild_id, query.expected_epoch)?;
    if query.limit == 0 || query.limit > MAX_AUDIT_PAGE_LIMIT {
        return Err(AuditError::InvalidPageSize { limit: query.limit });
    }

    let route = "GET /guilds/{guild_id}/audit-logs";
    let mut params = vec![format!("limit={}", query.limit)];
    if let Some(user_id) = &query.user_id {
        params.push(format!("user_id={user_id}"));
    }
    if let Some(action_type) = query.action_type {
        params.push(format!("action_type={action_type}"));
    }
    if let Some(before) = &query.before {
        params.push(format!("before={before}"));
    }
    let path = format!("/guilds/{}/audit-logs?{}", query.guild_id, params.join("&"));

    let request = AuthorizedRequest {
        method: HttpMethod::Get,
        route: route.to_string(),
        path,
        major_param: MajorParam::Guild(query.guild_id.clone()),
        target_guild_id: Some(query.guild_id.clone()),
        expected_epoch: query.expected_epoch,
        body: None,
        audit_log_reason: None,
    };

    let response = client.execute_authorized(lease, &request)?;
    if !(200..300).contains(&response.status) {
        return Err(AuditError::HttpStatus {
            route: route.to_string(),
            status: response.status,
            body: response.body,
        });
    }

    let raw: GuildAuditLogResponse =
        serde_json::from_str(&response.body).map_err(|err| AuditError::InvalidResponse {
            route: route.to_string(),
            reason: err.to_string(),
        })?;

    decode_audit_log_response(
        lease,
        &query.guild_id,
        &raw,
        guild_channels,
        query.category,
        query.limit,
    )
}

/// Supported file formats for local provenance-stamped audit log exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditExportFormat {
    Json,
    Csv,
}

impl AuditExportFormat {
    /// Lowercase file extension without a leading dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }
}

/// Filter metadata recorded inside the audit export provenance envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportFilters {
    #[serde(default)]
    pub user_id: Option<Snowflake>,
    #[serde(default)]
    pub action_type: Option<u16>,
    #[serde(default)]
    pub category: Option<AuditActionCategory>,
    #[serde(default)]
    pub before: Option<Snowflake>,
}

/// Provenance-stamped JSON envelope written to `<per_vault_audit_dir>/audit_<guild_slug>_<guild_id>_<YYYYMMDD_HHMMSS>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditExportEnvelope {
    pub schema_version: u32,
    pub exported_at: String,
    pub context_id: String,
    pub guild_id: Snowflake,
    pub guild_name: String,
    pub bot_app_id: Snowflake,
    pub filters: AuditExportFilters,
    pub entries: Vec<DecodedAuditEntry>,
}

/// Receipt returned after atomically writing a local audit log export file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportReceipt {
    pub path: PathBuf,
    pub format: AuditExportFormat,
    pub entry_count: usize,
    pub bytes_written: u64,
    pub guild_id: Snowflake,
    pub context_id: String,
}

/// Formats Unix milliseconds as an RFC-3339 / ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_iso_utc(unix_ms: u64) -> String {
    let dt = unix_ms_to_utc(unix_ms);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

/// Formats Unix milliseconds as a compact filename timestamp (`YYYYMMDD_HHMMSS`).
pub fn format_filename_utc(unix_ms: u64) -> String {
    let dt = unix_ms_to_utc(unix_ms);
    format!(
        "{:04}{:02}{:02}_{:02}{:02}{:02}",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

/// Resolves and jails the local export file path:
/// `<per_vault_audit_dir>/audit_<guild_slug>_<guild_id>_<YYYYMMDD_HHMMSS>.{json,csv}`.
pub fn build_audit_export_path(
    vault: &ServerVault,
    format: AuditExportFormat,
    now_unix_ms: u64,
) -> Result<PathBuf, AuditError> {
    validate_dir_path("audit_export_dir", &vault.audit_export_dir)?;
    let guild_slug = slugify_guild_name(&vault.guild_name);
    let stamp = format_filename_utc(now_unix_ms);
    let filename = format!(
        "audit_{}_{}_{}.{}",
        guild_slug,
        vault.guild_id.as_str(),
        stamp,
        format.extension()
    );
    let candidate = vault.audit_export_dir.join(filename);

    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || !candidate.starts_with(&vault.audit_export_dir)
    {
        return Err(AuditError::PathEscape {
            path: candidate.display().to_string(),
        });
    }

    Ok(candidate)
}

/// Neutralizes CSV/spreadsheet formula injection by prefixing cells beginning with `=`, `+`, `-`,
/// `@`, tab (`\t`), or carriage return (`\r`) (including after leading whitespace) with a single
/// quote (`'`).
pub fn sanitize_csv_cell(raw: &str) -> String {
    let leading_dangerous = raw.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || raw
            .trim_start()
            .starts_with(['=', '+', '-', '@']);
    if leading_dangerous {
        format!("'{raw}")
    } else {
        raw.to_string()
    }
}

/// Formula-sanitizes and RFC-4180-escapes a single CSV field.
pub fn escape_csv_field(raw: &str) -> String {
    let safe = sanitize_csv_cell(raw);
    if safe.contains([',', '"', '\n', '\r']) {
        let doubled = safe.replace('"', "\"\"");
        format!("\"{doubled}\"")
    } else {
        safe
    }
}

/// Renders an `AuditExportEnvelope` as RFC-4180 CSV (`\r\n` line endings) with explicit
/// `guild_id` and `guild_name` columns and formula-injection neutralization on every cell.
pub fn render_audit_export_csv(envelope: &AuditExportEnvelope) -> String {
    const HEADER: &str = "guild_id,guild_name,entry_id,timestamp_utc,action_type,action_label,category,actor_id,actor_name,target_id,target_name,channel_id,channel_name,summary,reason,changes";
    let mut out = String::from(HEADER);
    out.push_str("\r\n");

    let guild_id = envelope.guild_id.as_str();
    let guild_name = envelope.guild_name.as_str();

    for entry in &envelope.entries {
        let timestamp_utc = format_iso_utc(entry.timestamp_ms);
        let action_type_str = entry.action_type.to_string();
        let actor_id = entry
            .actor
            .as_ref()
            .and_then(|a| a.id.as_deref())
            .unwrap_or("");
        let actor_name = entry
            .actor
            .as_ref()
            .map(|a| a.display_name.as_str())
            .unwrap_or("");
        let target_id = entry
            .target
            .as_ref()
            .and_then(|t| t.id.as_deref())
            .unwrap_or("");
        let target_name = entry
            .target
            .as_ref()
            .map(|t| t.display_name.as_str())
            .unwrap_or("");
        let channel_id = entry
            .channel
            .as_ref()
            .and_then(|c| c.id.as_deref())
            .unwrap_or("");
        let channel_name = entry
            .channel
            .as_ref()
            .map(|c| c.display_name.as_str())
            .unwrap_or("");
        let reason = entry.reason.as_deref().unwrap_or("");
        let changes_joined = entry
            .changes
            .iter()
            .map(|c| c.summary.as_str())
            .collect::<Vec<_>>()
            .join(" | ");

        let fields = [
            guild_id,
            guild_name,
            entry.id.as_str(),
            timestamp_utc.as_str(),
            action_type_str.as_str(),
            entry.action_label.as_str(),
            entry.category.label(),
            actor_id,
            actor_name,
            target_id,
            target_name,
            channel_id,
            channel_name,
            entry.summary.as_str(),
            reason,
            changes_joined.as_str(),
        ];

        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&escape_csv_field(field));
        }
        out.push_str("\r\n");
    }

    out
}

/// Validates lease ownership, guild isolation on every entry, builds a provenance envelope, and
/// atomically writes a local JSON or formula-safe RFC-4180 CSV export under
/// `<per_vault_audit_dir>`.
pub fn export_audit_log(
    lease: &ContextLease,
    vault: &ServerVault,
    expected_epoch: u64,
    format: AuditExportFormat,
    filters: AuditExportFilters,
    entries: &[DecodedAuditEntry],
    now_unix_ms: u64,
) -> Result<AuditExportReceipt, AuditError> {
    lease.verify_request(&vault.guild_id, expected_epoch)?;
    if lease.context_id() != vault.context_id {
        return Err(AuditError::Vault(VaultError::GuildMismatch {
            context_id: vault.context_id.clone(),
            expected: lease.context_id().to_string(),
            actual: vault.context_id.clone(),
        }));
    }

    for entry in entries {
        lease.verify_guild(&entry.guild_id)?;
    }

    let target_path = build_audit_export_path(vault, format, now_unix_ms)?;
    fs::create_dir_all(&vault.audit_export_dir).map_err(|err| AuditError::Io(err.to_string()))?;

    let envelope = AuditExportEnvelope {
        schema_version: AUDIT_EXPORT_SCHEMA_VERSION,
        exported_at: format_iso_utc(now_unix_ms),
        context_id: vault.context_id.clone(),
        guild_id: vault.guild_id.clone(),
        guild_name: vault.guild_name.clone(),
        bot_app_id: vault.bot_app_id.clone(),
        filters,
        entries: entries.to_vec(),
    };

    let payload: Vec<u8> = match format {
        AuditExportFormat::Json => {
            let mut bytes = serde_json::to_vec_pretty(&envelope)
                .map_err(|err| AuditError::Serialization(err.to_string()))?;
            bytes.push(b'\n');
            bytes
        }
        AuditExportFormat::Csv => render_audit_export_csv(&envelope).into_bytes(),
    };

    let bytes_written = payload.len() as u64;
    let tmp_name = format!(
        ".audit_export.tmp.{}.{}",
        Uuid::new_v4(),
        format.extension()
    );
    let tmp_path = vault.audit_export_dir.join(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &target_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AuditError::Io(err.to_string()));
    }

    Ok(AuditExportReceipt {
        path: target_path,
        format,
        entry_count: entries.len(),
        bytes_written,
        guild_id: vault.guild_id.clone(),
        context_id: vault.context_id.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discord_core::client::{GovernorConfig, HttpRequest, HttpResponse, TransportError};
    use crate::discord_core::lease::LeaseManager;
    use crate::discord_core::vault_registry::{CredentialStatus, ServerVault};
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

    fn test_vault(guild_id: &str) -> Result<ServerVault, VaultError> {
        Ok(ServerVault {
            context_id: "ctx-alpha".to_string(),
            guild_id: Snowflake::parse(guild_id)?,
            guild_name: "Alpha Guild".to_string(),
            bot_app_id: Snowflake::parse("900000000000000001")?,
            harvest_base_dir: std::path::PathBuf::from("C:\\archive"),
            harvest_folder_name: format!("alpha-guild_{guild_id}"),
            audit_export_dir: std::path::PathBuf::from("C:\\exports"),
            credential_status: CredentialStatus::Present,
            enrolled_at_unix_ms: 1_735_689_600_000,
            token_rotated_at_unix_ms: 1_735_689_600_000,
        })
    }

    fn make_channel(id: &str, guild_id: &str, name: &str) -> Result<GuildChannel, VaultError> {
        Ok(GuildChannel {
            id: Snowflake::parse(id)?,
            guild_id: Snowflake::parse(guild_id)?,
            name: name.to_string(),
            channel_type: 0,
            parent_id: None,
            position: 0,
            permission_overwrites: Vec::new(),
        })
    }

    #[test]
    fn resolves_users_webhooks_threads_channels_and_typed_diffs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let guild_id = "111111111111114821";
        let vault = test_vault(guild_id)?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let body = r##"{
            "audit_log_entries": [
                {
                    "id": "1323819944404254720",
                    "action_type": 72,
                    "user_id": "200000000000000001",
                    "target_id": "200000000000000002",
                    "options": {
                        "channel_id": "300000000000000001",
                        "count": "3"
                    },
                    "reason": "spam cleanup"
                },
                {
                    "id": "1323819944404254719",
                    "action_type": 51,
                    "user_id": "200000000000000001",
                    "target_id": "400000000000000001",
                    "changes": [
                        { "key": "name", "old_value": "Old Hook", "new_value": "Deploy Hook" },
                        { "key": "channel_id", "old_value": "300000000000000001", "new_value": "300000000000000002" }
                    ]
                },
                {
                    "id": "1323819944404254718",
                    "action_type": 111,
                    "user_id": "200000000000000001",
                    "target_id": "500000000000000001",
                    "changes": [
                        { "key": "locked", "old_value": false, "new_value": true },
                        { "key": "color", "old_value": 255, "new_value": 16711680 }
                    ]
                }
            ],
            "users": [
                { "id": "200000000000000001", "username": "mod_alice", "global_name": "Alice" },
                { "id": "200000000000000002", "username": "spammer_bob", "bot": false }
            ],
            "webhooks": [
                { "id": "400000000000000001", "name": "Deploy Hook", "guild_id": "111111111111114821", "channel_id": "300000000000000001" }
            ],
            "threads": [
                { "id": "500000000000000001", "guild_id": "111111111111114821", "name": "incident-room", "type": 11 }
            ]
        }"##;

        let transport = MockTransport::with_responses(vec![HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: body.to_string(),
        }]);
        let client = DiscordRestClient::new(
            transport.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        let channels = vec![
            make_channel("300000000000000001", guild_id, "general")?,
            make_channel("300000000000000002", guild_id, "deployments")?,
        ];

        let mut query = AuditLogQuery::new(Snowflake::parse(guild_id)?, snap.lease_epoch);
        query.limit = 3;
        let page = fetch_and_decode_audit_log(&client, lease, &query, &channels)?;

        assert_eq!(page.entries.len(), 3);
        assert!(page.has_more);
        assert_eq!(
            page.next_before.as_ref().map(Snowflake::as_str),
            Some("1323819944404254718")
        );

        let e0 = &page.entries[0];
        assert_eq!(e0.category, AuditActionCategory::MessagesAndPins);
        assert_eq!(
            e0.summary,
            "Alice deleted 3 messages by spammer_bob in #general (reason: spam cleanup)"
        );

        let e1 = &page.entries[1];
        assert_eq!(e1.category, AuditActionCategory::BotsAndWebhooks);
        assert_eq!(
            e1.target.as_ref().map(|t| t.kind),
            Some(ResolvedEntityKind::Webhook)
        );
        assert_eq!(e1.changes[0].summary, "Name: Old Hook -> Deploy Hook");
        assert_eq!(e1.changes[1].summary, "Channel: #general -> #deployments");

        let e2 = &page.entries[2];
        assert_eq!(e2.category, AuditActionCategory::ChannelsAndThreads);
        assert_eq!(
            e2.target.as_ref().map(|t| t.display_name.as_str()),
            Some("#incident-room")
        );
        assert_eq!(e2.changes[0].summary, "Locked: false -> true");
        assert_eq!(e2.changes[1].summary, "Color: #0000FF -> #FF0000");

        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0]
            .url
            .ends_with("/guilds/111111111111114821/audit-logs?limit=3"));
        Ok(())
    }

    #[test]
    fn rejects_foreign_guild_query_and_foreign_channel_cache(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let vault = test_vault("111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let transport = MockTransport::with_responses(Vec::new());
        let client = DiscordRestClient::new(
            transport.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        let foreign_query =
            AuditLogQuery::new(Snowflake::parse("999999999999999999")?, snap.lease_epoch);
        let err = fetch_and_decode_audit_log(&client, lease, &foreign_query, &[]);
        assert_eq!(
            err,
            Err(AuditError::Firewall(FirewallViolation::ForeignGuild {
                active_guild_id: "111111111111114821".to_string(),
                attempted_guild_id: "999999999999999999".to_string(),
            }))
        );
        assert!(transport.requests().is_empty());

        let foreign_channel = make_channel("300000000000000099", "999999999999999999", "leak")?;
        let raw = GuildAuditLogResponse::default();
        let err2 = decode_audit_log_response(
            lease,
            &Snowflake::parse("111111111111114821")?,
            &raw,
            &[foreign_channel],
            None,
            50,
        );
        assert!(matches!(
            err2,
            Err(AuditError::Firewall(FirewallViolation::ForeignGuild { .. }))
        ));
        Ok(())
    }

    #[test]
    fn filters_by_category_without_losing_pagination_cursor(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let guild_id = "111111111111114821";
        let vault = test_vault(guild_id)?;
        let mut manager = LeaseManager::new();
        let _snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let raw: GuildAuditLogResponse = serde_json::from_str(
            r#"{
                "audit_log_entries": [
                    { "id": "1323819944404254720", "action_type": 22, "user_id": "200000000000000001", "target_id": "200000000000000002" },
                    { "id": "1323819944404254710", "action_type": 72, "user_id": "200000000000000001", "target_id": "200000000000000002" }
                ],
                "users": [
                    { "id": "200000000000000001", "username": "mod" },
                    { "id": "200000000000000002", "username": "bad_actor" }
                ]
            }"#,
        )?;

        let page = decode_audit_log_response(
            lease,
            &Snowflake::parse(guild_id)?,
            &raw,
            &[],
            Some(AuditActionCategory::MembersAndBans),
            2,
        )?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].action_type, 22);
        assert_eq!(
            page.next_before.as_ref().map(Snowflake::as_str),
            Some("1323819944404254710")
        );
        assert!(page.has_more);
        Ok(())
    }

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Result<Self, io::Error> {
            let path = std::env::temp_dir()
                .join(format!("discord_admin_suite_audit_{label}_{}", Uuid::new_v4()));
            fs::create_dir_all(&path)?;
            Ok(Self(path))
        }

        fn path(&self) -> &PathBuf {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rejects_foreign_webhook_and_foreign_thread_in_audit_response(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let guild_id = "111111111111114821";
        let vault = test_vault(guild_id)?;
        let mut manager = LeaseManager::new();
        let _snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let foreign_webhook_raw: GuildAuditLogResponse = serde_json::from_str(
            r#"{
                "audit_log_entries": [],
                "webhooks": [
                    { "id": "400000000000000009", "name": "Leak Hook", "guild_id": "999999999999999999" }
                ]
            }"#,
        )?;
        let wh_err = decode_audit_log_response(
            lease,
            &Snowflake::parse(guild_id)?,
            &foreign_webhook_raw,
            &[],
            None,
            50,
        );
        assert_eq!(
            wh_err,
            Err(AuditError::Firewall(FirewallViolation::ForeignGuild {
                active_guild_id: guild_id.to_string(),
                attempted_guild_id: "999999999999999999".to_string(),
            }))
        );

        let foreign_thread_raw: GuildAuditLogResponse = serde_json::from_str(
            r#"{
                "audit_log_entries": [],
                "threads": [
                    { "id": "500000000000000009", "name": "leak-thread", "guild_id": "888888888888888888" }
                ]
            }"#,
        )?;
        let th_err = decode_audit_log_response(
            lease,
            &Snowflake::parse(guild_id)?,
            &foreign_thread_raw,
            &[],
            None,
            50,
        );
        assert_eq!(
            th_err,
            Err(AuditError::Firewall(FirewallViolation::ForeignGuild {
                active_guild_id: guild_id.to_string(),
                attempted_guild_id: "888888888888888888".to_string(),
            }))
        );
        Ok(())
    }

    #[test]
    fn resolves_role_fallback_permission_bitmask_and_role_list_diffs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let guild_id = "111111111111114821";
        let vault = test_vault(guild_id)?;
        let mut manager = LeaseManager::new();
        let _snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let raw: GuildAuditLogResponse = serde_json::from_str(
            r#"{
                "audit_log_entries": [
                    {
                        "id": "1323819944404254750",
                        "action_type": 31,
                        "user_id": "200000000000000001",
                        "target_id": "600000000000000001",
                        "options": { "role_name": "Moderators" },
                        "changes": [
                            { "key": "permissions", "old_value": "1024", "new_value": "17180992640" }
                        ]
                    },
                    {
                        "id": "1323819944404254749",
                        "action_type": 25,
                        "user_id": "200000000000000001",
                        "target_id": "200000000000000002",
                        "changes": [
                            { "key": "$add", "new_value": [{ "id": "600000000000000001", "name": "Moderators" }] },
                            { "key": "$remove", "old_value": [{ "id": "600000000000000002", "name": "Guest" }] }
                        ]
                    }
                ],
                "users": [
                    { "id": "200000000000000001", "username": "admin_eve", "global_name": "Eve" },
                    { "id": "200000000000000002", "username": "member_sam" }
                ]
            }"#,
        )?;

        let page = decode_audit_log_response(
            lease,
            &Snowflake::parse(guild_id)?,
            &raw,
            &[],
            None,
            50,
        )?;
        assert_eq!(page.entries.len(), 2);

        let role_entry = &page.entries[0];
        assert_eq!(role_entry.category, AuditActionCategory::RolesAndPermissions);
        assert_eq!(
            role_entry.target.as_ref().map(|t| (t.kind, t.display_name.as_str())),
            Some((ResolvedEntityKind::Role, "@Moderators"))
        );
        assert_eq!(
            role_entry.changes[0].old_value,
            AuditDiffValue::PermissionBitmask {
                raw: "1024".to_string()
            }
        );
        assert_eq!(
            role_entry.changes[0].new_value,
            AuditDiffValue::PermissionBitmask {
                raw: "17180992640".to_string()
            }
        );

        let member_entry = &page.entries[1];
        assert_eq!(member_entry.category, AuditActionCategory::MembersAndBans);
        assert_eq!(
            member_entry.changes[0].new_value,
            AuditDiffValue::List {
                items: vec!["@Moderators".to_string()]
            }
        );
        assert_eq!(
            member_entry.changes[1].old_value,
            AuditDiffValue::List {
                items: vec!["@Guest".to_string()]
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_page_size_http_error_and_malformed_json(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let guild_id = "111111111111114821";
        let vault = test_vault(guild_id)?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let transport_empty = MockTransport::with_responses(Vec::new());
        let client_empty = DiscordRestClient::new(
            transport_empty.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;

        for bad_limit in [0u8, 101u8] {
            let mut q = AuditLogQuery::new(Snowflake::parse(guild_id)?, snap.lease_epoch);
            q.limit = bad_limit;
            assert_eq!(
                fetch_and_decode_audit_log(&client_empty, lease, &q, &[]),
                Err(AuditError::InvalidPageSize { limit: bad_limit })
            );
        }
        assert!(transport_empty.requests().is_empty());

        let transport_err = MockTransport::with_responses(vec![
            HttpResponse {
                status: 403,
                headers: Vec::new(),
                body: r#"{"message":"Missing Access"}"#.to_string(),
            },
            HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: "{not valid json".to_string(),
            },
        ]);
        let client_err = DiscordRestClient::new(
            transport_err,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )?;
        let query = AuditLogQuery::new(Snowflake::parse(guild_id)?, snap.lease_epoch);

        let err_403 = fetch_and_decode_audit_log(&client_err, lease, &query, &[]);
        assert!(matches!(err_403, Err(AuditError::HttpStatus { status: 403, .. })));

        let err_json = fetch_and_decode_audit_log(&client_err, lease, &query, &[]);
        assert!(matches!(err_json, Err(AuditError::InvalidResponse { .. })));
        Ok(())
    }

    #[test]
    fn csv_neutralizes_formula_injection_and_escapes_rfc4180() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(sanitize_csv_cell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(sanitize_csv_cell("+1+1"), "'+1+1");
        assert_eq!(sanitize_csv_cell("-cmd|' /C calc'!A0"), "'-cmd|' /C calc'!A0");
        assert_eq!(sanitize_csv_cell("@SUM(1,2)"), "'@SUM(1,2)");
        assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(sanitize_csv_cell("\r=1+1"), "'\r=1+1");
        assert_eq!(sanitize_csv_cell("  =HYPERLINK(\"http://x\")"), "'  =HYPERLINK(\"http://x\")");
        assert_eq!(sanitize_csv_cell("normal text"), "normal text");

        assert_eq!(escape_csv_field("a,b"), "\"a,b\"");
        assert_eq!(escape_csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(escape_csv_field("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(escape_csv_field("=cmd,\"x\""), "\"'=cmd,\"\"x\"\"\"");

        let guild_id = Snowflake::parse("111111111111114821")?;
        let envelope = AuditExportEnvelope {
            schema_version: AUDIT_EXPORT_SCHEMA_VERSION,
            exported_at: "2026-12-26T12:00:00Z".to_string(),
            context_id: "ctx-alpha".to_string(),
            guild_id: guild_id.clone(),
            guild_name: "Alpha, \"Ops\" Guild".to_string(),
            bot_app_id: Snowflake::parse("900000000000000001")?,
            filters: AuditExportFilters::default(),
            entries: vec![DecodedAuditEntry {
                id: Snowflake::parse("1323819944404254720")?,
                guild_id,
                timestamp_ms: 1_735_689_600_000,
                action_type: 72,
                action_label: "Message Deleted".to_string(),
                category: AuditActionCategory::MessagesAndPins,
                actor: Some(ResolvedEntity {
                    id: Some("200000000000000001".to_string()),
                    kind: ResolvedEntityKind::User,
                    display_name: "=evil_actor".to_string(),
                    is_bot: false,
                }),
                target: None,
                channel: None,
                summary: "deleted message".to_string(),
                reason: Some("@cmd, \"reason\"\nline2".to_string()),
                message_id: None,
                count: Some(1),
                changes: Vec::new(),
            }],
        };

        let csv = render_audit_export_csv(&envelope);
        assert!(csv.starts_with("guild_id,guild_name,entry_id,"));
        assert!(csv.ends_with("\r\n"));
        assert!(csv.contains("\"Alpha, \"\"Ops\"\" Guild\""));
        assert!(csv.contains("'=evil_actor"));
        assert!(csv.contains("\"'@cmd, \"\"reason\"\"\nline2\""));
        Ok(())
    }

    #[test]
    fn export_audit_log_writes_provenance_json_and_csv_and_rejects_violations(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TestTempDir::new("export")?;
        let guild_id = "111111111111114821";
        let mut vault = test_vault(guild_id)?;
        vault.audit_export_dir = tmp.path().clone();

        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok-test".to_string()))?;
        let lease = manager.active_lease()?;

        let entry = DecodedAuditEntry {
            id: Snowflake::parse("1323819944404254720")?,
            guild_id: Snowflake::parse(guild_id)?,
            timestamp_ms: 1_735_689_600_000,
            action_type: 22,
            action_label: "Member Banned".to_string(),
            category: AuditActionCategory::MembersAndBans,
            actor: Some(ResolvedEntity {
                id: Some("200000000000000001".to_string()),
                kind: ResolvedEntityKind::User,
                display_name: "Alice".to_string(),
                is_bot: false,
            }),
            target: None,
            channel: None,
            summary: "Alice banned target".to_string(),
            reason: Some("+injected_reason".to_string()),
            message_id: None,
            count: None,
            changes: Vec::new(),
        };

        let now_ms = 1_735_689_600_000u64;
        let json_receipt = export_audit_log(
            lease,
            &vault,
            snap.lease_epoch,
            AuditExportFormat::Json,
            AuditExportFilters {
                user_id: Some(Snowflake::parse("200000000000000001")?),
                category: Some(AuditActionCategory::MembersAndBans),
                ..AuditExportFilters::default()
            },
            std::slice::from_ref(&entry),
            now_ms,
        )?;
        assert_eq!(json_receipt.format, AuditExportFormat::Json);
        assert_eq!(json_receipt.entry_count, 1);
        assert!(json_receipt.path.starts_with(tmp.path()));
        let json_name = json_receipt
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        assert_eq!(
            json_name,
            "audit_alpha-guild_111111111111114821_20250101_000000.json"
        );

        let parsed: AuditExportEnvelope = serde_json::from_slice(&fs::read(&json_receipt.path)?)?;
        assert_eq!(parsed.schema_version, AUDIT_EXPORT_SCHEMA_VERSION);
        assert_eq!(parsed.exported_at, "2025-01-01T00:00:00Z");
        assert_eq!(parsed.context_id, "ctx-alpha");
        assert_eq!(parsed.guild_id.as_str(), guild_id);
        assert_eq!(parsed.guild_name, "Alpha Guild");
        assert_eq!(parsed.bot_app_id.as_str(), "900000000000000001");
        assert_eq!(parsed.entries.len(), 1);

        let csv_receipt = export_audit_log(
            lease,
            &vault,
            snap.lease_epoch,
            AuditExportFormat::Csv,
            AuditExportFilters::default(),
            std::slice::from_ref(&entry),
            now_ms,
        )?;
        let csv_content = fs::read_to_string(&csv_receipt.path)?;
        assert!(csv_content.contains("111111111111114821,Alpha Guild,"));
        assert!(csv_content.contains("'+injected_reason"));

        // Reject foreign-guild entry inside export payload.
        let mut foreign_entry = entry.clone();
        foreign_entry.guild_id = Snowflake::parse("999999999999999999")?;
        let foreign_err = export_audit_log(
            lease,
            &vault,
            snap.lease_epoch,
            AuditExportFormat::Json,
            AuditExportFilters::default(),
            &[foreign_entry],
            now_ms,
        );
        assert!(matches!(
            foreign_err,
            Err(AuditError::Firewall(FirewallViolation::ForeignGuild { .. }))
        ));

        // Reject stale lease epoch.
        let stale_err = export_audit_log(
            lease,
            &vault,
            snap.lease_epoch + 1,
            AuditExportFormat::Json,
            AuditExportFilters::default(),
            std::slice::from_ref(&entry),
            now_ms,
        );
        assert!(matches!(
            stale_err,
            Err(AuditError::Firewall(FirewallViolation::StaleEpoch { .. }))
        ));

        // Reject mismatched vault context_id.
        let mut wrong_vault = vault.clone();
        wrong_vault.context_id = "ctx-beta".to_string();
        let ctx_err = export_audit_log(
            lease,
            &wrong_vault,
            snap.lease_epoch,
            AuditExportFormat::Json,
            AuditExportFilters::default(),
            &[entry],
            now_ms,
        );
        assert!(matches!(
            ctx_err,
            Err(AuditError::Vault(VaultError::GuildMismatch { .. }))
        ));

        Ok(())
    }

    #[test]
    fn build_audit_export_path_rejects_relative_and_traversal_dirs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = test_vault("111111111111114821")?;
        vault.audit_export_dir = PathBuf::from("relative/audit");
        assert!(build_audit_export_path(&vault, AuditExportFormat::Json, 1_735_689_600_000).is_err());

        vault.audit_export_dir = PathBuf::from("C:\\exports\\..\\escape");
        assert!(build_audit_export_path(&vault, AuditExportFormat::Csv, 1_735_689_600_000).is_err());
        Ok(())
    }
}
