//! Ephemeral onboarding staging, bot token shape validation, `Message Content Intent`
//! inspection, OAuth2 invite URL builder, and `0`/`1`/`>1`/duplicate-guild gates.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - `EnrollmentCandidate` stores the pasted bot token strictly inside `Zeroizing<String>` RAM,
//!   redacts it in `Debug`, does NOT implement `Serialize`, and performs **zero** disk or OS
//!   Keyring writes until the user explicitly confirms a single non-duplicate guild.
//! - Consuming `EnrollmentCandidate` via `confirm_and_enroll` performs compensated Keyring-first
//!   enrollment via `VaultRegistry` and immediately drops/zeroes the ephemeral token buffer.
//! - Error messages never echo raw pasted token strings.

use crate::discord_core::client::{ClientError, Clock, DiscordRestClient, HttpTransport};
use crate::discord_core::permissions::COMBINED_BOT_PERMISSIONS;
use crate::discord_core::vault_registry::{
    validate_dir_path, EnrollVaultRequest, IndexStore, KeyringStore, ServerVault, Snowflake,
    VaultError, VaultRegistry,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

/// `GATEWAY_MESSAGE_CONTENT` (`1 << 18`) — set on verified `>= 100`-server bots.
pub const GATEWAY_MESSAGE_CONTENT: u64 = 1 << 18;

/// `GATEWAY_MESSAGE_CONTENT_LIMITED` (`1 << 19`) — set on `< 100`-server bots.
pub const GATEWAY_MESSAGE_CONTENT_LIMITED: u64 = 1 << 19;

/// Combined `Message Content Intent` mask (`(1 << 18) | (1 << 19)`).
pub const MESSAGE_CONTENT_INTENT_MASK: u64 =
    GATEWAY_MESSAGE_CONTENT | GATEWAY_MESSAGE_CONTENT_LIMITED;

/// Discord OAuth2 bot authorization base URL.
pub const OAUTH2_AUTHORIZE_URL: &str = "https://discord.com/oauth2/authorize";

/// Result of inspecting `applications/@me` `flags` for `Message Content Intent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageContentIntentStatus {
    Verified,
    Limited,
    Missing,
}

impl MessageContentIntentStatus {
    /// Returns `true` when either verified (`1 << 18`) or limited (`1 << 19`) intent is active.
    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Missing)
    }
}

/// Checks `applications/@me` `flags` against `(1 << 18) | (1 << 19)`.
pub fn check_message_content_intent(flags: u64) -> MessageContentIntentStatus {
    if flags & GATEWAY_MESSAGE_CONTENT != 0 {
        MessageContentIntentStatus::Verified
    } else if flags & GATEWAY_MESSAGE_CONTENT_LIMITED != 0 {
        MessageContentIntentStatus::Limited
    } else {
        MessageContentIntentStatus::Missing
    }
}

/// Builds the combined `17180992640` OAuth2 invite URL for `bot_app_id`.
pub fn build_oauth2_invite_url(bot_app_id: &Snowflake) -> String {
    format!(
        "{OAUTH2_AUTHORIZE_URL}?client_id={}&permissions={COMBINED_BOT_PERMISSIONS}&integration_type=0&scope=bot",
        bot_app_id.as_str()
    )
}

/// Offline bot token format validation errors (never echoes the pasted secret).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenShapeError {
    #[error("bot token must not be empty")]
    Empty,
    #[error("bot token must not contain whitespace or control characters")]
    ContainsWhitespaceOrControl,
    #[error("value looks like a numeric Discord Application/Guild ID rather than a bot token")]
    LooksLikeSnowflakeId,
    #[error("value looks like an OAuth2 Client Secret rather than a 3-segment bot token")]
    LooksLikeClientSecret,
    #[error("bot token must consist of exactly 3 non-empty dot-separated segments")]
    InvalidSegmentCount,
    #[error("bot token contains empty segment(s)")]
    EmptySegment,
    #[error("bot token contains invalid characters")]
    InvalidCharacters,
}

/// Validates Discord's 3-segment bot token shape offline without network or disk I/O.
///
/// Rejects accidental Application ID pastes, single-segment OAuth2 Client Secrets, whitespace,
/// control characters, and malformed segment counts without echoing the input string.
pub fn validate_bot_token_shape(raw: &str) -> Result<(), TokenShapeError> {
    if raw.is_empty() {
        return Err(TokenShapeError::Empty);
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7F)
    {
        return Err(TokenShapeError::ContainsWhitespaceOrControl);
    }
    if raw.len() >= 15 && raw.len() <= 22 && raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TokenShapeError::LooksLikeSnowflakeId);
    }

    let segments: Vec<&str> = raw.split('.').collect();
    if segments.len() == 1 {
        if raw.len() == 32
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(TokenShapeError::LooksLikeClientSecret);
        }
        return Err(TokenShapeError::InvalidSegmentCount);
    }
    if segments.len() != 3 {
        return Err(TokenShapeError::InvalidSegmentCount);
    }
    if segments.iter().any(|seg| seg.is_empty()) {
        return Err(TokenShapeError::EmptySegment);
    }
    if segments.iter().any(|seg| {
        !seg.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return Err(TokenShapeError::InvalidCharacters);
    }
    Ok(())
}

/// Guild summary returned by `GET /users/@me/guilds`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateGuild {
    #[serde(alias = "id")]
    pub guild_id: Snowflake,
    pub name: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub permissions: Option<String>,
}

/// Guild option presented during the `>1` multi-guild explicit selection gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuildChoice {
    pub guild: CandidateGuild,
    pub existing_context_id: Option<String>,
}

/// Outcome of the `0` / `1` / `>1` / duplicate-guild enrollment gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GuildGateOutcome {
    /// Bot is not yet invited to any server (`0` guilds).
    NoGuilds { invite_url: String },
    /// Bot is in exactly `1` server that is not yet enrolled.
    ReadySingleGuild { guild: CandidateGuild },
    /// Bot is in exactly `1` server that is already enrolled (steer to In-Place Token Rotation).
    DuplicateGuild {
        guild: CandidateGuild,
        existing_context_id: String,
        existing_guild_name: String,
    },
    /// Bot belongs to `> 1` servers; operator must explicitly pick 1 guild.
    SelectGuild { choices: Vec<GuildChoice> },
}

/// Evaluates the `0` / `1` / `>1` / duplicate-guild enrollment gate.
pub fn evaluate_guild_gate(
    bot_app_id: &Snowflake,
    guilds: &[CandidateGuild],
    existing_vaults: &[ServerVault],
) -> GuildGateOutcome {
    if guilds.is_empty() {
        return GuildGateOutcome::NoGuilds {
            invite_url: build_oauth2_invite_url(bot_app_id),
        };
    }

    let existing_by_guild: HashMap<&str, &ServerVault> = existing_vaults
        .iter()
        .map(|v| (v.guild_id.as_str(), v))
        .collect();

    if guilds.len() == 1 {
        let guild = guilds[0].clone();
        if let Some(existing) = existing_by_guild.get(guild.guild_id.as_str()) {
            return GuildGateOutcome::DuplicateGuild {
                guild,
                existing_context_id: existing.context_id.clone(),
                existing_guild_name: existing.guild_name.clone(),
            };
        }
        return GuildGateOutcome::ReadySingleGuild { guild };
    }

    let choices = guilds
        .iter()
        .map(|guild| GuildChoice {
            existing_context_id: existing_by_guild
                .get(guild.guild_id.as_str())
                .map(|v| v.context_id.clone()),
            guild: guild.clone(),
        })
        .collect();

    GuildGateOutcome::SelectGuild { choices }
}

/// Ephemeral in-memory enrollment candidate (`0` disk/Keyring writes until guild confirmed).
///
/// The bot token is held strictly in `Zeroizing<String>`, redacted in `Debug`, and cannot be
/// serialized across IPC.
pub struct EnrollmentCandidate {
    bot_token: Zeroizing<String>,
    bot_user_id: Snowflake,
    bot_username: String,
    bot_app_id: Snowflake,
    application_name: Option<String>,
    application_flags: u64,
    intent_status: MessageContentIntentStatus,
    guilds: Vec<CandidateGuild>,
}

impl fmt::Debug for EnrollmentCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentCandidate")
            .field("bot_token", &"[REDACTED]")
            .field("bot_user_id", &self.bot_user_id)
            .field("bot_username", &self.bot_username)
            .field("bot_app_id", &self.bot_app_id)
            .field("application_name", &self.application_name)
            .field("application_flags", &self.application_flags)
            .field("intent_status", &self.intent_status)
            .field("guilds", &self.guilds)
            .finish()
    }
}

/// Non-secret snapshot of an `EnrollmentCandidate` safe to send to the UI over Tauri IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnrollmentCandidateSnapshot {
    pub bot_user_id: Snowflake,
    pub bot_username: String,
    pub bot_app_id: Snowflake,
    pub application_name: Option<String>,
    pub application_flags: u64,
    pub intent_status: MessageContentIntentStatus,
    pub invite_url: String,
    pub gate: GuildGateOutcome,
}

impl EnrollmentCandidate {
    /// Constructs a validated ephemeral candidate without performing any disk or Keyring I/O.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bot_token: Zeroizing<String>,
        bot_user_id: Snowflake,
        bot_username: String,
        bot_app_id: Snowflake,
        application_name: Option<String>,
        application_flags: u64,
        guilds: Vec<CandidateGuild>,
    ) -> Result<Self, OnboardingError> {
        validate_bot_token_shape(bot_token.as_str())?;
        let intent_status = check_message_content_intent(application_flags);
        Ok(Self {
            bot_token,
            bot_user_id,
            bot_username,
            bot_app_id,
            application_name,
            application_flags,
            intent_status,
            guilds,
        })
    }

    pub fn bot_app_id(&self) -> &Snowflake {
        &self.bot_app_id
    }

    pub fn intent_status(&self) -> MessageContentIntentStatus {
        self.intent_status
    }

    pub fn guilds(&self) -> &[CandidateGuild] {
        &self.guilds
    }

    /// Returns a `Zeroizing<String>` clone of the staged token for lock-free outbound HTTP probes.
    pub(crate) fn clone_token_for_probe(&self) -> Zeroizing<String> {
        self.bot_token.clone()
    }

    /// Updates application metadata and `Message Content Intent` flags after an operator portal toggle.
    pub fn update_application_metadata(&mut self, name: Option<String>, flags: u64) {
        self.application_name = name;
        self.update_application_flags(flags);
    }

    /// Updates the candidate's `Message Content Intent` flags after an operator portal toggle.
    pub fn update_application_flags(&mut self, flags: u64) {
        self.application_flags = flags;
        self.intent_status = check_message_content_intent(flags);
    }

    /// Replaces the candidate's discovered guilds after an OAuth2 invite poll.
    pub fn update_guilds(&mut self, guilds: Vec<CandidateGuild>) {
        self.guilds = guilds;
    }

    /// Builds a non-secret snapshot evaluated against `existing_vaults`.
    pub fn snapshot(&self, existing_vaults: &[ServerVault]) -> EnrollmentCandidateSnapshot {
        EnrollmentCandidateSnapshot {
            bot_user_id: self.bot_user_id.clone(),
            bot_username: self.bot_username.clone(),
            bot_app_id: self.bot_app_id.clone(),
            application_name: self.application_name.clone(),
            application_flags: self.application_flags,
            intent_status: self.intent_status,
            invite_url: build_oauth2_invite_url(&self.bot_app_id),
            gate: evaluate_guild_gate(&self.bot_app_id, &self.guilds, existing_vaults),
        }
    }
}

/// Errors produced during ephemeral onboarding, intent checks, and guild confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OnboardingError {
    #[error(transparent)]
    TokenShape(#[from] TokenShapeError),

    #[error("provided token does not belong to a Discord bot account")]
    NotABotToken,

    #[error("Discord rejected the bot token (HTTP {status})")]
    Unauthorized { status: u16 },

    #[error("Discord API request failed for '{endpoint}' with HTTP {status}")]
    UnexpectedHttpStatus { endpoint: &'static str, status: u16 },

    #[error("failed to parse Discord response from '{endpoint}': {reason}")]
    InvalidResponse {
        endpoint: &'static str,
        reason: String,
    },

    #[error("Message Content Intent is disabled for bot application '{bot_app_id}'; enable it in the Discord Developer Portal and re-check")]
    MessageContentIntentMissing { bot_app_id: String },

    #[error("selected guild_id '{guild_id}' is not accessible to this bot candidate")]
    GuildNotInCandidate { guild_id: String },

    #[error("guild_id '{guild_id}' is already enrolled as context '{existing_context_id}'; use in-place token rotation")]
    DuplicateGuild {
        guild_id: String,
        existing_context_id: String,
    },

    #[error(transparent)]
    Client(#[from] ClientError),

    #[error(transparent)]
    Vault(#[from] VaultError),
}

#[derive(Debug, Deserialize)]
struct UserMePayload {
    id: Snowflake,
    username: String,
    #[serde(default)]
    bot: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ApplicationMePayload {
    id: Snowflake,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    flags: u64,
}

/// Parses and validates `GET /users/@me`, rejecting non-bot user tokens.
pub fn parse_user_me_response(body: &str) -> Result<(Snowflake, String), OnboardingError> {
    let payload: UserMePayload =
        serde_json::from_str(body).map_err(|err| OnboardingError::InvalidResponse {
            endpoint: "/users/@me",
            reason: err.to_string(),
        })?;
    if payload.bot != Some(true) {
        return Err(OnboardingError::NotABotToken);
    }
    Ok((payload.id, payload.username))
}

/// Parses `GET /applications/@me` returning `(bot_app_id, name, flags)`.
pub fn parse_application_me_response(
    body: &str,
) -> Result<(Snowflake, Option<String>, u64), OnboardingError> {
    let payload: ApplicationMePayload =
        serde_json::from_str(body).map_err(|err| OnboardingError::InvalidResponse {
            endpoint: "/applications/@me",
            reason: err.to_string(),
        })?;
    Ok((payload.id, payload.name, payload.flags))
}

/// Parses `GET /users/@me/guilds` preserving 64-bit decimal-string Snowflakes.
pub fn parse_user_guilds_response(body: &str) -> Result<Vec<CandidateGuild>, OnboardingError> {
    serde_json::from_str::<Vec<CandidateGuild>>(body).map_err(|err| {
        OnboardingError::InvalidResponse {
            endpoint: "/users/@me/guilds",
            reason: err.to_string(),
        }
    })
}

fn fetch_endpoint_json<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    endpoint: &'static str,
    bot_token: &Zeroizing<String>,
) -> Result<String, OnboardingError> {
    let resp = client.execute_enrollment_probe(endpoint, bot_token)?;
    match resp.status {
        200..=299 => Ok(resp.body),
        401 | 403 => Err(OnboardingError::Unauthorized {
            status: resp.status,
        }),
        status => Err(OnboardingError::UnexpectedHttpStatus { endpoint, status }),
    }
}

/// Performs ephemeral discovery (`users/@me`, `applications/@me`, `users/@me/guilds`) through
/// `DiscordRestClient` with zero disk or OS Keyring writes.
pub fn verify_candidate<T: HttpTransport, C: Clock>(
    raw_token: Zeroizing<String>,
    client: &DiscordRestClient<T, C>,
) -> Result<EnrollmentCandidate, OnboardingError> {
    validate_bot_token_shape(raw_token.as_str())?;

    let user_body = fetch_endpoint_json(client, "/users/@me", &raw_token)?;
    let (bot_user_id, bot_username) = parse_user_me_response(&user_body)?;

    let app_body = fetch_endpoint_json(client, "/applications/@me", &raw_token)?;
    let (bot_app_id, application_name, application_flags) =
        parse_application_me_response(&app_body)?;

    let guilds_body = fetch_endpoint_json(client, "/users/@me/guilds", &raw_token)?;
    let guilds = parse_user_guilds_response(&guilds_body)?;

    EnrollmentCandidate::new(
        raw_token,
        bot_user_id,
        bot_username,
        bot_app_id,
        application_name,
        application_flags,
        guilds,
    )
}

/// Probes `GET /applications/@me` using a staged token without holding any candidate lock.
pub fn probe_candidate_intent<T: HttpTransport, C: Clock>(
    bot_token: &Zeroizing<String>,
    client: &DiscordRestClient<T, C>,
) -> Result<(Option<String>, u64), OnboardingError> {
    let app_body = fetch_endpoint_json(client, "/applications/@me", bot_token)?;
    let (_app_id, app_name, flags) = parse_application_me_response(&app_body)?;
    Ok((app_name, flags))
}

/// Probes `GET /users/@me/guilds` using a staged token without holding any candidate lock.
pub fn probe_candidate_guilds<T: HttpTransport, C: Clock>(
    bot_token: &Zeroizing<String>,
    client: &DiscordRestClient<T, C>,
) -> Result<Vec<CandidateGuild>, OnboardingError> {
    let guilds_body = fetch_endpoint_json(client, "/users/@me/guilds", bot_token)?;
    parse_user_guilds_response(&guilds_body)
}

/// Re-checks `GET /applications/@me` for an existing ephemeral candidate after portal changes.
pub fn recheck_candidate_intent<T: HttpTransport, C: Clock>(
    candidate: &mut EnrollmentCandidate,
    client: &DiscordRestClient<T, C>,
) -> Result<MessageContentIntentStatus, OnboardingError> {
    let (app_name, flags) = probe_candidate_intent(&candidate.bot_token, client)?;
    candidate.update_application_metadata(app_name, flags);
    Ok(candidate.intent_status)
}

/// Polls `GET /users/@me/guilds` for an existing ephemeral candidate after OAuth2 invite.
pub fn refresh_candidate_guilds<T: HttpTransport, C: Clock>(
    candidate: &mut EnrollmentCandidate,
    client: &DiscordRestClient<T, C>,
) -> Result<Vec<CandidateGuild>, OnboardingError> {
    let guilds = probe_candidate_guilds(&candidate.bot_token, client)?;
    candidate.update_guilds(guilds.clone());
    Ok(guilds)
}

/// Validates all recoverable pre-commit invariants against a borrowed `&EnrollmentCandidate`
/// so callers (such as Tauri IPC handlers) can preserve the staged candidate on recoverable
/// errors (`MessageContentIntentMissing`, `GuildNotInCandidate`, `DuplicateGuild`, or invalid
/// directory paths) instead of destroying it prematurely.
pub fn validate_enrollment_confirmation<K: KeyringStore, I: IndexStore>(
    candidate: &EnrollmentCandidate,
    selected_guild_id: &Snowflake,
    harvest_base_dir: &Path,
    audit_export_dir: &Path,
    registry: &VaultRegistry<K, I>,
) -> Result<CandidateGuild, OnboardingError> {
    if !candidate.intent_status.is_enabled() {
        return Err(OnboardingError::MessageContentIntentMissing {
            bot_app_id: candidate.bot_app_id.to_string(),
        });
    }

    let selected_guild = candidate
        .guilds
        .iter()
        .find(|g| &g.guild_id == selected_guild_id)
        .ok_or_else(|| OnboardingError::GuildNotInCandidate {
            guild_id: selected_guild_id.to_string(),
        })?
        .clone();

    validate_dir_path("harvest_base_dir", harvest_base_dir)?;
    validate_dir_path("audit_export_dir", audit_export_dir)?;

    if let Some(existing) = registry.find_by_guild_id(selected_guild_id)? {
        return Err(OnboardingError::DuplicateGuild {
            guild_id: selected_guild_id.to_string(),
            existing_context_id: existing.context_id,
        });
    }

    Ok(selected_guild)
}

/// Consumes an ephemeral `EnrollmentCandidate` and commits a single confirmed guild using
/// Keyring-first compensated dual-write ordering.
///
/// Fails closed (leaving `0` Keyring or disk writes) if `Message Content Intent` is disabled,
/// `selected_guild_id` is absent from the candidate, or `selected_guild_id` is already enrolled.
/// Because `candidate` is taken by value, its `Zeroizing<String>` token is wiped on return.
pub fn confirm_and_enroll<K: KeyringStore, I: IndexStore>(
    candidate: EnrollmentCandidate,
    selected_guild_id: &Snowflake,
    harvest_base_dir: PathBuf,
    audit_export_dir: PathBuf,
    now_unix_ms: u64,
    registry: &VaultRegistry<K, I>,
) -> Result<ServerVault, OnboardingError> {
    let selected_guild = validate_enrollment_confirmation(
        &candidate,
        selected_guild_id,
        &harvest_base_dir,
        &audit_export_dir,
        registry,
    )?;

    let EnrollmentCandidate {
        bot_token,
        bot_app_id,
        ..
    } = candidate;

    registry
        .enroll_vault(EnrollVaultRequest {
            context_id: None,
            guild_id: selected_guild.guild_id,
            guild_name: selected_guild.name,
            bot_app_id,
            harvest_base_dir,
            audit_export_dir,
            bot_token,
            now_unix_ms,
        })
        .map_err(OnboardingError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discord_core::client::{GovernorConfig, HttpRequest, HttpResponse, TransportError};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const GUILD_A: &str = "18446744073709551615";
    const GUILD_B: &str = "987654321098765432";
    const APP_A: &str = "111222333444555666";
    const BOT_USER: &str = "222333444555666777";
    const CANARY_TOKEN: &str = "MTExMjIyMzMzNDQ0.GhIjKl.MnOpQrStUvWxYz0123456789";

    #[derive(Clone)]
    struct FixedClock(Instant);

    impl Clock for FixedClock {
        fn now(&self) -> Instant {
            self.0
        }
        fn sleep(&self, _duration: Duration) {}
    }

    #[derive(Clone, Default)]
    struct QueueTransport(Arc<Mutex<VecDeque<(u16, String)>>>);

    impl QueueTransport {
        fn push(&self, status: u16, body: &str) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push_back((status, body.to_string()));
            }
        }
    }

    impl HttpTransport for QueueTransport {
        fn execute(&self, _request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            let (status, body) = self
                .0
                .lock()
                .map_err(|_| TransportError::Connection("poisoned".to_string()))?
                .pop_front()
                .unwrap_or((500, "{}".to_string()));
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body,
            })
        }
    }

    fn sf(raw: &str) -> Result<Snowflake, String> {
        Snowflake::parse(raw).map_err(|e| e.to_string())
    }

    #[test]
    fn token_shape_validator_catches_common_user_paste_mistakes() {
        assert_eq!(validate_bot_token_shape(CANARY_TOKEN), Ok(()));
        assert_eq!(validate_bot_token_shape(""), Err(TokenShapeError::Empty));
        assert_eq!(
            validate_bot_token_shape("111222333444555666"),
            Err(TokenShapeError::LooksLikeSnowflakeId)
        );
        assert_eq!(
            validate_bot_token_shape("abcdefghijklmnopqrstuvwxyz012345"),
            Err(TokenShapeError::LooksLikeClientSecret)
        );
        assert_eq!(
            validate_bot_token_shape("only.two"),
            Err(TokenShapeError::InvalidSegmentCount)
        );
        assert_eq!(
            validate_bot_token_shape("a.b.c.d"),
            Err(TokenShapeError::InvalidSegmentCount)
        );
        assert_eq!(
            validate_bot_token_shape("a..c"),
            Err(TokenShapeError::EmptySegment)
        );
        assert_eq!(
            validate_bot_token_shape("a.b c.d"),
            Err(TokenShapeError::ContainsWhitespaceOrControl)
        );
        assert_eq!(
            validate_bot_token_shape("a.b$.c"),
            Err(TokenShapeError::InvalidCharacters)
        );
    }

    #[test]
    fn intent_check_handles_verified_limited_and_missing_bits() {
        assert_eq!(GATEWAY_MESSAGE_CONTENT, 1 << 18);
        assert_eq!(GATEWAY_MESSAGE_CONTENT_LIMITED, 1 << 19);
        assert_eq!(MESSAGE_CONTENT_INTENT_MASK, (1 << 18) | (1 << 19));

        assert_eq!(
            check_message_content_intent(0),
            MessageContentIntentStatus::Missing
        );
        assert!(!check_message_content_intent(0).is_enabled());

        assert_eq!(
            check_message_content_intent(1 << 19),
            MessageContentIntentStatus::Limited
        );
        assert!(check_message_content_intent(1 << 19).is_enabled());

        assert_eq!(
            check_message_content_intent(1 << 18),
            MessageContentIntentStatus::Verified
        );
        assert_eq!(
            check_message_content_intent((1 << 18) | (1 << 19)),
            MessageContentIntentStatus::Verified
        );
    }

    #[test]
    fn oauth2_invite_url_uses_exact_17180992640_bitmask() -> Result<(), String> {
        let app_id = sf(APP_A)?;
        assert_eq!(
            build_oauth2_invite_url(&app_id),
            format!(
                "https://discord.com/oauth2/authorize?client_id={APP_A}&permissions=17180992640&integration_type=0&scope=bot"
            )
        );
        Ok(())
    }

    #[test]
    fn guild_gate_handles_zero_single_duplicate_and_multi_guild() -> Result<(), String> {
        let app_id = sf(APP_A)?;
        let g_a = CandidateGuild {
            guild_id: sf(GUILD_A)?,
            name: "Alpha".to_string(),
            icon: None,
            permissions: Some("17180992640".to_string()),
        };
        let g_b = CandidateGuild {
            guild_id: sf(GUILD_B)?,
            name: "Beta".to_string(),
            icon: None,
            permissions: None,
        };
        let existing = vec![ServerVault {
            context_id: "ctx-existing".to_string(),
            guild_id: sf(GUILD_A)?,
            guild_name: "Alpha Enrolled".to_string(),
            bot_app_id: sf(APP_A)?,
            harvest_folder_name: format!("alpha_{GUILD_A}"),
            harvest_base_dir: PathBuf::from("C:/vault/h"),
            audit_export_dir: PathBuf::from("C:/vault/a"),
            credential_status: crate::discord_core::vault_registry::CredentialStatus::Present,
            enrolled_at_unix_ms: 1,
            token_rotated_at_unix_ms: 1,
        }];

        // 0 guilds -> invite URL
        let zero = evaluate_guild_gate(&app_id, &[], &existing);
        assert!(matches!(zero, GuildGateOutcome::NoGuilds { .. }));

        // 1 new guild -> ReadySingleGuild
        let one_new = evaluate_guild_gate(&app_id, std::slice::from_ref(&g_b), &existing);
        assert!(matches!(one_new, GuildGateOutcome::ReadySingleGuild { .. }));

        // 1 existing guild -> DuplicateGuild
        let one_dup = evaluate_guild_gate(&app_id, std::slice::from_ref(&g_a), &existing);
        assert_eq!(
            one_dup,
            GuildGateOutcome::DuplicateGuild {
                guild: g_a.clone(),
                existing_context_id: "ctx-existing".to_string(),
                existing_guild_name: "Alpha Enrolled".to_string(),
            }
        );

        // >1 guilds -> SelectGuild marking existing_context_id on duplicate
        let multi = evaluate_guild_gate(&app_id, &[g_a, g_b], &existing);
        match multi {
            GuildGateOutcome::SelectGuild { choices } => {
                assert_eq!(choices.len(), 2);
                assert_eq!(
                    choices[0].existing_context_id.as_deref(),
                    Some("ctx-existing")
                );
                assert_eq!(choices[1].existing_context_id, None);
            }
            other => return Err(format!("expected SelectGuild, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn verify_candidate_redacts_secret_and_supports_recheck_and_refresh() -> Result<(), String> {
        let transport = QueueTransport::default();
        transport.push(
            200,
            &format!(r#"{{"id":"{BOT_USER}","username":"BuddyBot","bot":true}}"#),
        );
        transport.push(
            200,
            &format!(r#"{{"id":"{APP_A}","name":"BuddyApp","flags":0}}"#),
        );
        transport.push(200, "[]");
        // Re-check intent response (limited bit enabled)
        transport.push(
            200,
            &format!(r#"{{"id":"{APP_A}","name":"BuddyApp","flags":524288}}"#),
        );
        // Refresh guilds response
        transport.push(
            200,
            &format!(r#"[{{"id":"{GUILD_A}","name":"Buddy Guild"}}]"#),
        );

        let client = DiscordRestClient::new(
            transport,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )
        .map_err(|e| e.to_string())?;

        let mut candidate = verify_candidate(Zeroizing::new(CANARY_TOKEN.to_string()), &client)
            .map_err(|e| e.to_string())?;
        assert_eq!(
            candidate.intent_status(),
            MessageContentIntentStatus::Missing
        );
        assert!(candidate.guilds().is_empty());

        let dbg = format!("{candidate:?}");
        assert!(!dbg.contains(CANARY_TOKEN));
        assert!(dbg.contains("[REDACTED]"));

        let snap_json =
            serde_json::to_string(&candidate.snapshot(&[])).map_err(|e| e.to_string())?;
        assert!(!snap_json.contains(CANARY_TOKEN));
        assert!(snap_json.contains(&format!(r#""bot_app_id":"{APP_A}""#)));

        let status =
            recheck_candidate_intent(&mut candidate, &client).map_err(|e| e.to_string())?;
        assert_eq!(status, MessageContentIntentStatus::Limited);

        let guilds =
            refresh_candidate_guilds(&mut candidate, &client).map_err(|e| e.to_string())?;
        assert_eq!(guilds.len(), 1);
        assert_eq!(guilds[0].guild_id.as_str(), GUILD_A);
        let serialized_guild = serde_json::to_string(&guilds[0]).map_err(|e| e.to_string())?;
        assert!(serialized_guild.contains(&format!(r#""guild_id":"{GUILD_A}""#)));
        assert!(!serialized_guild.contains(r#""id":"#));
        Ok(())
    }

    #[test]
    fn parse_user_me_rejects_non_bot_user_token() {
        let body = format!(r#"{{"id":"{BOT_USER}","username":"HumanUser","bot":false}}"#);
        assert_eq!(
            parse_user_me_response(&body),
            Err(OnboardingError::NotABotToken)
        );
    }
}
