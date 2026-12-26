pub mod discord_core;

use discord_core::audit::{
    self, AuditActionCategory, AuditError, AuditExportFilters, AuditExportFormat,
    AuditExportReceipt, AuditLogQuery, DecodedAuditEntry, DecodedAuditLogPage,
    DEFAULT_AUDIT_PAGE_LIMIT,
};
use discord_core::client::{
    AuthorizedRequest, ClientError, Clock, DiscordRestClient, GovernorConfig, HttpMethod,
    HttpTransport, MajorParam, ReqwestTransport, SystemClock,
};
use discord_core::filter::{CompiledFilter, FilterError, FilterStats, MessageFilter};
use discord_core::harvester::{
    self, HarvestOutcome, HarvestProgress, HarvestRequest, HarvesterConfig, HarvesterError,
    ReqwestCdnTransport,
};
use discord_core::lease::{
    ActiveOperationKind, ClosedLeaseReceipt, FirewallViolation, LeaseError, LeaseManager,
    LeaseSnapshot,
};
use discord_core::onboarding::{
    self, EnrollmentCandidate, EnrollmentCandidateSnapshot, OnboardingError, TokenShapeError,
};
use discord_core::permissions::{
    self, BotMemberContext, ChannelPermissionReport, GuildChannel, GuildChannelTree, GuildRole,
    PermissionFetchError,
};
use discord_core::purger::{
    self, PurgeConfig, PurgeControl, PurgeOutcome, PurgeProgress, PurgeRequest, PurgerError,
};
use discord_core::snowflake::{
    self, DiscordMessage, PageRequest, PagerError, DISCORD_MESSAGES_PAGE_LIMIT,
};
use discord_core::vault_registry::{
    FileIndexStore, IndexStore, KeyringError, KeyringStore, OsKeyringStore, RotateTokenRequest,
    ServerVault, Snowflake, VaultError, VaultRegistry,
};
use discord_core::AppInfo;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

/// Structured `snake_case` IPC error returned by Tauri command adapters (zero secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IpcError {
    pub code: &'static str,
    pub message: String,
}

impl IpcError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn lock_poisoned(resource: &str) -> Self {
        Self::new(
            "lock_poisoned",
            format!("internal {resource} lock poisoned"),
        )
    }

    fn task_join(err: impl std::fmt::Display) -> Self {
        Self::new("task_join_error", format!("background task failed: {err}"))
    }
}

impl From<VaultError> for IpcError {
    fn from(err: VaultError) -> Self {
        let code = match err {
            VaultError::InvalidSnowflake { .. } => "invalid_snowflake",
            VaultError::DuplicateGuild { .. } => "duplicate_guild",
            VaultError::NotFound { .. } => "vault_not_found",
            VaultError::GuildMismatch { .. } => "guild_mismatch",
            VaultError::CredentialMissing { .. } => "credential_missing",
            VaultError::InvalidDirectory { .. } => "invalid_directory",
            VaultError::Keyring(KeyringError::Unavailable(_)) => "keyring_unavailable",
            VaultError::Keyring(_) => "keyring_error",
            VaultError::EmptyToken => "invalid_token",
            VaultError::LockPoisoned => "lock_poisoned",
            _ => "vault_error",
        };
        Self::new(code, err.to_string())
    }
}

impl From<FirewallViolation> for IpcError {
    fn from(err: FirewallViolation) -> Self {
        Self::new("firewall_violation", err.to_string())
    }
}

impl From<ClientError> for IpcError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Firewall(violation) => Self::from(violation),
            ClientError::CircuitBreakerOpen { .. } => {
                Self::new("circuit_breaker_open", err.to_string())
            }
            ClientError::RateLimitExhausted { .. } => {
                Self::new("rate_limit_exhausted", err.to_string())
            }
            ClientError::Transport(_) => Self::new("network_error", err.to_string()),
            _ => Self::new("client_error", err.to_string()),
        }
    }
}

impl From<PermissionFetchError> for IpcError {
    fn from(err: PermissionFetchError) -> Self {
        match err {
            PermissionFetchError::Firewall(violation) => Self::from(violation),
            PermissionFetchError::Client(client_err) => Self::from(client_err),
            PermissionFetchError::AccessLost { .. } => Self::new("access_lost", err.to_string()),
            _ => Self::new("permission_fetch_error", err.to_string()),
        }
    }
}

impl From<LeaseError> for IpcError {
    fn from(err: LeaseError) -> Self {
        match err {
            LeaseError::Firewall(violation) => Self::from(violation),
            LeaseError::CloseBlocked { .. } => Self::new("close_blocked", err.to_string()),
            LeaseError::LeaseAlreadyActive { .. } => {
                Self::new("lease_already_active", err.to_string())
            }
            LeaseError::OperationAlreadyActive { .. } => {
                Self::new("operation_already_active", err.to_string())
            }
            LeaseError::Vault(vault_err) => Self::from(vault_err),
            _ => Self::new("lease_error", err.to_string()),
        }
    }
}

impl From<TokenShapeError> for IpcError {
    fn from(err: TokenShapeError) -> Self {
        Self::new("invalid_token", err.to_string())
    }
}

impl From<OnboardingError> for IpcError {
    fn from(err: OnboardingError) -> Self {
        match err {
            OnboardingError::TokenShape(shape) => Self::from(shape),
            OnboardingError::MessageContentIntentMissing { .. } => {
                Self::new("intent_missing", err.to_string())
            }
            OnboardingError::DuplicateGuild { .. } => Self::new("duplicate_guild", err.to_string()),
            OnboardingError::GuildNotInCandidate { .. } => {
                Self::new("guild_not_in_candidate", err.to_string())
            }
            OnboardingError::Unauthorized { .. } => Self::new("unauthorized", err.to_string()),
            OnboardingError::NotABotToken => Self::new("not_a_bot_token", err.to_string()),
            OnboardingError::Client(client_err) => Self::from(client_err),
            OnboardingError::Vault(vault_err) => Self::from(vault_err),
            _ => Self::new("onboarding_error", err.to_string()),
        }
    }
}

impl From<PagerError> for IpcError {
    fn from(err: PagerError) -> Self {
        match err {
            PagerError::Firewall(violation) => Self::from(violation),
            PagerError::Client(client_err) => Self::from(client_err),
            PagerError::Vault(vault_err) => Self::from(vault_err),
            PagerError::Cancelled => Self::new("operation_cancelled", err.to_string()),
            PagerError::InvalidPageSize { .. } => Self::new("invalid_page_size", err.to_string()),
            PagerError::ChannelIdMismatch { .. } => {
                Self::new("channel_id_mismatch", err.to_string())
            }
            _ => Self::new("pager_error", err.to_string()),
        }
    }
}

impl From<FilterError> for IpcError {
    fn from(err: FilterError) -> Self {
        match err {
            FilterError::InvalidRegex { .. } => Self::new("invalid_regex", err.to_string()),
            FilterError::InvalidDateRange { .. } => {
                Self::new("invalid_date_range", err.to_string())
            }
            FilterError::InvalidSizeRange { .. } => {
                Self::new("invalid_size_range", err.to_string())
            }
            FilterError::Vault(vault_err) => Self::from(vault_err),
            FilterError::Snowflake(_) => Self::new("invalid_snowflake", err.to_string()),
        }
    }
}

impl From<HarvesterError> for IpcError {
    fn from(err: HarvesterError) -> Self {
        match err {
            HarvesterError::Firewall(violation) => Self::from(violation),
            HarvesterError::Vault(vault_err) => Self::from(vault_err),
            HarvesterError::PathEscape { .. } => Self::new("path_escape", err.to_string()),
            HarvesterError::InvalidUrl { .. } => Self::new("invalid_url", err.to_string()),
            HarvesterError::AttachmentTooLarge { .. } => {
                Self::new("attachment_too_large", err.to_string())
            }
            HarvesterError::TotalBudgetExceeded { .. } => {
                Self::new("total_budget_exceeded", err.to_string())
            }
            HarvesterError::SizeMismatch { .. } => Self::new("size_mismatch", err.to_string()),
            HarvesterError::ChannelIdMismatch { .. } => {
                Self::new("channel_id_mismatch", err.to_string())
            }
            _ => Self::new("harvester_error", err.to_string()),
        }
    }
}

impl From<PurgerError> for IpcError {
    fn from(err: PurgerError) -> Self {
        match err {
            PurgerError::Firewall(violation) => Self::from(violation),
            PurgerError::Client(client_err) => Self::from(client_err),
            PurgerError::Harvester(harv_err) => Self::from(harv_err),
            PurgerError::Pager(pager_err) => Self::from(pager_err),
            PurgerError::ConfirmationMismatch { .. } => {
                Self::new("confirmation_mismatch", err.to_string())
            }
            PurgerError::ChannelIdMismatch { .. } => {
                Self::new("channel_id_mismatch", err.to_string())
            }
            PurgerError::InvalidBatchSize { .. } => {
                Self::new("invalid_batch_size", err.to_string())
            }
            PurgerError::Phase1BarrierAborted { .. } => {
                Self::new("phase1_barrier_aborted", err.to_string())
            }
            PurgerError::MissingPermissions { .. } => {
                Self::new("missing_permissions", err.to_string())
            }
            PurgerError::PinnedMessageProtected { .. } => {
                Self::new("pinned_message_protected", err.to_string())
            }
            PurgerError::Serialization(_) => Self::new("serialization_error", err.to_string()),
            PurgerError::Snowflake(_) => Self::new("invalid_snowflake", err.to_string()),
        }
    }
}

impl From<AuditError> for IpcError {
    fn from(err: AuditError) -> Self {
        match err {
            AuditError::Firewall(violation) => Self::from(violation),
            AuditError::Client(client_err) => Self::from(client_err),
            AuditError::Vault(vault_err) => Self::from(vault_err),
            AuditError::Snowflake(_) => Self::new("invalid_snowflake", err.to_string()),
            AuditError::InvalidPageSize { .. } => Self::new("invalid_page_size", err.to_string()),
            AuditError::PathEscape { .. } => Self::new("path_escape", err.to_string()),
            AuditError::HttpStatus { status: 401 | 403, .. } => {
                Self::new("access_lost", err.to_string())
            }
            AuditError::HttpStatus { .. } => Self::new("discord_error", err.to_string()),
            AuditError::InvalidResponse { .. } => Self::new("invalid_response", err.to_string()),
            AuditError::Io(_) => Self::new("io_error", err.to_string()),
            AuditError::Serialization(_) => Self::new("serialization_error", err.to_string()),
        }
    }
}

/// IPC response for lease-scoped channel scanning and predicate filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanChannelResult {
    pub lease_epoch: u64,
    pub guild_id: Snowflake,
    pub channel_id: Snowflake,
    pub channel_name: Option<String>,
    pub matched_messages: Vec<DiscordMessage>,
    pub matched_attachment_ids: HashMap<String, Vec<Snowflake>>,
    pub filter_stats: FilterStats,
    pub pages_fetched: usize,
    pub exhausted: bool,
    pub next_before: Option<Snowflake>,
}

/// Active cooperative control handle registered while a purge is running.
struct ActivePurgeSlot {
    expected_epoch: u64,
    control: Arc<PurgeControl>,
}

/// Tauri event name emitted for lease-fenced media harvest progress updates.
pub const EVENT_HARVEST_PROGRESS: &str = "harvest_progress";

/// Tauri event name emitted for lease-fenced two-phase purge progress updates.
pub const EVENT_PURGE_PROGRESS: &str = "purge_progress";

const DEFAULT_CDN_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct EnrollmentCandidateSlot {
    generation: u64,
    candidate: Option<EnrollmentCandidate>,
}

struct ActiveCancelSlot {
    expected_epoch: u64,
    flag: Arc<AtomicBool>,
}

/// Application state managed by Tauri holding zero-secret registry metadata, the single-active
/// `LeaseManager`, at most one ephemeral `zeroize` `EnrollmentCandidate`, and the governed
/// Discord REST v10 client.
pub struct AppState {
    registry: Arc<VaultRegistry<OsKeyringStore, FileIndexStore>>,
    leases: Arc<Mutex<LeaseManager>>,
    lease_drain: Arc<Condvar>,
    enrollment_candidate: Arc<Mutex<EnrollmentCandidateSlot>>,
    discord_client: Arc<DiscordRestClient<ReqwestTransport>>,
    cdn_transport: Arc<ReqwestCdnTransport>,
    active_cancel: Arc<Mutex<Option<ActiveCancelSlot>>>,
    active_purge: Arc<Mutex<Option<ActivePurgeSlot>>>,
}

impl AppState {
    pub fn try_new(config_dir: PathBuf) -> Result<Self, String> {
        let transport = ReqwestTransport::new().map_err(|err| err.to_string())?;
        let discord_client =
            DiscordRestClient::new(transport, SystemClock, GovernorConfig::default())
                .map_err(|err| err.to_string())?;
        let cdn_transport =
            ReqwestCdnTransport::new(DEFAULT_CDN_TIMEOUT).map_err(|err| err.to_string())?;
        Ok(Self {
            registry: Arc::new(VaultRegistry::new(config_dir, OsKeyringStore::default())),
            leases: Arc::new(Mutex::new(LeaseManager::new())),
            lease_drain: Arc::new(Condvar::new()),
            enrollment_candidate: Arc::new(Mutex::new(EnrollmentCandidateSlot::default())),
            discord_client: Arc::new(discord_client),
            cdn_transport: Arc::new(cdn_transport),
            active_cancel: Arc::new(Mutex::new(None)),
            active_purge: Arc::new(Mutex::new(None)),
        })
    }
}

/// RAII guard tracking a transient `Arc<ContextLease>` handle held outside `leases` mutex.
///
/// Drops the `Arc<ContextLease>` FIRST on exit before decrementing `in_flight_tasks` and
/// notifying `lease_drain`, ensuring `close_vault_lease` observes `Arc::strong_count == 1`.
struct LeaseTaskGuard<'a> {
    lease: Option<Arc<discord_core::lease::ContextLease>>,
    leases: &'a Mutex<LeaseManager>,
    drain: &'a Condvar,
}

impl<'a> LeaseTaskGuard<'a> {
    fn acquire(
        leases: &'a Mutex<LeaseManager>,
        drain: &'a Condvar,
        expected_epoch: u64,
    ) -> Result<Self, IpcError> {
        let lease = {
            let mut guard = leases
                .lock()
                .map_err(|_| IpcError::lock_poisoned("lease"))?;
            guard
                .acquire_lease_handle(expected_epoch)
                .map_err(IpcError::from)?
        };
        Ok(Self {
            lease: Some(lease),
            leases,
            drain,
        })
    }

    fn lease(&self) -> Result<&discord_core::lease::ContextLease, IpcError> {
        self.lease
            .as_deref()
            .ok_or_else(|| IpcError::new("firewall_violation", "lease handle already released"))
    }
}

impl Drop for LeaseTaskGuard<'_> {
    fn drop(&mut self) {
        // Drop the cloned Arc<ContextLease> BEFORE releasing the task counter.
        let _ = self.lease.take();
        if let Ok(mut guard) = self.leases.lock() {
            guard.release_lease_handle();
            if guard.in_flight_tasks() == 0 {
                self.drain.notify_all();
            }
        }
    }
}

fn ensure_no_active_lease(leases_mutex: &Mutex<LeaseManager>) -> Result<(), IpcError> {
    let leases = leases_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    if leases.is_leased() {
        return Err(IpcError::new(
            "lease_active",
            "close the active server safe before staging or enrolling another server",
        ));
    }
    Ok(())
}

/// Validates an external onboarding URL against the strict Discord HTTPS allowlist.
pub(crate) fn validate_external_discord_url(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":/?&=._-".contains(&b))
    {
        return Err(IpcError::new(
            "invalid_url",
            "external URL contains disallowed characters",
        ));
    }
    if trimmed == "https://discord.com/developers/applications" {
        return Ok(trimmed.to_string());
    }
    if let Some(query) = trimmed.strip_prefix("https://discord.com/oauth2/authorize?") {
        let mut client_id: Option<&str> = None;
        let mut permissions: Option<&str> = None;
        let mut integration_type: Option<&str> = None;
        let mut scope: Option<&str> = None;
        for part in query.split('&') {
            let Some((k, v)) = part.split_once('=') else {
                return Err(IpcError::new(
                    "invalid_url",
                    "malformed OAuth2 invite query parameter",
                ));
            };
            match k {
                "client_id" => client_id = Some(v),
                "permissions" => permissions = Some(v),
                "integration_type" => integration_type = Some(v),
                "scope" => scope = Some(v),
                _ => {
                    return Err(IpcError::new(
                        "invalid_url",
                        "unexpected OAuth2 invite query parameter",
                    ));
                }
            }
        }
        let valid_client = client_id.is_some_and(|v| Snowflake::parse(v).is_ok());
        let valid_perms =
            permissions.is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
        if valid_client && valid_perms && integration_type == Some("0") && scope == Some("bot") {
            return Ok(trimmed.to_string());
        }
    }
    Err(IpcError::new(
        "invalid_url",
        "only Discord Developer Portal and least-privilege OAuth2 invite URLs are permitted",
    ))
}

fn find_channel_permission_report<'a>(
    tree: &'a GuildChannelTree,
    channel_id: &Snowflake,
) -> Option<&'a ChannelPermissionReport> {
    for cat in &tree.categories {
        for ch in &cat.channels {
            if ch.channel.id == *channel_id {
                return Some(&ch.permissions);
            }
            for th in &ch.threads {
                if th.thread.id == *channel_id {
                    return Some(&th.permissions);
                }
            }
        }
    }
    for th in &tree.orphan_threads {
        if th.thread.id == *channel_id {
            return Some(&th.permissions);
        }
    }
    None
}

fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn open_vault_lease_inner<K: KeyringStore, I: IndexStore, T: HttpTransport, C: Clock>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    lease_drain: &Condvar,
    candidate_mutex: &Mutex<EnrollmentCandidateSlot>,
    client: &DiscordRestClient<T, C>,
    context_id: &str,
) -> Result<LeaseSnapshot, IpcError> {
    // Enforce <= 1 hydrated bot token in RAM by clearing any lingering onboarding candidate.
    clear_enrollment_candidate_inner(candidate_mutex)?;

    let (snapshot, lease_guard) = {
        let mut leases = leases_mutex
            .lock()
            .map_err(|_| IpcError::lock_poisoned("lease"))?;
        let snapshot = leases
            .open_from_registry(registry, context_id)
            .map_err(IpcError::from)?;
        let lease = leases
            .acquire_lease_handle(snapshot.lease_epoch)
            .map_err(IpcError::from)?;
        (
            snapshot,
            LeaseTaskGuard {
                lease: Some(lease),
                leases: leases_mutex,
                drain: lease_drain,
            },
        )
    };

    // Perform network reachability probe with `leases_mutex` unlocked so concurrent
    // status/cancel calls are never blocked.
    let verify_result = {
        let lease = lease_guard.lease()?;
        let guild_id = lease.guild_id().clone();
        client.execute_authorized(
            lease,
            &AuthorizedRequest {
                method: HttpMethod::Get,
                route: "GET /guilds/{guild_id}".to_string(),
                path: format!("/guilds/{guild_id}"),
                major_param: MajorParam::Guild(guild_id.clone()),
                target_guild_id: Some(guild_id),
                expected_epoch: snapshot.lease_epoch,
                body: None,
                audit_log_reason: None,
            },
        )
    };

    // Drop our transient Arc<ContextLease> handle before possibly closing the lease.
    drop(lease_guard);

    match verify_result {
        Ok(resp) if (200..=299).contains(&resp.status) => Ok(snapshot),
        Ok(resp) if matches!(resp.status, 401 | 403 | 404) => {
            if let Ok(mut leases) = leases_mutex.lock() {
                let _ = leases.close_lease_for_epoch(snapshot.lease_epoch);
            }
            Err(IpcError::new(
                "access_lost",
                format!(
                    "bot lost access to guild '{}' (HTTP {})",
                    snapshot.guild_id, resp.status
                ),
            ))
        }
        Ok(resp) => {
            if let Ok(mut leases) = leases_mutex.lock() {
                let _ = leases.close_lease_for_epoch(snapshot.lease_epoch);
            }
            Err(IpcError::new(
                "discord_error",
                format!(
                    "guild reachability check failed for '{}' with HTTP {}",
                    snapshot.guild_id, resp.status
                ),
            ))
        }
        Err(err) => {
            if let Ok(mut leases) = leases_mutex.lock() {
                let _ = leases.close_lease_for_epoch(snapshot.lease_epoch);
            }
            Err(IpcError::from(err))
        }
    }
}

fn close_vault_lease_inner<T: HttpTransport, C: Clock>(
    leases_mutex: &Mutex<LeaseManager>,
    lease_drain: &Condvar,
    client: &DiscordRestClient<T, C>,
    expected_epoch: u64,
) -> Result<ClosedLeaseReceipt, IpcError> {
    let mut leases = leases_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    loop {
        let lease = leases.active_lease().map_err(IpcError::from)?;
        lease.verify_epoch(expected_epoch).map_err(IpcError::from)?;
        if leases.has_active_operation() {
            // Immediately fail closed with CloseBlocked for active scan/harvest/purge.
            return leases
                .close_lease_for_epoch(expected_epoch)
                .map_err(IpcError::from);
        }
        if leases.is_lease_exclusive() {
            break;
        }
        // Wait for transient Arc<ContextLease> holders (audit/channel-tree) to drop their
        // clones so Zeroizing<String> is wiped before ClosedLeaseReceipt is emitted.
        leases = lease_drain
            .wait(leases)
            .map_err(|_| IpcError::lock_poisoned("lease"))?;
    }
    let receipt = leases
        .close_lease_for_epoch(expected_epoch)
        .map_err(IpcError::from)?;
    let _ = client.prune_expired_buckets();
    Ok(receipt)
}

fn forget_vault_inner<K: KeyringStore, I: IndexStore>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    context_id: &str,
) -> Result<ServerVault, IpcError> {
    // Hold the lease lock across active-lease verification AND vault deletion to eliminate
    // any TOCTOU race with open_vault_lease.
    let leases = leases_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    if let Some(active) = leases.active_snapshot() {
        if active.context_id == context_id {
            return Err(IpcError::new(
                "lease_active",
                "close the active server safe before forgetting this vault",
            ));
        }
    }
    registry.forget_vault(context_id).map_err(IpcError::from)
}

fn update_vault_folders_inner<K: KeyringStore, I: IndexStore>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    context_id: &str,
    harvest_base_dir: PathBuf,
    audit_export_dir: PathBuf,
) -> Result<ServerVault, IpcError> {
    let leases = leases_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    if let Some(active) = leases.active_snapshot() {
        if active.context_id == context_id {
            return Err(IpcError::new(
                "lease_active",
                "close the active server safe before changing its archive/export folders",
            ));
        }
    }
    registry
        .update_folders(context_id, harvest_base_dir, audit_export_dir)
        .map_err(IpcError::from)
}

fn rotate_vault_token_inner<K: KeyringStore, I: IndexStore, T: HttpTransport, C: Clock>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    client: &DiscordRestClient<T, C>,
    context_id: &str,
    new_token: Zeroizing<String>,
    now_unix_ms: u64,
) -> Result<ServerVault, IpcError> {
    onboarding::validate_bot_token_shape(new_token.as_str()).map_err(IpcError::from)?;

    // Pre-check active-lease status and vault existence before dispatching outbound Discord probes.
    {
        let leases = leases_mutex
            .lock()
            .map_err(|_| IpcError::lock_poisoned("lease"))?;
        if let Some(active) = leases.active_snapshot() {
            if active.context_id == context_id {
                return Err(IpcError::new(
                    "lease_active",
                    "close the active server safe before rotating its bot token",
                ));
            }
        }
        let _ = registry.get_vault(context_id).map_err(IpcError::from)?;
    }

    // Probe the new token via Discord REST before mutating OS Keyring or vaults.json.
    let candidate =
        onboarding::verify_candidate(new_token.clone(), client).map_err(IpcError::from)?;
    if !candidate.intent_status().is_enabled() {
        return Err(IpcError::from(
            OnboardingError::MessageContentIntentMissing {
                bot_app_id: candidate.bot_app_id().to_string(),
            },
        ));
    }

    // Re-verify under the lease lock across active-lease verification and registry rotation.
    let leases = leases_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    if let Some(active) = leases.active_snapshot() {
        if active.context_id == context_id {
            return Err(IpcError::new(
                "lease_active",
                "close the active server safe before rotating its bot token",
            ));
        }
    }

    let existing_vault = registry.get_vault(context_id).map_err(IpcError::from)?;
    let has_guild_access = candidate
        .guilds()
        .iter()
        .any(|g| g.guild_id == existing_vault.guild_id);
    if !has_guild_access {
        return Err(IpcError::from(VaultError::GuildMismatch {
            context_id: context_id.to_string(),
            expected: existing_vault.guild_id.to_string(),
            actual: "guild_not_accessible_to_new_token".to_string(),
        }));
    }

    registry
        .rotate_token(RotateTokenRequest {
            context_id: context_id.to_string(),
            expected_guild_id: existing_vault.guild_id,
            bot_app_id: candidate.bot_app_id().clone(),
            new_bot_token: new_token,
            now_unix_ms,
        })
        .map_err(IpcError::from)
}

fn verify_enrollment_candidate_inner<K: KeyringStore, I: IndexStore, T: HttpTransport, C: Clock>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    candidate_mutex: &Mutex<EnrollmentCandidateSlot>,
    client: &DiscordRestClient<T, C>,
    raw_token: Zeroizing<String>,
) -> Result<EnrollmentCandidateSnapshot, IpcError> {
    ensure_no_active_lease(leases_mutex)?;
    let probe_generation = {
        let mut slot = candidate_mutex
            .lock()
            .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
        slot.generation = slot.generation.wrapping_add(1);
        slot.generation
    };

    let candidate = onboarding::verify_candidate(raw_token, client).map_err(IpcError::from)?;
    let existing = registry.list_vaults().map_err(IpcError::from)?;

    ensure_no_active_lease(leases_mutex)?;
    let mut slot = candidate_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
    if slot.generation != probe_generation {
        // Cancelled or superseded while the HTTP probe was in flight: drop & zeroize candidate.
        drop(candidate);
        return Err(IpcError::new(
            "enrollment_cancelled",
            "enrollment verification was cancelled or superseded while in flight",
        ));
    }

    let snapshot = candidate.snapshot(&existing);
    slot.candidate = Some(candidate);
    Ok(snapshot)
}

fn clear_enrollment_candidate_inner(
    candidate_mutex: &Mutex<EnrollmentCandidateSlot>,
) -> Result<(), IpcError> {
    let mut slot = candidate_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
    slot.generation = slot.generation.wrapping_add(1);
    // Dropping the taken EnrollmentCandidate zeroes its Zeroizing<String> token buffer.
    let _ = slot.candidate.take();
    Ok(())
}

fn recheck_enrollment_intent_inner<K: KeyringStore, I: IndexStore, T: HttpTransport, C: Clock>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    candidate_mutex: &Mutex<EnrollmentCandidateSlot>,
    client: &DiscordRestClient<T, C>,
) -> Result<EnrollmentCandidateSnapshot, IpcError> {
    ensure_no_active_lease(leases_mutex)?;
    let (probe_generation, probe_token) = {
        let slot = candidate_mutex
            .lock()
            .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
        let candidate = slot.candidate.as_ref().ok_or_else(|| {
            IpcError::new(
                "no_enrollment_candidate",
                "no ephemeral enrollment candidate is currently staged",
            )
        })?;
        (slot.generation, candidate.clone_token_for_probe())
    };

    let probe_res = onboarding::probe_candidate_intent(&probe_token, client);
    drop(probe_token);

    ensure_no_active_lease(leases_mutex)?;
    let existing = registry.list_vaults().map_err(IpcError::from)?;
    let mut slot = candidate_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
    if slot.generation != probe_generation {
        return Err(IpcError::new(
            "enrollment_cancelled",
            "enrollment intent re-check was cancelled or superseded while in flight",
        ));
    }

    match probe_res {
        Ok((app_name, flags)) => {
            let candidate = slot.candidate.as_mut().ok_or_else(|| {
                IpcError::new(
                    "no_enrollment_candidate",
                    "no ephemeral enrollment candidate is currently staged",
                )
            })?;
            candidate.update_application_metadata(app_name, flags);
            Ok(candidate.snapshot(&existing))
        }
        Err(err) => {
            if matches!(err, OnboardingError::Unauthorized { status: 401 }) {
                let _ = slot.candidate.take();
            }
            Err(IpcError::from(err))
        }
    }
}

fn refresh_enrollment_guilds_inner<K: KeyringStore, I: IndexStore, T: HttpTransport, C: Clock>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    candidate_mutex: &Mutex<EnrollmentCandidateSlot>,
    client: &DiscordRestClient<T, C>,
) -> Result<EnrollmentCandidateSnapshot, IpcError> {
    ensure_no_active_lease(leases_mutex)?;
    let (probe_generation, probe_token) = {
        let slot = candidate_mutex
            .lock()
            .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
        let candidate = slot.candidate.as_ref().ok_or_else(|| {
            IpcError::new(
                "no_enrollment_candidate",
                "no ephemeral enrollment candidate is currently staged",
            )
        })?;
        (slot.generation, candidate.clone_token_for_probe())
    };

    let probe_res = onboarding::probe_candidate_guilds(&probe_token, client);
    drop(probe_token);

    ensure_no_active_lease(leases_mutex)?;
    let existing = registry.list_vaults().map_err(IpcError::from)?;
    let mut slot = candidate_mutex
        .lock()
        .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
    if slot.generation != probe_generation {
        return Err(IpcError::new(
            "enrollment_cancelled",
            "enrollment guild refresh was cancelled or superseded while in flight",
        ));
    }

    match probe_res {
        Ok(guilds) => {
            let candidate = slot.candidate.as_mut().ok_or_else(|| {
                IpcError::new(
                    "no_enrollment_candidate",
                    "no ephemeral enrollment candidate is currently staged",
                )
            })?;
            candidate.update_guilds(guilds);
            Ok(candidate.snapshot(&existing))
        }
        Err(err) => {
            if matches!(err, OnboardingError::Unauthorized { status: 401 }) {
                let _ = slot.candidate.take();
            }
            Err(IpcError::from(err))
        }
    }
}

fn confirm_enrollment_guild_inner<K: KeyringStore, I: IndexStore>(
    registry: &VaultRegistry<K, I>,
    leases_mutex: &Mutex<LeaseManager>,
    candidate_mutex: &Mutex<EnrollmentCandidateSlot>,
    guild_id: String,
    harvest_base_dir: PathBuf,
    audit_export_dir: PathBuf,
    now_unix_ms: u64,
) -> Result<ServerVault, IpcError> {
    ensure_no_active_lease(leases_mutex)?;
    let selected_guild_id = Snowflake::parse(guild_id).map_err(IpcError::from)?;
    let candidate = {
        let mut slot = candidate_mutex
            .lock()
            .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
        let staged = slot.candidate.as_ref().ok_or_else(|| {
            IpcError::new(
                "no_enrollment_candidate",
                "no ephemeral enrollment candidate is currently staged",
            )
        })?;
        // Validate against &EnrollmentCandidate before taking so recoverable errors
        // (intent missing, duplicate guild, wrong guild, invalid dir) preserve the candidate.
        onboarding::validate_enrollment_confirmation(
            staged,
            &selected_guild_id,
            &harvest_base_dir,
            &audit_export_dir,
            registry,
        )
        .map_err(IpcError::from)?;

        slot.generation = slot.generation.wrapping_add(1);
        slot.candidate.take().ok_or_else(|| {
            IpcError::new(
                "no_enrollment_candidate",
                "no ephemeral enrollment candidate is currently staged",
            )
        })?
    };

    onboarding::confirm_and_enroll(
        candidate,
        &selected_guild_id,
        harvest_base_dir,
        audit_export_dir,
        now_unix_ms,
        registry,
    )
    .map_err(IpcError::from)
}

fn fetch_guild_channel_tree_inner<T: HttpTransport, C: Clock>(
    leases_mutex: &Mutex<LeaseManager>,
    lease_drain: &Condvar,
    client: &DiscordRestClient<T, C>,
    expected_epoch: u64,
) -> Result<GuildChannelTree, IpcError> {
    let lease_guard = LeaseTaskGuard::acquire(leases_mutex, lease_drain, expected_epoch)?;
    permissions::fetch_guild_channel_tree(client, lease_guard.lease()?, expected_epoch)
        .map_err(IpcError::from)
}

#[tauri::command]
fn get_app_info() -> AppInfo {
    discord_core::app_info()
}

#[tauri::command]
async fn probe_keyring(state: State<'_, AppState>) -> Result<(), IpcError> {
    let registry = Arc::clone(&state.registry);
    tauri::async_runtime::spawn_blocking(move || registry.probe_keyring().map_err(IpcError::from))
        .await
        .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn list_vaults(state: State<'_, AppState>) -> Result<Vec<ServerVault>, IpcError> {
    let registry = Arc::clone(&state.registry);
    tauri::async_runtime::spawn_blocking(move || registry.list_vaults().map_err(IpcError::from))
        .await
        .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn open_vault_lease(
    state: State<'_, AppState>,
    context_id: String,
) -> Result<LeaseSnapshot, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let lease_drain = Arc::clone(&state.lease_drain);
    let candidate_slot = Arc::clone(&state.enrollment_candidate);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        open_vault_lease_inner(
            &registry,
            &leases,
            &lease_drain,
            &candidate_slot,
            &client,
            &context_id,
        )
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn close_vault_lease(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<ClosedLeaseReceipt, IpcError> {
    let leases = Arc::clone(&state.leases);
    let lease_drain = Arc::clone(&state.lease_drain);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        close_vault_lease_inner(&leases, &lease_drain, &client, expected_epoch)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn get_active_lease(state: State<'_, AppState>) -> Result<Option<LeaseSnapshot>, IpcError> {
    let leases = Arc::clone(&state.leases);
    tauri::async_runtime::spawn_blocking(move || {
        let leases = leases
            .lock()
            .map_err(|_| IpcError::lock_poisoned("lease"))?;
        Ok(leases.active_snapshot())
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn request_lease_cancel(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<bool, IpcError> {
    let leases = Arc::clone(&state.leases);
    let active_cancel = Arc::clone(&state.active_cancel);
    let active_purge = Arc::clone(&state.active_purge);
    tauri::async_runtime::spawn_blocking(move || {
        // Strict lock ordering: `leases` -> `active_purge` -> `active_cancel`.
        // Because `leases` is never held across blocking I/O, locking `leases` first
        // eliminates the TOCTOU gap with `begin_operation` without any deadlock risk.
        let mut leases = leases
            .lock()
            .map_err(|_| IpcError::lock_poisoned("lease"))?;
        let requested = leases
            .request_cancel(expected_epoch)
            .map_err(IpcError::from)?;
        if let Ok(slot) = active_purge.lock() {
            if let Some(active) = slot.as_ref() {
                if active.expected_epoch == expected_epoch {
                    active.control.cancel();
                }
            }
        }
        if let Ok(slot) = active_cancel.lock() {
            if let Some(active) = slot.as_ref() {
                if active.expected_epoch == expected_epoch {
                    active.flag.store(true, Ordering::SeqCst);
                }
            }
        }
        Ok(requested)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn forget_vault(
    state: State<'_, AppState>,
    context_id: String,
) -> Result<ServerVault, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    tauri::async_runtime::spawn_blocking(move || {
        forget_vault_inner(&registry, &leases, &context_id)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn update_vault_folders(
    state: State<'_, AppState>,
    context_id: String,
    harvest_base_dir: String,
    audit_export_dir: String,
) -> Result<ServerVault, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    tauri::async_runtime::spawn_blocking(move || {
        update_vault_folders_inner(
            &registry,
            &leases,
            &context_id,
            PathBuf::from(harvest_base_dir),
            PathBuf::from(audit_export_dir),
        )
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn rotate_vault_token(
    state: State<'_, AppState>,
    context_id: String,
    new_token: String,
) -> Result<ServerVault, IpcError> {
    let new_token = Zeroizing::new(new_token);
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        rotate_vault_token_inner(
            &registry,
            &leases,
            &client,
            &context_id,
            new_token,
            current_unix_ms(),
        )
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
fn validate_token_shape(token: String) -> Result<(), IpcError> {
    let token = Zeroizing::new(token);
    onboarding::validate_bot_token_shape(token.as_str()).map_err(IpcError::from)
}

#[tauri::command]
fn build_bot_invite_url(bot_app_id: String) -> Result<String, IpcError> {
    let app_id = Snowflake::parse(bot_app_id).map_err(IpcError::from)?;
    Ok(onboarding::build_oauth2_invite_url(&app_id))
}

#[tauri::command]
fn open_external_url(app: AppHandle, url: String) -> Result<(), IpcError> {
    let validated = validate_external_discord_url(&url)?;
    app.opener()
        .open_url(&validated, None::<&str>)
        .map_err(|err| IpcError::new("open_url_failed", format!("failed to open browser: {err}")))
}

#[tauri::command]
async fn verify_enrollment_candidate(
    state: State<'_, AppState>,
    token: String,
) -> Result<EnrollmentCandidateSnapshot, IpcError> {
    let token = Zeroizing::new(token);
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let candidate_slot = Arc::clone(&state.enrollment_candidate);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        verify_enrollment_candidate_inner(&registry, &leases, &candidate_slot, &client, token)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn recheck_enrollment_intent(
    state: State<'_, AppState>,
) -> Result<EnrollmentCandidateSnapshot, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let candidate_slot = Arc::clone(&state.enrollment_candidate);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        recheck_enrollment_intent_inner(&registry, &leases, &candidate_slot, &client)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn refresh_enrollment_guilds(
    state: State<'_, AppState>,
) -> Result<EnrollmentCandidateSnapshot, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let candidate_slot = Arc::clone(&state.enrollment_candidate);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        refresh_enrollment_guilds_inner(&registry, &leases, &candidate_slot, &client)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn get_enrollment_candidate(
    state: State<'_, AppState>,
) -> Result<Option<EnrollmentCandidateSnapshot>, IpcError> {
    let registry = Arc::clone(&state.registry);
    let candidate_slot = Arc::clone(&state.enrollment_candidate);
    tauri::async_runtime::spawn_blocking(move || {
        let existing = registry.list_vaults().map_err(IpcError::from)?;
        let slot = candidate_slot
            .lock()
            .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
        Ok(slot.candidate.as_ref().map(|c| c.snapshot(&existing)))
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn clear_enrollment_candidate(state: State<'_, AppState>) -> Result<(), IpcError> {
    let candidate_slot = Arc::clone(&state.enrollment_candidate);
    tauri::async_runtime::spawn_blocking(move || clear_enrollment_candidate_inner(&candidate_slot))
        .await
        .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn confirm_enrollment_guild(
    state: State<'_, AppState>,
    guild_id: String,
    harvest_base_dir: String,
    audit_export_dir: String,
) -> Result<ServerVault, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let candidate_slot = Arc::clone(&state.enrollment_candidate);
    tauri::async_runtime::spawn_blocking(move || {
        confirm_enrollment_guild_inner(
            &registry,
            &leases,
            &candidate_slot,
            guild_id,
            PathBuf::from(harvest_base_dir),
            PathBuf::from(audit_export_dir),
            current_unix_ms(),
        )
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn fetch_guild_channel_tree(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<GuildChannelTree, IpcError> {
    let leases = Arc::clone(&state.leases);
    let lease_drain = Arc::clone(&state.lease_drain);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        fetch_guild_channel_tree_inner(&leases, &lease_drain, &client, expected_epoch)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn evaluate_channel_permissions(
    state: State<'_, AppState>,
    expected_epoch: u64,
    guild_channels: Vec<GuildChannel>,
    active_threads: Vec<GuildChannel>,
    roles: Vec<GuildRole>,
    member: BotMemberContext,
) -> Result<GuildChannelTree, IpcError> {
    let leases = Arc::clone(&state.leases);
    tauri::async_runtime::spawn_blocking(move || {
        let leases = leases
            .lock()
            .map_err(|_| IpcError::lock_poisoned("lease"))?;
        let lease = leases.active_lease().map_err(IpcError::from)?;
        lease.verify_epoch(expected_epoch).map_err(IpcError::from)?;
        permissions::build_guild_channel_tree(
            lease,
            &guild_channels,
            &active_threads,
            &roles,
            &member,
        )
        .map_err(IpcError::from)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn scan_channel_messages(
    state: State<'_, AppState>,
    expected_epoch: u64,
    channel_id: String,
    before: Option<String>,
    max_pages: Option<usize>,
    filter: MessageFilter,
) -> Result<ScanChannelResult, IpcError> {
    let leases = Arc::clone(&state.leases);
    let client = Arc::clone(&state.discord_client);
    let active_cancel = Arc::clone(&state.active_cancel);
    tauri::async_runtime::spawn_blocking(move || {
        let parsed_channel_id = Snowflake::parse(channel_id).map_err(IpcError::from)?;
        let before_cursor = before
            .map(Snowflake::parse)
            .transpose()
            .map_err(IpcError::from)?;
        let compiled =
            CompiledFilter::compile(&filter, current_unix_ms()).map_err(IpcError::from)?;

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (op_token, lease) = {
            let mut guard = leases
                .lock()
                .map_err(|_| IpcError::lock_poisoned("lease"))?;
            let lease = guard.active_lease_arc().map_err(IpcError::from)?;
            let token = guard
                .begin_operation(
                    ActiveOperationKind::ScanningPreview,
                    lease.guild_id(),
                    expected_epoch,
                )
                .map_err(IpcError::from)?;
            if let Ok(mut slot) = active_cancel.lock() {
                *slot = Some(ActiveCancelSlot {
                    expected_epoch,
                    flag: Arc::clone(&cancel_flag),
                });
            }
            (token, lease)
        };

        let result = (|| -> Result<ScanChannelResult, IpcError> {
            let mut req = PageRequest::new(&parsed_channel_id, expected_epoch);
            req.limit = DISCORD_MESSAGES_PAGE_LIMIT;
            req.before = before_cursor;
            req.max_pages = max_pages;
            let paged = snowflake::paginate_channel_messages(&client, &lease, &req, || {
                cancel_flag.load(Ordering::SeqCst)
            })
            .map_err(IpcError::from)?;
            let outcome = compiled.apply(&paged.messages).map_err(IpcError::from)?;
            let matched_attachment_ids: HashMap<String, Vec<Snowflake>> = outcome
                .matched_attachments
                .into_iter()
                .map(|(msg, atts)| {
                    (
                        msg.id.as_str().to_string(),
                        atts.into_iter().map(|a| a.id.clone()).collect(),
                    )
                })
                .collect();
            Ok(ScanChannelResult {
                lease_epoch: lease.lease_epoch(),
                guild_id: paged.guild_id,
                channel_id: paged.channel_id,
                channel_name: paged.channel_name,
                matched_messages: outcome.matched_messages.into_iter().cloned().collect(),
                matched_attachment_ids,
                filter_stats: outcome.stats,
                pages_fetched: paged.pages_fetched,
                exhausted: paged.exhausted,
                next_before: paged.next_before,
            })
        })();

        drop(lease);
        if let Ok(mut guard) = leases.lock() {
            if let Ok(mut slot) = active_cancel.lock() {
                *slot = None;
            }
            let _ = guard.finish_operation(&op_token);
        }
        result
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn verify_harvest_directory_writable(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<String, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let lease_drain = Arc::clone(&state.lease_drain);
    tauri::async_runtime::spawn_blocking(move || {
        let lease_guard = LeaseTaskGuard::acquire(&leases, &lease_drain, expected_epoch)?;
        let vault = registry
            .get_vault(lease_guard.lease()?.context_id())
            .map_err(IpcError::from)?;
        let root = harvester::verify_harvest_dir_writable(&vault).map_err(IpcError::from)?;
        Ok(root.display().to_string())
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn harvest_channel_media(
    app: AppHandle,
    state: State<'_, AppState>,
    expected_epoch: u64,
    channel_id: String,
    channel_name: Option<String>,
    messages: Vec<DiscordMessage>,
    allowed_attachment_ids: Option<Vec<String>>,
) -> Result<HarvestOutcome, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let cdn = Arc::clone(&state.cdn_transport);
    let active_cancel = Arc::clone(&state.active_cancel);
    tauri::async_runtime::spawn_blocking(move || {
        let parsed_channel_id = Snowflake::parse(channel_id).map_err(IpcError::from)?;
        let parsed_allowed: Option<HashSet<Snowflake>> = allowed_attachment_ids
            .map(|ids| {
                ids.into_iter()
                    .map(Snowflake::parse)
                    .collect::<Result<HashSet<_>, _>>()
            })
            .transpose()
            .map_err(IpcError::from)?;

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (op_token, lease) = {
            let mut guard = leases
                .lock()
                .map_err(|_| IpcError::lock_poisoned("lease"))?;
            let lease = guard.active_lease_arc().map_err(IpcError::from)?;
            let token = guard
                .begin_operation(
                    ActiveOperationKind::HarvestingMedia,
                    lease.guild_id(),
                    expected_epoch,
                )
                .map_err(IpcError::from)?;
            if let Ok(mut slot) = active_cancel.lock() {
                *slot = Some(ActiveCancelSlot {
                    expected_epoch,
                    flag: Arc::clone(&cancel_flag),
                });
            }
            (token, lease)
        };

        let result = (|| -> Result<HarvestOutcome, IpcError> {
            let vault = registry
                .get_vault(lease.context_id())
                .map_err(IpcError::from)?;
            harvester::verify_harvest_dir_writable(&vault).map_err(IpcError::from)?;
            let req = HarvestRequest {
                vault: &vault,
                channel_id: &parsed_channel_id,
                channel_name: channel_name.as_deref(),
                messages: &messages,
                expected_epoch,
                now_unix_ms: current_unix_ms(),
                allowed_attachment_ids: parsed_allowed.as_ref(),
            };
            harvester::harvest_attachments(
                cdn.as_ref(),
                &lease,
                &req,
                &HarvesterConfig::default(),
                |progress: &HarvestProgress| {
                    let _ = app.emit(EVENT_HARVEST_PROGRESS, progress);
                },
                || cancel_flag.load(Ordering::SeqCst),
            )
            .map_err(IpcError::from)
        })();

        drop(lease);
        if let Ok(mut guard) = leases.lock() {
            if let Ok(mut slot) = active_cancel.lock() {
                *slot = None;
            }
            let _ = guard.finish_operation(&op_token);
        }
        result
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn get_purge_confirmation_token(
    state: State<'_, AppState>,
    expected_epoch: u64,
    channel_name: String,
) -> Result<String, IpcError> {
    let leases = Arc::clone(&state.leases);
    tauri::async_runtime::spawn_blocking(move || {
        let guard = leases
            .lock()
            .map_err(|_| IpcError::lock_poisoned("lease"))?;
        let lease = guard.active_lease().map_err(IpcError::from)?;
        lease.verify_epoch(expected_epoch).map_err(IpcError::from)?;
        Ok(purger::expected_confirmation_token(
            lease.guild_id(),
            &channel_name,
        ))
    })
    .await
    .map_err(IpcError::task_join)?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn execute_channel_purge(
    app: AppHandle,
    state: State<'_, AppState>,
    expected_epoch: u64,
    channel_id: String,
    channel_name: String,
    confirmation_token: String,
    messages: Vec<DiscordMessage>,
    backup_before_purge: bool,
    dry_run: bool,
    allow_pinned: Option<bool>,
    audit_log_reason: Option<String>,
) -> Result<PurgeOutcome, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let client = Arc::clone(&state.discord_client);
    let cdn = Arc::clone(&state.cdn_transport);
    let active_purge = Arc::clone(&state.active_purge);
    tauri::async_runtime::spawn_blocking(move || {
        let parsed_channel_id = Snowflake::parse(channel_id).map_err(IpcError::from)?;
        let control = Arc::new(PurgeControl::new());
        let (op_token, lease) = {
            let mut guard = leases
                .lock()
                .map_err(|_| IpcError::lock_poisoned("lease"))?;
            let lease = guard.active_lease_arc().map_err(IpcError::from)?;
            let token = guard
                .begin_operation(
                    ActiveOperationKind::PurgingMessages,
                    lease.guild_id(),
                    expected_epoch,
                )
                .map_err(IpcError::from)?;
            if let Ok(mut slot) = active_purge.lock() {
                *slot = Some(ActivePurgeSlot {
                    expected_epoch,
                    control: Arc::clone(&control),
                });
            }
            (token, lease)
        };

        let result = (|| -> Result<PurgeOutcome, IpcError> {
            let vault = registry
                .get_vault(lease.context_id())
                .map_err(IpcError::from)?;

            // Enforce authoritative server-side pre-flight permission check before any archive/delete.
            let channel_tree =
                permissions::fetch_guild_channel_tree(&client, &lease, expected_epoch)
                    .map_err(IpcError::from)?;
            let perm_report =
                find_channel_permission_report(&channel_tree, &parsed_channel_id).ok_or_else(
                    || {
                        IpcError::new(
                            "missing_permissions",
                            format!(
                                "channel '{}' is not accessible to the bot in guild '{}'",
                                parsed_channel_id,
                                lease.guild_id()
                            ),
                        )
                    },
                )?;
            purger::verify_channel_purge_permissions(perm_report).map_err(IpcError::from)?;

            if backup_before_purge
                && !dry_run
                && messages.iter().any(|m| !m.attachments.is_empty())
            {
                harvester::verify_harvest_dir_writable(&vault).map_err(IpcError::from)?;
            }

            let req = PurgeRequest {
                vault: &vault,
                channel_id: &parsed_channel_id,
                channel_name: &channel_name,
                confirmation_token: &confirmation_token,
                messages: &messages,
                expected_epoch,
                now_unix_ms: current_unix_ms(),
            };
            let config = PurgeConfig {
                backup_before_purge,
                dry_run,
                allow_pinned: allow_pinned.unwrap_or(false),
                audit_log_reason,
                ..PurgeConfig::default()
            };
            purger::execute_two_phase_purge(
                &client,
                cdn.as_ref(),
                &lease,
                &req,
                &config,
                &control,
                |progress: &PurgeProgress| {
                    let _ = app.emit(EVENT_PURGE_PROGRESS, progress);
                },
            )
            .map_err(IpcError::from)
        })();

        drop(lease);
        if let Ok(mut guard) = leases.lock() {
            if let Ok(mut slot) = active_purge.lock() {
                *slot = None;
            }
            let _ = guard.finish_operation(&op_token);
        }
        result
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn pause_active_purge(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<bool, IpcError> {
    let active_purge = Arc::clone(&state.active_purge);
    tauri::async_runtime::spawn_blocking(move || {
        let slot = active_purge
            .lock()
            .map_err(|_| IpcError::lock_poisoned("active_purge"))?;
        if let Some(active) = slot.as_ref() {
            if active.expected_epoch == expected_epoch {
                active.control.pause();
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn resume_active_purge(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<bool, IpcError> {
    let active_purge = Arc::clone(&state.active_purge);
    tauri::async_runtime::spawn_blocking(move || {
        let slot = active_purge
            .lock()
            .map_err(|_| IpcError::lock_poisoned("active_purge"))?;
        if let Some(active) = slot.as_ref() {
            if active.expected_epoch == expected_epoch {
                active.control.resume();
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn fetch_audit_log(
    state: State<'_, AppState>,
    expected_epoch: u64,
    user_id: Option<String>,
    action_type: Option<u16>,
    category: Option<AuditActionCategory>,
    before: Option<String>,
    limit: Option<u8>,
    guild_channels: Option<Vec<GuildChannel>>,
) -> Result<DecodedAuditLogPage, IpcError> {
    let leases = Arc::clone(&state.leases);
    let lease_drain = Arc::clone(&state.lease_drain);
    let client = Arc::clone(&state.discord_client);
    tauri::async_runtime::spawn_blocking(move || {
        let parsed_user_id = user_id
            .filter(|s| !s.is_empty())
            .map(Snowflake::parse)
            .transpose()
            .map_err(IpcError::from)?;
        let parsed_before = before
            .filter(|s| !s.is_empty())
            .map(Snowflake::parse)
            .transpose()
            .map_err(IpcError::from)?;
        let channels = guild_channels.unwrap_or_default();

        let lease_guard = LeaseTaskGuard::acquire(&leases, &lease_drain, expected_epoch)?;
        let lease = lease_guard.lease()?;

        let mut query = AuditLogQuery::new(lease.guild_id().clone(), expected_epoch);
        query.user_id = parsed_user_id;
        query.action_type = action_type;
        query.category = category;
        query.before = parsed_before;
        query.limit = limit.unwrap_or(DEFAULT_AUDIT_PAGE_LIMIT);

        audit::fetch_and_decode_audit_log(&client, lease, &query, &channels).map_err(IpcError::from)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[tauri::command]
async fn export_audit_log(
    state: State<'_, AppState>,
    expected_epoch: u64,
    format: AuditExportFormat,
    filters: AuditExportFilters,
    entries: Vec<DecodedAuditEntry>,
) -> Result<AuditExportReceipt, IpcError> {
    let registry = Arc::clone(&state.registry);
    let leases = Arc::clone(&state.leases);
    let lease_drain = Arc::clone(&state.lease_drain);
    tauri::async_runtime::spawn_blocking(move || {
        let lease_guard = LeaseTaskGuard::acquire(&leases, &lease_drain, expected_epoch)?;
        let lease = lease_guard.lease()?;
        let vault = registry
            .get_vault(lease.context_id())
            .map_err(IpcError::from)?;
        audit::export_audit_log(
            lease,
            &vault,
            expected_epoch,
            format,
            filters,
            &entries,
            current_unix_ms(),
        )
        .map_err(IpcError::from)
    })
    .await
    .map_err(IpcError::task_join)?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .setup(|app| {
            let config_dir = app.path().app_config_dir()?;
            let app_state =
                AppState::try_new(config_dir).map_err(|msg| -> Box<dyn std::error::Error> {
                    Box::new(std::io::Error::other(msg))
                })?;
            app.manage(app_state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            probe_keyring,
            list_vaults,
            open_vault_lease,
            close_vault_lease,
            get_active_lease,
            request_lease_cancel,
            forget_vault,
            update_vault_folders,
            rotate_vault_token,
            validate_token_shape,
            build_bot_invite_url,
            open_external_url,
            verify_enrollment_candidate,
            recheck_enrollment_intent,
            refresh_enrollment_guilds,
            get_enrollment_candidate,
            clear_enrollment_candidate,
            confirm_enrollment_guild,
            fetch_guild_channel_tree,
            evaluate_channel_permissions,
            scan_channel_messages,
            verify_harvest_directory_writable,
            harvest_channel_media,
            get_purge_confirmation_token,
            execute_channel_purge,
            pause_active_purge,
            resume_active_purge,
            fetch_audit_log,
            export_audit_log,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = result {
        eprintln!("error while running Discord Admin Suite: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use discord_core::client::{HttpRequest, HttpResponse, TransportError};
    use discord_core::vault_registry::VaultIndex;
    use std::collections::{HashMap, VecDeque};
    use std::time::{Duration, Instant};

    const GUILD_A: &str = "18446744073709551615";
    const APP_A: &str = "111222333444555666";
    const APP_B: &str = "222333444555666777";
    const BOT_USER: &str = "333444555666777888";
    const TOKEN_A: &str = "MTExMjIyMzMzNDQ0.GhIjKl.MnOpQrStUvWxYz0123456789";
    const TOKEN_B: &str = "MjIyMzMzNDQ0NTU1.AbCdEf.GhIjKlMnOpQrStUvWxYz9876";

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
        fn push(&self, status: u16, body: impl Into<String>) {
            if let Ok(mut g) = self.0.lock() {
                g.push_back((status, body.into()));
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

    #[derive(Clone, Default)]
    struct MemKeyring(Arc<Mutex<HashMap<String, String>>>);
    impl KeyringStore for MemKeyring {
        fn probe(&self) -> Result<(), KeyringError> {
            Ok(())
        }
        fn set_secret(&self, account: &str, secret: &str) -> Result<(), KeyringError> {
            self.0
                .lock()
                .map_err(|_| KeyringError::Backend("poisoned".to_string()))?
                .insert(account.to_string(), secret.to_string());
            Ok(())
        }
        fn get_secret(&self, account: &str) -> Result<Zeroizing<String>, KeyringError> {
            self.0
                .lock()
                .map_err(|_| KeyringError::Backend("poisoned".to_string()))?
                .get(account)
                .cloned()
                .map(Zeroizing::new)
                .ok_or(KeyringError::NoEntry)
        }
        fn delete_secret(&self, account: &str) -> Result<(), KeyringError> {
            self.0
                .lock()
                .map_err(|_| KeyringError::Backend("poisoned".to_string()))?
                .remove(account)
                .map(|_| ())
                .ok_or(KeyringError::NoEntry)
        }
    }

    #[derive(Clone, Default)]
    struct MemIndex(Arc<Mutex<VaultIndex>>);
    impl IndexStore for MemIndex {
        fn load(&self) -> Result<VaultIndex, VaultError> {
            self.0
                .lock()
                .map_err(|_| VaultError::LockPoisoned)
                .map(|g| g.clone())
        }
        fn save(&self, index: &VaultIndex) -> Result<(), VaultError> {
            let mut g = self.0.lock().map_err(|_| VaultError::LockPoisoned)?;
            *g = index.clone();
            Ok(())
        }
    }

    #[test]
    fn ipc_error_maps_domain_errors_to_snake_case_codes() {
        let fw = IpcError::from(FirewallViolation::Unleased);
        assert_eq!(fw.code, "firewall_violation");

        let shape = IpcError::from(TokenShapeError::LooksLikeSnowflakeId);
        assert_eq!(shape.code, "invalid_token");

        let intent = IpcError::from(OnboardingError::MessageContentIntentMissing {
            bot_app_id: "123456789012345678".to_string(),
        });
        assert_eq!(intent.code, "intent_missing");

        let dup = IpcError::from(VaultError::DuplicateGuild {
            guild_id: "123456789012345678".to_string(),
            existing_context_id: "ctx-1".to_string(),
        });
        assert_eq!(dup.code, "duplicate_guild");

        let keyring_down = IpcError::from(VaultError::Keyring(KeyringError::Unavailable(
            "secret service missing".to_string(),
        )));
        assert_eq!(keyring_down.code, "keyring_unavailable");
    }

    #[test]
    fn validate_token_shape_and_invite_url_commands_work_offline() {
        assert!(validate_token_shape("MTEx.GhIjKl.MnOpQr".to_string()).is_ok());
        let err = validate_token_shape("123456789012345678".to_string());
        assert_eq!(err.err().map(|e| e.code), Some("invalid_token"));

        let url = build_bot_invite_url("18446744073709551615".to_string());
        assert_eq!(
            url,
            Ok("https://discord.com/oauth2/authorize?client_id=18446744073709551615&permissions=17180992640&integration_type=0&scope=bot".to_string())
        );
        assert_eq!(
            build_bot_invite_url("not-a-snowflake".to_string())
                .err()
                .map(|e| e.code),
            Some("invalid_snowflake")
        );
    }

    #[test]
    fn onboarding_flow_preserves_candidate_on_recoverable_errors_and_commits_on_recheck(
    ) -> Result<(), String> {
        let registry = VaultRegistry::with_stores(MemKeyring::default(), MemIndex::default());
        let leases = Mutex::new(LeaseManager::new());
        let candidate_slot = Mutex::new(EnrollmentCandidateSlot::default());
        let transport = QueueTransport::default();
        // verify_candidate: users/@me, applications/@me (flags=0), users/@me/guilds (0 guilds)
        transport.push(
            200,
            format!(r#"{{"id":"{BOT_USER}","username":"BuddyBot","bot":true}}"#),
        );
        transport.push(
            200,
            format!(r#"{{"id":"{APP_A}","name":"Buddy","flags":0}}"#),
        );
        transport.push(200, "[]");
        // recheck_enrollment_intent: flags=1<<19
        transport.push(
            200,
            format!(r#"{{"id":"{APP_A}","name":"Buddy","flags":524288}}"#),
        );
        // refresh_enrollment_guilds: 1 guild
        transport.push(
            200,
            format!(r#"[{{"id":"{GUILD_A}","name":"Buddy Guild"}}]"#),
        );

        let client = DiscordRestClient::new(
            transport,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )
        .map_err(|e| e.to_string())?;

        let snap = verify_enrollment_candidate_inner(
            &registry,
            &leases,
            &candidate_slot,
            &client,
            Zeroizing::new(TOKEN_A.to_string()),
        )
        .map_err(|e| e.message)?;
        assert_eq!(snap.bot_app_id.as_str(), APP_A);

        // Confirm fails with intent_missing AND must keep the candidate staged for re-check!
        let err = confirm_enrollment_guild_inner(
            &registry,
            &leases,
            &candidate_slot,
            GUILD_A.to_string(),
            std::env::temp_dir().join("media"),
            std::env::temp_dir().join("audit"),
            100,
        );
        assert_eq!(err.err().map(|e| e.code), Some("intent_missing"));
        assert!(candidate_slot
            .lock()
            .map_err(|e| e.to_string())?
            .candidate
            .is_some());

        // Re-check intent & refresh guilds without re-pasting token.
        let snap2 = recheck_enrollment_intent_inner(&registry, &leases, &candidate_slot, &client)
            .map_err(|e| e.message)?;
        assert!(snap2.intent_status.is_enabled());
        let _ = refresh_enrollment_guilds_inner(&registry, &leases, &candidate_slot, &client)
            .map_err(|e| e.message)?;

        // Invalid relative directory and CurDir ('.') directory must fail AND preserve candidate.
        let dir_err = confirm_enrollment_guild_inner(
            &registry,
            &leases,
            &candidate_slot,
            GUILD_A.to_string(),
            PathBuf::from("relative/media"),
            std::env::temp_dir().join("audit"),
            101,
        );
        assert_eq!(dir_err.err().map(|e| e.code), Some("invalid_directory"));
        let curdir_err = confirm_enrollment_guild_inner(
            &registry,
            &leases,
            &candidate_slot,
            GUILD_A.to_string(),
            std::env::temp_dir().join(".").join("media"),
            std::env::temp_dir().join("audit"),
            101,
        );
        assert_eq!(curdir_err.err().map(|e| e.code), Some("invalid_directory"));
        assert!(candidate_slot
            .lock()
            .map_err(|e| e.to_string())?
            .candidate
            .is_some());

        // Valid confirm commits vault and zeroes/clears staged candidate.
        let vault = confirm_enrollment_guild_inner(
            &registry,
            &leases,
            &candidate_slot,
            GUILD_A.to_string(),
            std::env::temp_dir().join("media"),
            std::env::temp_dir().join("audit"),
            102,
        )
        .map_err(|e| e.message)?;
        assert_eq!(vault.guild_id.as_str(), GUILD_A);
        assert!(candidate_slot
            .lock()
            .map_err(|e| e.to_string())?
            .candidate
            .is_none());
        Ok(())
    }

    #[test]
    fn clear_enrollment_candidate_during_inflight_probe_prevents_resurrection() -> Result<(), String>
    {
        let registry = VaultRegistry::with_stores(MemKeyring::default(), MemIndex::default());
        let leases = Mutex::new(LeaseManager::new());
        let candidate_slot = Arc::new(Mutex::new(EnrollmentCandidateSlot::default()));

        struct CancelMidProbeTransport {
            inner: QueueTransport,
            slot: Arc<Mutex<EnrollmentCandidateSlot>>,
            calls: Arc<Mutex<usize>>,
        }
        impl HttpTransport for CancelMidProbeTransport {
            fn execute(&self, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
                let call_idx = {
                    let mut c = self
                        .calls
                        .lock()
                        .map_err(|_| TransportError::Connection("poisoned".to_string()))?;
                    *c += 1;
                    *c
                };
                if call_idx == 2 {
                    let _ = clear_enrollment_candidate_inner(&self.slot);
                }
                self.inner.execute(req)
            }
        }

        let inner = QueueTransport::default();
        inner.push(
            200,
            format!(r#"{{"id":"{BOT_USER}","username":"BuddyBot","bot":true}}"#),
        );
        inner.push(
            200,
            format!(r#"{{"id":"{APP_A}","name":"Buddy","flags":524288}}"#),
        );
        inner.push(
            200,
            format!(r#"[{{"id":"{GUILD_A}","name":"Buddy Guild"}}]"#),
        );

        let transport = CancelMidProbeTransport {
            inner,
            slot: Arc::clone(&candidate_slot),
            calls: Arc::new(Mutex::new(0)),
        };
        let client = DiscordRestClient::new(
            transport,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )
        .map_err(|e| e.to_string())?;

        let res = verify_enrollment_candidate_inner(
            &registry,
            &leases,
            &candidate_slot,
            &client,
            Zeroizing::new(TOKEN_A.to_string()),
        );
        assert_eq!(res.err().map(|e| e.code), Some("enrollment_cancelled"));
        assert!(candidate_slot
            .lock()
            .map_err(|e| e.to_string())?
            .candidate
            .is_none());
        Ok(())
    }

    #[test]
    fn onboarding_commands_all_reject_when_active_lease_is_open() -> Result<(), String> {
        let registry = VaultRegistry::with_stores(MemKeyring::default(), MemIndex::default());
        let leases = Mutex::new(LeaseManager::new());
        let lease_drain = Condvar::new();
        let candidate_slot = Mutex::new(EnrollmentCandidateSlot::default());
        let vault = registry
            .enroll_vault(discord_core::vault_registry::EnrollVaultRequest {
                context_id: Some("ctx-1".to_string()),
                guild_id: Snowflake::parse(GUILD_A).map_err(|e| e.to_string())?,
                guild_name: "Buddy Guild".to_string(),
                bot_app_id: Snowflake::parse(APP_A).map_err(|e| e.to_string())?,
                harvest_base_dir: std::env::temp_dir().join("media"),
                audit_export_dir: std::env::temp_dir().join("audit"),
                bot_token: Zeroizing::new(TOKEN_A.to_string()),
                now_unix_ms: 1,
            })
            .map_err(|e| e.to_string())?;

        let transport = QueueTransport::default();
        transport.push(200, format!(r#"{{"id":"{GUILD_A}","name":"Buddy Guild"}}"#));
        let client = DiscordRestClient::new(
            transport,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )
        .map_err(|e| e.to_string())?;

        let _ = open_vault_lease_inner(
            &registry,
            &leases,
            &lease_drain,
            &candidate_slot,
            &client,
            &vault.context_id,
        )
        .map_err(|e| e.message)?;

        let verify_err = verify_enrollment_candidate_inner(
            &registry,
            &leases,
            &candidate_slot,
            &client,
            Zeroizing::new(TOKEN_B.to_string()),
        );
        assert_eq!(verify_err.err().map(|e| e.code), Some("lease_active"));

        let recheck_err =
            recheck_enrollment_intent_inner(&registry, &leases, &candidate_slot, &client);
        assert_eq!(recheck_err.err().map(|e| e.code), Some("lease_active"));

        let refresh_err =
            refresh_enrollment_guilds_inner(&registry, &leases, &candidate_slot, &client);
        assert_eq!(refresh_err.err().map(|e| e.code), Some("lease_active"));

        let confirm_err = confirm_enrollment_guild_inner(
            &registry,
            &leases,
            &candidate_slot,
            GUILD_A.to_string(),
            std::env::temp_dir().join("media"),
            std::env::temp_dir().join("audit"),
            2,
        );
        assert_eq!(confirm_err.err().map(|e| e.code), Some("lease_active"));
        Ok(())
    }

    #[test]
    fn validate_external_discord_url_enforces_strict_allowlist() {
        assert!(validate_external_discord_url("https://discord.com/developers/applications").is_ok());
        assert!(validate_external_discord_url(
            "https://discord.com/oauth2/authorize?client_id=18446744073709551615&permissions=17180992640&integration_type=0&scope=bot"
        )
        .is_ok());

        let rejected = [
            "",
            "https://evil.example/phish",
            "https://discord.com.evil.example/developers/applications",
            "https://sub.discord.com/developers/applications",
            "http://discord.com/developers/applications",
            "https://discord.com@evil.example/developers/applications",
            "https://user:pass@discord.com/developers/applications",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "https://discord.com/developers/applications#fragment",
            "https://discord.com/oauth2/authorize?client_id=not-a-snowflake&permissions=17180992640&integration_type=0&scope=bot",
            "https://discord.com/oauth2/authorize?client_id=18446744073709551615&permissions=admin&integration_type=0&scope=bot",
            "https://discord.com/oauth2/authorize?client_id=18446744073709551615&permissions=17180992640&integration_type=0&scope=bot&redirect_uri=https://evil.example",
            "https://discord.com/oauth2/authorize?client_id=18446744073709551615&permissions=17180992640&integration_type=1&scope=bot",
            "https://discord.com/oauth2/authorize?client_id=18446744073709551615&permissions=17180992640&integration_type=0&scope=identify",
        ];

        for bad in rejected {
            assert_eq!(
                validate_external_discord_url(bad).err().map(|e| e.code),
                Some("invalid_url"),
                "expected URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn rotate_vault_token_prechecks_vault_and_lease_before_probing_discord() -> Result<(), String> {
        let registry = VaultRegistry::with_stores(MemKeyring::default(), MemIndex::default());
        let leases = Mutex::new(LeaseManager::new());
        let lease_drain = Condvar::new();
        let candidate_slot = Mutex::new(EnrollmentCandidateSlot::default());
        let vault = registry
            .enroll_vault(discord_core::vault_registry::EnrollVaultRequest {
                context_id: Some("ctx-1".to_string()),
                guild_id: Snowflake::parse(GUILD_A).map_err(|e| e.to_string())?,
                guild_name: "Buddy Guild".to_string(),
                bot_app_id: Snowflake::parse(APP_A).map_err(|e| e.to_string())?,
                harvest_base_dir: std::env::temp_dir().join("media"),
                audit_export_dir: std::env::temp_dir().join("audit"),
                bot_token: Zeroizing::new(TOKEN_A.to_string()),
                now_unix_ms: 1,
            })
            .map_err(|e| e.to_string())?;

        #[derive(Clone, Default)]
        struct CountingTransport(Arc<Mutex<usize>>);
        impl HttpTransport for CountingTransport {
            fn execute(&self, _req: &HttpRequest) -> Result<HttpResponse, TransportError> {
                if let Ok(mut c) = self.0.lock() {
                    *c += 1;
                }
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: "{}".to_string(),
                })
            }
        }

        let transport = CountingTransport::default();
        let client = DiscordRestClient::new(
            transport.clone(),
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )
        .map_err(|e| e.to_string())?;

        // 1. Nonexistent context_id fails immediately with 0 outbound HTTP probes.
        let missing = rotate_vault_token_inner(
            &registry,
            &leases,
            &client,
            "ctx-does-not-exist",
            Zeroizing::new(TOKEN_B.to_string()),
            2,
        );
        assert_eq!(missing.err().map(|e| e.code), Some("vault_not_found"));
        assert_eq!(*transport.0.lock().map_err(|e| e.to_string())?, 0);

        // 2. Actively leased context_id fails immediately with 0 outbound HTTP probes.
        let _ = open_vault_lease_inner(
            &registry,
            &leases,
            &lease_drain,
            &candidate_slot,
            &client,
            &vault.context_id,
        )
        .map_err(|e| e.message)?;
        let probes_after_open = *transport.0.lock().map_err(|e| e.to_string())?;
        assert_eq!(probes_after_open, 1);

        let leased = rotate_vault_token_inner(
            &registry,
            &leases,
            &client,
            &vault.context_id,
            Zeroizing::new(TOKEN_B.to_string()),
            3,
        );
        assert_eq!(leased.err().map(|e| e.code), Some("lease_active"));
        assert_eq!(
            *transport.0.lock().map_err(|e| e.to_string())?,
            probes_after_open
        );
        Ok(())
    }

    #[test]
    fn open_vault_lease_verifies_guild_access_and_rotate_verifies_new_token() -> Result<(), String>
    {
        let registry = VaultRegistry::with_stores(MemKeyring::default(), MemIndex::default());
        let leases = Mutex::new(LeaseManager::new());
        let lease_drain = Condvar::new();
        let candidate_slot = Mutex::new(EnrollmentCandidateSlot::default());
        let vault = registry
            .enroll_vault(discord_core::vault_registry::EnrollVaultRequest {
                context_id: Some("ctx-1".to_string()),
                guild_id: Snowflake::parse(GUILD_A).map_err(|e| e.to_string())?,
                guild_name: "Buddy Guild".to_string(),
                bot_app_id: Snowflake::parse(APP_A).map_err(|e| e.to_string())?,
                harvest_base_dir: std::env::temp_dir().join("media"),
                audit_export_dir: std::env::temp_dir().join("audit"),
                bot_token: Zeroizing::new(TOKEN_A.to_string()),
                now_unix_ms: 1,
            })
            .map_err(|e| e.to_string())?;

        let transport = QueueTransport::default();
        // 1. open_vault_lease -> HTTP 403 -> access_lost and lease closed.
        transport.push(403, "{}");
        // 2. rotate_vault_token -> verify_candidate (users/@me, applications/@me, users/@me/guilds)
        transport.push(
            200,
            format!(r#"{{"id":"{BOT_USER}","username":"BotB","bot":true}}"#),
        );
        transport.push(
            200,
            format!(r#"{{"id":"{APP_B}","name":"AppB","flags":524288}}"#),
        );
        transport.push(
            200,
            format!(r#"[{{"id":"{GUILD_A}","name":"Buddy Guild"}}]"#),
        );
        // 3. open_vault_lease -> HTTP 200 -> succeeds.
        transport.push(200, format!(r#"{{"id":"{GUILD_A}","name":"Buddy Guild"}}"#));

        let client = DiscordRestClient::new(
            transport,
            FixedClock(Instant::now()),
            GovernorConfig::default(),
        )
        .map_err(|e| e.to_string())?;

        let lost = open_vault_lease_inner(
            &registry,
            &leases,
            &lease_drain,
            &candidate_slot,
            &client,
            &vault.context_id,
        );
        assert_eq!(lost.err().map(|e| e.code), Some("access_lost"));
        assert!(!leases.lock().map_err(|e| e.to_string())?.is_leased());

        let rotated = rotate_vault_token_inner(
            &registry,
            &leases,
            &client,
            &vault.context_id,
            Zeroizing::new(TOKEN_B.to_string()),
            2,
        )
        .map_err(|e| e.message)?;
        assert_eq!(rotated.bot_app_id.as_str(), APP_B);

        let lease_snap = open_vault_lease_inner(
            &registry,
            &leases,
            &lease_drain,
            &candidate_slot,
            &client,
            &vault.context_id,
        )
        .map_err(|e| e.message)?;
        assert_eq!(lease_snap.bot_app_id.as_str(), APP_B);
        Ok(())
    }
}
