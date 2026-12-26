pub mod discord_core;

use discord_core::lease::{
    ClosedLeaseReceipt, FirewallViolation, LeaseError, LeaseManager, LeaseSnapshot,
};
use discord_core::onboarding::{
    self, EnrollmentCandidate, EnrollmentCandidateSnapshot, OnboardingError, TokenShapeError,
};
use discord_core::permissions::{
    self, BotMemberContext, GuildChannel, GuildChannelTree, GuildRole,
};
use discord_core::vault_registry::{
    FileIndexStore, KeyringError, OsKeyringStore, ServerVault, Snowflake, VaultError,
    VaultRegistry,
};
use discord_core::AppInfo;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{Manager, State};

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
        Self::new("lock_poisoned", format!("internal {resource} lock poisoned"))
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
            VaultError::Keyring(KeyringError::Unavailable(_)) => "keyring_unavailable",
            VaultError::Keyring(_) => "keyring_error",
            VaultError::EmptyToken => "invalid_token",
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
            OnboardingError::Vault(vault_err) => Self::from(vault_err),
            _ => Self::new("onboarding_error", err.to_string()),
        }
    }
}

/// Application state managed by Tauri holding zero-secret registry metadata, the single-active
/// `LeaseManager`, and at most one ephemeral `zeroize` `EnrollmentCandidate`.
pub struct AppState {
    registry: VaultRegistry<OsKeyringStore, FileIndexStore>,
    leases: Mutex<LeaseManager>,
    enrollment_candidate: Mutex<Option<EnrollmentCandidate>>,
}

impl AppState {
    pub fn new(config_dir: PathBuf) -> Self {
        Self {
            registry: VaultRegistry::new(config_dir, OsKeyringStore::default()),
            leases: Mutex::new(LeaseManager::new()),
            enrollment_candidate: Mutex::new(None),
        }
    }
}

fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

#[tauri::command]
fn get_app_info() -> AppInfo {
    discord_core::app_info()
}

#[tauri::command]
fn probe_keyring(state: State<'_, AppState>) -> Result<(), IpcError> {
    state.registry.probe_keyring().map_err(IpcError::from)
}

#[tauri::command]
fn list_vaults(state: State<'_, AppState>) -> Result<Vec<ServerVault>, IpcError> {
    state.registry.list_vaults().map_err(IpcError::from)
}

#[tauri::command]
fn open_vault_lease(
    state: State<'_, AppState>,
    context_id: String,
) -> Result<LeaseSnapshot, IpcError> {
    let mut leases = state
        .leases
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    leases
        .open_from_registry(&state.registry, &context_id)
        .map_err(IpcError::from)
}

#[tauri::command]
fn close_vault_lease(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<ClosedLeaseReceipt, IpcError> {
    let mut leases = state
        .leases
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    leases
        .close_lease_for_epoch(expected_epoch)
        .map_err(IpcError::from)
}

#[tauri::command]
fn get_active_lease(state: State<'_, AppState>) -> Result<Option<LeaseSnapshot>, IpcError> {
    let leases = state
        .leases
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    Ok(leases.active_snapshot())
}

#[tauri::command]
fn request_lease_cancel(
    state: State<'_, AppState>,
    expected_epoch: u64,
) -> Result<bool, IpcError> {
    let mut leases = state
        .leases
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    leases
        .request_cancel(expected_epoch)
        .map_err(IpcError::from)
}

#[tauri::command]
fn forget_vault(state: State<'_, AppState>, context_id: String) -> Result<ServerVault, IpcError> {
    let leases = state
        .leases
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
    drop(leases);
    state
        .registry
        .forget_vault(&context_id)
        .map_err(IpcError::from)
}

#[tauri::command]
fn validate_token_shape(token: String) -> Result<(), IpcError> {
    onboarding::validate_bot_token_shape(&token).map_err(IpcError::from)
}

#[tauri::command]
fn build_bot_invite_url(bot_app_id: String) -> Result<String, IpcError> {
    let app_id = Snowflake::parse(bot_app_id).map_err(IpcError::from)?;
    Ok(onboarding::build_oauth2_invite_url(&app_id))
}

#[tauri::command]
fn get_enrollment_candidate(
    state: State<'_, AppState>,
) -> Result<Option<EnrollmentCandidateSnapshot>, IpcError> {
    let existing = state.registry.list_vaults().map_err(IpcError::from)?;
    let candidate = state
        .enrollment_candidate
        .lock()
        .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
    Ok(candidate.as_ref().map(|c| c.snapshot(&existing)))
}

#[tauri::command]
fn clear_enrollment_candidate(state: State<'_, AppState>) -> Result<(), IpcError> {
    let mut candidate = state
        .enrollment_candidate
        .lock()
        .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
    // Dropping the taken EnrollmentCandidate zeroes its Zeroizing<String> token buffer.
    let _ = candidate.take();
    Ok(())
}

#[tauri::command]
fn confirm_enrollment_guild(
    state: State<'_, AppState>,
    guild_id: String,
    harvest_base_dir: String,
    audit_export_dir: String,
) -> Result<ServerVault, IpcError> {
    let selected_guild_id = Snowflake::parse(guild_id).map_err(IpcError::from)?;
    let candidate = {
        let mut slot = state
            .enrollment_candidate
            .lock()
            .map_err(|_| IpcError::lock_poisoned("enrollment"))?;
        slot.take().ok_or_else(|| {
            IpcError::new(
                "no_enrollment_candidate",
                "no ephemeral enrollment candidate is currently staged",
            )
        })?
    };

    onboarding::confirm_and_enroll(
        candidate,
        &selected_guild_id,
        PathBuf::from(harvest_base_dir),
        PathBuf::from(audit_export_dir),
        current_unix_ms(),
        &state.registry,
    )
    .map_err(IpcError::from)
}

#[tauri::command]
fn evaluate_channel_permissions(
    state: State<'_, AppState>,
    expected_epoch: u64,
    guild_channels: Vec<GuildChannel>,
    active_threads: Vec<GuildChannel>,
    roles: Vec<GuildRole>,
    member: BotMemberContext,
) -> Result<GuildChannelTree, IpcError> {
    let leases = state
        .leases
        .lock()
        .map_err(|_| IpcError::lock_poisoned("lease"))?;
    let lease = leases.active_lease().map_err(IpcError::from)?;
    lease.verify_epoch(expected_epoch).map_err(IpcError::from)?;
    permissions::build_guild_channel_tree(lease, &guild_channels, &active_threads, &roles, &member)
        .map_err(IpcError::from)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .setup(|app| {
            let config_dir = app.path().app_config_dir()?;
            app.manage(AppState::new(config_dir));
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
            validate_token_shape,
            build_bot_invite_url,
            get_enrollment_candidate,
            clear_enrollment_candidate,
            confirm_enrollment_guild,
            evaluate_channel_permissions,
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
}