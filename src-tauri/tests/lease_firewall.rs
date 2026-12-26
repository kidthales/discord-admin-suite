use discord_admin_suite_lib::discord_core::lease::{
    ActiveOperationKind, FirewallViolation, LeaseError, LeaseManager,
};
use discord_admin_suite_lib::discord_core::vault_registry::{
    CredentialStatus, EnrollVaultRequest, IndexStore, KeyringError, KeyringStore, ServerVault,
    Snowflake, VaultError, VaultIndex, VaultRegistry,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const GUILD_A: &str = "18446744073709551615"; // u64::MAX verifies Snowflake precision
const GUILD_B: &str = "987654321098765432";
const APP_A: &str = "111222333444555666";
const APP_B: &str = "222333444555666777";
const CANARY_TOKEN_A: &str = "CANARY_LEASE_TOKEN_AAA.BBBBBB.cccccc111111";
const CANARY_TOKEN_B: &str = "CANARY_LEASE_TOKEN_BBB.CCCCCC.dddddd222222";

#[derive(Clone, Default)]
struct SpyState {
    secrets: HashMap<String, String>,
    index: VaultIndex,
    get_secret_calls: usize,
}

#[derive(Clone, Default)]
struct SpyKeyring(Arc<Mutex<SpyState>>);

#[derive(Clone, Default)]
struct SpyIndex(Arc<Mutex<SpyState>>);

impl KeyringStore for SpyKeyring {
    fn probe(&self) -> Result<(), KeyringError> {
        Ok(())
    }

    fn set_secret(&self, account: &str, secret: &str) -> Result<(), KeyringError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| KeyringError::Backend("lock poisoned".to_string()))?;
        guard
            .secrets
            .insert(account.to_string(), secret.to_string());
        Ok(())
    }

    fn get_secret(&self, account: &str) -> Result<Zeroizing<String>, KeyringError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| KeyringError::Backend("lock poisoned".to_string()))?;
        guard.get_secret_calls += 1;
        guard
            .secrets
            .get(account)
            .cloned()
            .map(Zeroizing::new)
            .ok_or(KeyringError::NoEntry)
    }

    fn delete_secret(&self, account: &str) -> Result<(), KeyringError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| KeyringError::Backend("lock poisoned".to_string()))?;
        guard.secrets.remove(account);
        Ok(())
    }
}

impl IndexStore for SpyIndex {
    fn load(&self) -> Result<VaultIndex, VaultError> {
        let guard = self
            .0
            .lock()
            .map_err(|_| VaultError::Io("lock poisoned".to_string()))?;
        Ok(guard.index.clone())
    }

    fn save(&self, index: &VaultIndex) -> Result<(), VaultError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| VaultError::Io("lock poisoned".to_string()))?;
        guard.index = index.clone();
        Ok(())
    }
}

fn snowflake(raw: &str) -> Snowflake {
    match Snowflake::parse(raw) {
        Ok(sf) => sf,
        Err(err) => panic!("test fixture snowflake '{raw}' must be valid: {err}"),
    }
}

fn sample_vault(context_id: &str, guild_id: &str, app_id: &str) -> ServerVault {
    ServerVault {
        context_id: context_id.to_string(),
        guild_id: snowflake(guild_id),
        guild_name: "Buddy Guild".to_string(),
        bot_app_id: snowflake(app_id),
        harvest_folder_name: format!("buddy-guild_{guild_id}"),
        harvest_base_dir: std::env::temp_dir().join("harvest"),
        audit_export_dir: std::env::temp_dir().join("audit"),
        credential_status: CredentialStatus::Present,
        enrolled_at_unix_ms: 1_700_000_000_000,
        token_rotated_at_unix_ms: 1_700_000_000_000,
    }
}

fn setup_registry_with_two_vaults() -> (Arc<Mutex<SpyState>>, VaultRegistry<SpyKeyring, SpyIndex>) {
    let state = Arc::new(Mutex::new(SpyState::default()));
    let registry = VaultRegistry::with_stores(SpyKeyring(state.clone()), SpyIndex(state.clone()));

    let res_a = registry.enroll_vault(EnrollVaultRequest {
        context_id: Some("ctx-a".to_string()),
        guild_id: snowflake(GUILD_A),
        guild_name: "Alpha Server".to_string(),
        bot_app_id: snowflake(APP_A),
        harvest_base_dir: std::env::temp_dir().join("harvest-a"),
        audit_export_dir: std::env::temp_dir().join("audit-a"),
        bot_token: Zeroizing::new(CANARY_TOKEN_A.to_string()),
        now_unix_ms: 1_700_000_000_001,
    });
    assert!(res_a.is_ok(), "enroll A failed: {res_a:?}");

    let res_b = registry.enroll_vault(EnrollVaultRequest {
        context_id: Some("ctx-b".to_string()),
        guild_id: snowflake(GUILD_B),
        guild_name: "Beta Server".to_string(),
        bot_app_id: snowflake(APP_B),
        harvest_base_dir: std::env::temp_dir().join("harvest-b"),
        audit_export_dir: std::env::temp_dir().join("audit-b"),
        bot_token: Zeroizing::new(CANARY_TOKEN_B.to_string()),
        now_unix_ms: 1_700_000_000_002,
    });
    assert!(res_b.is_ok(), "enroll B failed: {res_b:?}");

    (state, registry)
}

#[test]
fn unleased_manager_fails_closed_on_all_guarded_operations() {
    let mut mgr = LeaseManager::new();
    let guild_a = snowflake(GUILD_A);

    assert_eq!(mgr.current_epoch(), 0);
    assert!(!mgr.is_leased());
    assert!(mgr.active_snapshot().is_none());
    assert_eq!(mgr.active_lease().err(), Some(FirewallViolation::Unleased));
    assert_eq!(
        mgr.verify_active_request(&guild_a, 0).err(),
        Some(FirewallViolation::Unleased)
    );
    assert_eq!(
        mgr.verify_active_bound("ctx-a", &guild_a, 0).err(),
        Some(FirewallViolation::Unleased)
    );
    assert_eq!(
        mgr.begin_operation(ActiveOperationKind::ScanningPreview, &guild_a, 0),
        Err(LeaseError::Firewall(FirewallViolation::Unleased))
    );
    assert_eq!(
        mgr.request_cancel(0),
        Err(LeaseError::Firewall(FirewallViolation::Unleased))
    );
    assert_eq!(
        mgr.close_lease(),
        Err(LeaseError::Firewall(FirewallViolation::Unleased))
    );
    assert_eq!(
        mgr.close_lease_for_epoch(0),
        Err(LeaseError::Firewall(FirewallViolation::Unleased))
    );
}

#[test]
fn single_active_lease_blocks_second_open_without_reading_keyring() {
    let (state, registry) = setup_registry_with_two_vaults();
    let mut mgr = LeaseManager::new();

    let snap = mgr.open_from_registry(&registry, "ctx-a");
    let snap = match snap {
        Ok(s) => s,
        Err(err) => panic!("expected ctx-a open to succeed: {err}"),
    };
    assert_eq!(snap.context_id, "ctx-a");
    assert_eq!(snap.guild_id.as_str(), GUILD_A);
    assert_eq!(snap.lease_epoch, 1);

    let calls_after_first = state.lock().map(|g| g.get_secret_calls).unwrap_or(99);
    assert_eq!(calls_after_first, 1);

    let err = mgr.open_from_registry(&registry, "ctx-b");
    assert_eq!(
        err,
        Err(LeaseError::LeaseAlreadyActive {
            active_context_id: "ctx-a".to_string(),
            active_guild_id: GUILD_A.to_string(),
            active_epoch: 1,
            requested_context_id: "ctx-b".to_string(),
        })
    );

    // Crucial invariant: rejected duplicate open performed ZERO extra Keyring reads.
    let calls_after_reject = state.lock().map(|g| g.get_secret_calls).unwrap_or(99);
    assert_eq!(calls_after_reject, 1);
    assert_eq!(mgr.current_epoch(), 1);
}

#[test]
fn firewall_rejects_stale_epoch_foreign_context_and_foreign_guild() {
    let mut mgr = LeaseManager::new();
    let vault_a = sample_vault("ctx-a", GUILD_A, APP_A);
    let vault_b = sample_vault("ctx-b", GUILD_B, APP_B);
    let guild_a = snowflake(GUILD_A);
    let guild_b = snowflake(GUILD_B);

    let snap_a = match mgr.open_lease(&vault_a, Zeroizing::new(CANARY_TOKEN_A.to_string())) {
        Ok(s) => s,
        Err(err) => panic!("open A failed: {err}"),
    };
    assert_eq!(snap_a.lease_epoch, 1);

    // Valid request passes.
    assert!(mgr.verify_active_bound("ctx-a", &guild_a, 1).is_ok());

    // Foreign guild rejected.
    assert_eq!(
        mgr.verify_active_request(&guild_b, 1).err(),
        Some(FirewallViolation::ForeignGuild {
            active_guild_id: GUILD_A.to_string(),
            attempted_guild_id: GUILD_B.to_string(),
        })
    );

    // Foreign context rejected.
    assert_eq!(
        mgr.verify_active_bound("ctx-b", &guild_a, 1).err(),
        Some(FirewallViolation::ForeignContext {
            active_context_id: "ctx-a".to_string(),
            attempted_context_id: "ctx-b".to_string(),
        })
    );

    // Stale epoch takes precedence over guild mismatch.
    assert_eq!(
        mgr.verify_active_request(&guild_b, 0).err(),
        Some(FirewallViolation::StaleEpoch {
            active_epoch: 1,
            attempted_epoch: 0,
        })
    );

    // Stale epoch cannot close the active lease.
    assert_eq!(
        mgr.close_lease_for_epoch(0),
        Err(LeaseError::Firewall(FirewallViolation::StaleEpoch {
            active_epoch: 1,
            attempted_epoch: 0,
        }))
    );

    // Closing advances epoch from 1 -> 2 and drops active lease.
    let receipt = match mgr.close_lease_for_epoch(1) {
        Ok(r) => r,
        Err(err) => panic!("close A failed: {err}"),
    };
    assert_eq!(receipt.previous_epoch, 1);
    assert_eq!(receipt.next_epoch, 2);
    assert!(!mgr.is_leased());
    assert_eq!(mgr.current_epoch(), 2);

    // Reopening vault B advances epoch from 2 -> 3.
    let snap_b = match mgr.open_lease(&vault_b, Zeroizing::new(CANARY_TOKEN_B.to_string())) {
        Ok(s) => s,
        Err(err) => panic!("open B failed: {err}"),
    };
    assert_eq!(snap_b.lease_epoch, 3);
    assert_eq!(snap_b.guild_id.as_str(), GUILD_B);

    // Epoch from A is permanently stale against B.
    assert_eq!(
        mgr.verify_active_request(&guild_a, 1).err(),
        Some(FirewallViolation::StaleEpoch {
            active_epoch: 3,
            attempted_epoch: 1,
        })
    );
}

#[test]
fn close_is_blocked_for_all_active_operations_until_drained() {
    let mut mgr = LeaseManager::new();
    let vault_a = sample_vault("ctx-a", GUILD_A, APP_A);
    let guild_a = snowflake(GUILD_A);
    let guild_b = snowflake(GUILD_B);

    let snap = match mgr.open_lease(&vault_a, Zeroizing::new(CANARY_TOKEN_A.to_string())) {
        Ok(s) => s,
        Err(err) => panic!("open A failed: {err}"),
    };
    assert_eq!(snap.lease_epoch, 1);

    // Idle cancel returns Ok(false).
    assert_eq!(mgr.request_cancel(1), Ok(false));

    for op_kind in [
        ActiveOperationKind::ScanningPreview,
        ActiveOperationKind::HarvestingMedia,
        ActiveOperationKind::PurgingMessages,
    ] {
        // Foreign guild cannot start an operation.
        assert_eq!(
            mgr.begin_operation(op_kind, &guild_b, 1),
            Err(LeaseError::Firewall(FirewallViolation::ForeignGuild {
                active_guild_id: GUILD_A.to_string(),
                attempted_guild_id: GUILD_B.to_string(),
            }))
        );

        let token = match mgr.begin_operation(op_kind, &guild_a, 1) {
            Ok(t) => t,
            Err(err) => panic!("begin {op_kind} failed: {err}"),
        };
        assert!(mgr.has_active_operation());
        assert!(!mgr.is_cancel_requested());

        // Starting a second operation fails closed.
        assert_eq!(
            mgr.begin_operation(ActiveOperationKind::PurgingMessages, &guild_a, 1),
            Err(LeaseError::OperationAlreadyActive {
                active: op_kind,
                requested: ActiveOperationKind::PurgingMessages,
            })
        );

        // Close is blocked before cancel.
        assert_eq!(
            mgr.close_lease(),
            Err(LeaseError::CloseBlocked {
                operation: op_kind,
                context_id: "ctx-a".to_string(),
                guild_id: GUILD_A.to_string(),
                lease_epoch: 1,
                cancel_requested: false,
            })
        );

        // Requesting cancel flags the op but STILL blocks close until drained!
        assert_eq!(mgr.request_cancel(1), Ok(true));
        assert!(mgr.is_cancel_requested());
        assert_eq!(
            mgr.close_lease(),
            Err(LeaseError::CloseBlocked {
                operation: op_kind,
                context_id: "ctx-a".to_string(),
                guild_id: GUILD_A.to_string(),
                lease_epoch: 1,
                cancel_requested: true,
            })
        );

        // Forged operation token id is rejected.
        let mut forged = token.clone();
        forged.id += 999;
        assert_eq!(
            mgr.finish_operation(&forged),
            Err(LeaseError::InvalidOperationToken {
                token_id: forged.id,
                token_kind: op_kind,
            })
        );
        assert!(mgr.has_active_operation());

        // Finishing with the real token clears the guard.
        assert!(mgr.finish_operation(&token).is_ok());
        assert!(!mgr.has_active_operation());
        assert!(!mgr.is_cancel_requested());

        // Replaying the finished token fails closed.
        assert_eq!(
            mgr.finish_operation(&token),
            Err(LeaseError::InvalidOperationToken {
                token_id: token.id,
                token_kind: op_kind,
            })
        );
    }

    assert!(mgr.close_lease().is_ok());
    assert!(!mgr.is_leased());
}

#[test]
fn debug_and_serialized_snapshots_redact_secret_and_preserve_snowflake_strings() {
    let mut mgr = LeaseManager::new();
    let vault_a = sample_vault("ctx-a", GUILD_A, APP_A);

    let snap = match mgr.open_lease(&vault_a, Zeroizing::new(CANARY_TOKEN_A.to_string())) {
        Ok(s) => s,
        Err(err) => panic!("open A failed: {err}"),
    };

    let lease = match mgr.active_lease() {
        Ok(l) => l,
        Err(err) => panic!("expected active lease: {err}"),
    };
    assert_eq!(lease.bot_token(), CANARY_TOKEN_A);

    let debug_str = format!("{lease:?}");
    assert!(!debug_str.contains(CANARY_TOKEN_A));
    assert!(debug_str.contains("[REDACTED]"));

    let snap_json = match serde_json::to_string(&snap) {
        Ok(s) => s,
        Err(err) => panic!("serialize snapshot failed: {err}"),
    };
    assert!(!snap_json.contains(CANARY_TOKEN_A));
    assert!(snap_json.contains(&format!("\"guild_id\":\"{GUILD_A}\"")));
    assert!(snap_json.contains("\"lease_epoch\":1"));
    assert!(snap_json.contains("\"active_operation\":null"));

    let receipt = match mgr.close_lease() {
        Ok(r) => r,
        Err(err) => panic!("close A failed: {err}"),
    };
    let receipt_json = match serde_json::to_string(&receipt) {
        Ok(s) => s,
        Err(err) => panic!("serialize receipt failed: {err}"),
    };
    assert!(!receipt_json.contains(CANARY_TOKEN_A));
    assert!(receipt_json.contains("\"previous_epoch\":1"));
    assert!(receipt_json.contains("\"next_epoch\":2"));
}

#[test]
fn invalid_open_inputs_and_missing_keyring_secret_fail_without_advancing_epoch() {
    let mut mgr = LeaseManager::new();
    let empty_ctx = sample_vault("", GUILD_A, APP_A);
    assert_eq!(
        mgr.open_lease(&empty_ctx, Zeroizing::new(CANARY_TOKEN_A.to_string())),
        Err(LeaseError::EmptyContextId)
    );
    assert_eq!(mgr.current_epoch(), 0);
    assert!(!mgr.is_leased());

    let valid_vault = sample_vault("ctx-a", GUILD_A, APP_A);
    assert_eq!(
        mgr.open_lease(&valid_vault, Zeroizing::new(String::new())),
        Err(LeaseError::EmptyToken)
    );
    assert_eq!(mgr.current_epoch(), 0);
    assert!(!mgr.is_leased());

    let (_state, registry) = setup_registry_with_two_vaults();
    let forget_res = registry.forget_vault("ctx-a");
    assert!(forget_res.is_ok(), "forget failed: {forget_res:?}");

    let open_res = mgr.open_from_registry(&registry, "ctx-a");
    assert!(matches!(
        open_res,
        Err(LeaseError::Vault(VaultError::NotFound { .. }))
    ));
    assert_eq!(mgr.current_epoch(), 0);
    assert!(!mgr.is_leased());
}

#[test]
fn open_from_registry_surfaces_credential_missing_without_advancing_epoch() {
    let (state, registry) = setup_registry_with_two_vaults();
    // Simulate out-of-band Keyring deletion while vaults.json still lists ctx-a.
    if let Ok(mut guard) = state.lock() {
        guard.secrets.remove("vault:ctx-a");
    }

    let mut mgr = LeaseManager::new();
    let res = mgr.open_from_registry(&registry, "ctx-a");
    assert!(matches!(
        res,
        Err(LeaseError::Vault(VaultError::CredentialMissing { .. }))
    ));
    assert_eq!(mgr.current_epoch(), 0);
    assert!(!mgr.is_leased());
}
