use discord_admin_suite_lib::discord_core::client::{
    ClientError, Clock, DiscordRestClient, GovernorConfig, HttpRequest, HttpResponse,
    HttpTransport, TransportError,
};
use discord_admin_suite_lib::discord_core::lease::{FirewallViolation, LeaseManager};
use discord_admin_suite_lib::discord_core::onboarding::{
    self, CandidateGuild, EnrollmentCandidate, OnboardingError,
};
use discord_admin_suite_lib::discord_core::permissions::{
    self, BotMemberContext, GuildChannel, GuildRole, PermissionOverwrite,
    CHANNEL_TYPE_GUILD_CATEGORY, CHANNEL_TYPE_GUILD_TEXT, CHANNEL_TYPE_PUBLIC_THREAD,
    COMBINED_BOT_PERMISSIONS,
};
use discord_admin_suite_lib::discord_core::vault_registry::{
    CredentialStatus, EnrollVaultRequest, FileIndexStore, IndexStore, KeyringError, KeyringStore,
    Snowflake, VaultError, VaultIndex, VaultRegistry, VAULTS_FILENAME,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const GUILD_MAX: &str = "18446744073709551615"; // u64::MAX
const GUILD_FOREIGN: &str = "987654321098765432";
const APP_ID: &str = "111222333444555666";
const BOT_USER_ID: &str = "222333444555666777";
const CANARY_TOKEN: &str = "Q0FOQVJZX1RPS0VO.AbCdEf.GhIjKlMnOpQrStUvWxYz999999";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let path = std::env::temp_dir().join(format!(
            "discord-admin-suite-mvp4-{label}-{}",
            Uuid::new_v4()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct FaultState {
    secrets: HashMap<String, String>,
    events: Vec<String>,
    delete_error: Option<KeyringError>,
    fail_save_count: usize,
}

#[derive(Clone, Default)]
struct SpyKeyring(Arc<Mutex<FaultState>>);

impl KeyringStore for SpyKeyring {
    fn probe(&self) -> Result<(), KeyringError> {
        Ok(())
    }

    fn set_secret(&self, account: &str, secret: &str) -> Result<(), KeyringError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| KeyringError::Backend("lock poisoned".to_string()))?;
        guard.events.push(format!("keyring:set:{account}"));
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
        guard.events.push(format!("keyring:get:{account}"));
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
        guard.events.push(format!("keyring:delete:{account}"));
        if let Some(err) = guard.delete_error.clone() {
            return Err(err);
        }
        if guard.secrets.remove(account).is_some() {
            Ok(())
        } else {
            Err(KeyringError::NoEntry)
        }
    }
}

#[derive(Clone)]
struct FaultFileIndex {
    inner: FileIndexStore,
    state: Arc<Mutex<FaultState>>,
}

impl IndexStore for FaultFileIndex {
    fn load(&self) -> Result<VaultIndex, VaultError> {
        self.inner.load()
    }

    fn save(&self, index: &VaultIndex) -> Result<(), VaultError> {
        let should_fail = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| VaultError::Io("lock poisoned".to_string()))?;
            guard.events.push("index:save".to_string());
            if guard.fail_save_count > 0 {
                guard.fail_save_count -= 1;
                true
            } else {
                false
            }
        };
        if should_fail {
            return Err(VaultError::Io("injected vaults.json failure".to_string()));
        }
        self.inner.save(index)
    }
}

#[derive(Clone)]
struct DummyClock(Instant);

impl Clock for DummyClock {
    fn now(&self) -> Instant {
        self.0
    }
    fn sleep(&self, _duration: Duration) {}
}

#[derive(Clone, Default)]
struct MockTransport(Arc<Mutex<VecDeque<HttpResponse>>>);

impl HttpTransport for MockTransport {
    fn execute(&self, _request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let resp = self
            .0
            .lock()
            .map_err(|_| TransportError::Connection("lock poisoned".to_string()))?
            .pop_front()
            .unwrap_or(HttpResponse {
                status: 404,
                headers: Vec::new(),
                body: "{}".to_string(),
            });
        Ok(resp)
    }
}

fn sf(raw: &str) -> Result<Snowflake, String> {
    Snowflake::parse(raw).map_err(|e| e.to_string())
}

#[test]
fn ephemeral_candidate_performs_zero_writes_and_canary_never_hits_vaults_json(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("canary")?;
    let state = Arc::new(Mutex::new(FaultState::default()));
    let registry = VaultRegistry::with_stores(
        SpyKeyring(state.clone()),
        FaultFileIndex {
            inner: FileIndexStore::new(tmp.path().to_path_buf()),
            state: state.clone(),
        },
    );

    let guilds = vec![CandidateGuild {
        guild_id: sf(GUILD_MAX)?,
        name: "Canary Guild".to_string(),
        icon: None,
        permissions: Some(COMBINED_BOT_PERMISSIONS.to_string()),
    }];

    // Staging with missing intent must fail closed and leave ZERO Keyring/disk writes.
    let missing_intent = EnrollmentCandidate::new(
        Zeroizing::new(CANARY_TOKEN.to_string()),
        sf(BOT_USER_ID)?,
        "CanaryBot".to_string(),
        sf(APP_ID)?,
        Some("CanaryApp".to_string()),
        0,
        guilds.clone(),
    )?;
    assert!(!format!("{missing_intent:?}").contains(CANARY_TOKEN));

    let blocked_err = onboarding::confirm_and_enroll(
        missing_intent,
        &sf(GUILD_MAX)?,
        tmp.path().join("media"),
        tmp.path().join("audit"),
        1_700_000_000_000,
        &registry,
    );
    assert!(matches!(
        blocked_err,
        Err(OnboardingError::MessageContentIntentMissing { .. })
    ));
    assert!(!tmp.path().join(VAULTS_FILENAME).exists());
    {
        let st = state.lock().map_err(|e| e.to_string())?;
        assert!(st.events.is_empty());
        assert!(st.secrets.is_empty());
    }

    // Staging with limited intent (1 << 19) and confirming commits Keyring-first with zero secrets in JSON.
    let valid_candidate = EnrollmentCandidate::new(
        Zeroizing::new(CANARY_TOKEN.to_string()),
        sf(BOT_USER_ID)?,
        "CanaryBot".to_string(),
        sf(APP_ID)?,
        Some("CanaryApp".to_string()),
        1 << 19,
        guilds,
    )?;

    let snap_json = serde_json::to_string(&valid_candidate.snapshot(&[]))?;
    assert!(!snap_json.contains(CANARY_TOKEN));

    let vault = onboarding::confirm_and_enroll(
        valid_candidate,
        &sf(GUILD_MAX)?,
        tmp.path().join("media"),
        tmp.path().join("audit"),
        1_700_000_000_123,
        &registry,
    )?;
    assert_eq!(vault.guild_id.as_str(), GUILD_MAX);

    let raw_json = fs::read_to_string(tmp.path().join(VAULTS_FILENAME))?;
    assert!(!raw_json.contains(CANARY_TOKEN));
    assert!(raw_json.contains(&format!("\"guild_id\": \"{GUILD_MAX}\"")));
    assert!(raw_json.contains(&format!("\"bot_app_id\": \"{APP_ID}\"")));

    // Duplicate enrollment must be rejected before any extra Keyring/disk write.
    {
        let mut st = state.lock().map_err(|e| e.to_string())?;
        st.events.clear();
    }
    let dup_candidate = EnrollmentCandidate::new(
        Zeroizing::new(CANARY_TOKEN.to_string()),
        sf(BOT_USER_ID)?,
        "CanaryBot".to_string(),
        sf(APP_ID)?,
        Some("CanaryApp".to_string()),
        1 << 19,
        vec![CandidateGuild {
            guild_id: sf(GUILD_MAX)?,
            name: "Canary Guild".to_string(),
            icon: None,
            permissions: None,
        }],
    )?;
    let dup_err = onboarding::confirm_and_enroll(
        dup_candidate,
        &sf(GUILD_MAX)?,
        tmp.path().join("media"),
        tmp.path().join("audit"),
        1_700_000_000_456,
        &registry,
    );
    assert!(matches!(
        dup_err,
        Err(OnboardingError::DuplicateGuild { .. })
    ));
    {
        let st = state.lock().map_err(|e| e.to_string())?;
        assert!(st.events.is_empty());
    }
    Ok(())
}

#[test]
fn snowflake_string_precision_holds_across_onboarding_and_permissions_dtos(
) -> Result<(), Box<dyn std::error::Error>> {
    let guild_json = format!(r#"{{"id":"{GUILD_MAX}","name":"Max Snowflake"}}"#);
    let parsed_guild: CandidateGuild = serde_json::from_str(&guild_json)?;
    assert_eq!(parsed_guild.guild_id.as_str(), GUILD_MAX);
    assert_eq!(parsed_guild.guild_id.as_u64()?, u64::MAX);

    let numeric_guild_json = r#"{"id":18446744073709551615,"name":"Bad Number"}"#;
    assert!(serde_json::from_str::<CandidateGuild>(numeric_guild_json).is_err());

    let ow_json =
        format!(r#"{{"id":"{GUILD_MAX}","kind":"role","allow":"17180992640","deny":"0"}}"#);
    let ow: PermissionOverwrite = serde_json::from_str(&ow_json)?;
    assert_eq!(ow.id.as_str(), GUILD_MAX);
    assert_eq!(ow.allow, COMBINED_BOT_PERMISSIONS);

    let numeric_ow_json =
        format!(r#"{{"id":"{GUILD_MAX}","kind":"role","allow":17180992640,"deny":"0"}}"#);
    assert!(serde_json::from_str::<PermissionOverwrite>(&numeric_ow_json).is_err());
    Ok(())
}

#[test]
fn keyring_first_forget_fault_injection_leaves_zero_secrets_on_index_failure(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("forget-fi")?;
    let state = Arc::new(Mutex::new(FaultState::default()));
    let registry = VaultRegistry::with_stores(
        SpyKeyring(state.clone()),
        FaultFileIndex {
            inner: FileIndexStore::new(tmp.path().to_path_buf()),
            state: state.clone(),
        },
    );

    registry.enroll_vault(EnrollVaultRequest {
        context_id: Some("ctx-fi".to_string()),
        guild_id: sf(GUILD_MAX)?,
        guild_name: "Fault Injection".to_string(),
        bot_app_id: sf(APP_ID)?,
        harvest_base_dir: tmp.path().join("media"),
        audit_export_dir: tmp.path().join("audit"),
        bot_token: Zeroizing::new(CANARY_TOKEN.to_string()),
        now_unix_ms: 1_700_000_000_000,
    })?;

    // Fault 1: Keyring delete error -> vaults.json untouched, entry remains Present.
    {
        let mut st = state.lock().map_err(|e| e.to_string())?;
        st.delete_error = Some(KeyringError::Unavailable("dbus locked".to_string()));
    }
    let err1 = registry.forget_vault("ctx-fi");
    assert!(matches!(err1, Err(VaultError::Keyring(_))));
    assert_eq!(
        registry.get_vault("ctx-fi")?.credential_status,
        CredentialStatus::Present
    );

    // Fault 2: Keyring delete succeeds, first index save fails -> CredentialMissing persisted, 0 secrets left.
    {
        let mut st = state.lock().map_err(|e| e.to_string())?;
        st.delete_error = None;
        st.fail_save_count = 1;
    }
    let err2 = registry.forget_vault("ctx-fi");
    assert!(matches!(
        err2,
        Err(VaultError::ForgetIndexWriteFailed {
            marked_missing: true,
            ..
        })
    ));
    assert_eq!(
        registry.get_vault("ctx-fi")?.credential_status,
        CredentialStatus::CredentialMissing
    );
    let st = state.lock().map_err(|e| e.to_string())?;
    assert!(st.secrets.is_empty());
    Ok(())
}

#[test]
fn firewall_rejects_foreign_guild_in_permissions_and_non_allowlisted_enrollment_probe(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut mgr = LeaseManager::new();
    let tmp = TempDir::new("fw")?;
    let state = Arc::new(Mutex::new(FaultState::default()));
    let registry = VaultRegistry::with_stores(
        SpyKeyring(state),
        FaultFileIndex {
            inner: FileIndexStore::new(tmp.path().to_path_buf()),
            state: Arc::new(Mutex::new(FaultState::default())),
        },
    );
    let vault = registry.enroll_vault(EnrollVaultRequest {
        context_id: Some("ctx-fw".to_string()),
        guild_id: sf(GUILD_MAX)?,
        guild_name: "Safe A".to_string(),
        bot_app_id: sf(APP_ID)?,
        harvest_base_dir: tmp.path().join("media"),
        audit_export_dir: tmp.path().join("audit"),
        bot_token: Zeroizing::new(CANARY_TOKEN.to_string()),
        now_unix_ms: 1_700_000_000_000,
    })?;
    mgr.open_lease(&vault, Zeroizing::new(CANARY_TOKEN.to_string()))?;
    let lease = mgr.active_lease()?;

    let roles = vec![GuildRole {
        id: sf(GUILD_MAX)?,
        permissions: COMBINED_BOT_PERMISSIONS,
    }];
    let member = BotMemberContext {
        bot_user_id: sf(BOT_USER_ID)?,
        role_ids: Vec::new(),
    };

    let own_parent = GuildChannel {
        id: sf("300000000000000001")?,
        guild_id: sf(GUILD_MAX)?,
        name: "general".to_string(),
        channel_type: CHANNEL_TYPE_GUILD_TEXT,
        parent_id: None,
        position: 0,
        permission_overwrites: Vec::new(),
    };
    let foreign_channel = GuildChannel {
        id: sf("300000000000000002")?,
        guild_id: sf(GUILD_FOREIGN)?,
        name: "foreign".to_string(),
        channel_type: CHANNEL_TYPE_GUILD_CATEGORY,
        parent_id: None,
        position: 0,
        permission_overwrites: Vec::new(),
    };
    let foreign_parent_thread = GuildChannel {
        id: sf("400000000000000001")?,
        guild_id: sf(GUILD_MAX)?,
        name: "thread".to_string(),
        channel_type: CHANNEL_TYPE_PUBLIC_THREAD,
        parent_id: Some(sf("300000000000000002")?),
        position: 0,
        permission_overwrites: Vec::new(),
    };

    assert!(matches!(
        permissions::evaluate_channel_permissions(lease, &foreign_channel, None, &roles, &member),
        Err(FirewallViolation::ForeignGuild { .. })
    ));
    assert!(matches!(
        permissions::evaluate_channel_permissions(
            lease,
            &foreign_parent_thread,
            Some(&foreign_channel),
            &roles,
            &member
        ),
        Err(FirewallViolation::ForeignGuild { .. })
    ));
    assert!(matches!(
        permissions::build_guild_channel_tree(
            lease,
            &[own_parent, foreign_channel],
            &[],
            &roles,
            &member
        ),
        Err(FirewallViolation::ForeignGuild { .. })
    ));

    // Enrollment probe must reject non-allowlisted endpoints before hitting transport.
    let client = DiscordRestClient::new(
        MockTransport::default(),
        DummyClock(Instant::now()),
        GovernorConfig::default(),
    )?;
    let probe_err = client.execute_enrollment_probe(
        &format!("/guilds/{GUILD_MAX}/audit-logs"),
        &Zeroizing::new(CANARY_TOKEN.to_string()),
    );
    assert!(matches!(probe_err, Err(ClientError::InvalidPath { .. })));
    Ok(())
}
