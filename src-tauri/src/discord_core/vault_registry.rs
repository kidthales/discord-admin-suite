//! Zero-secret multi-server vault registry and compensated OS Keyring persistence.
//!
//! Architectural invariants:
//! - `<app_config_dir>/vaults.json` stores `schema_version: 1` metadata ONLY (`0` secrets).
//! - Every `ServerVault` binds 1:1 to a unique `guild_id` (decimal-string 64-bit Snowflake).
//! - `harvest_folder_name` is locked at enrollment to `"<guild_slug>_<guild_id>"`.
//! - Writes to `vaults.json` use same-directory temp file + `sync_all` (`fsync`) + atomic rename.
//! - OS Keyring (`keyring` v3) uses `service = "discord-admin-suite"` and
//!   `account = "vault:<context_id>"`, probing fail-closed with zero file-crypto fallback.
//! - Dual-write ordering:
//!   - Enroll: Keyring `set_secret` FIRST, then `vaults.json` write (compensating delete on error).
//!   - Forget: Keyring `delete_secret` FIRST, then `vaults.json` removal (preserves disk archives).
//!   - Rotate: `guild_id`-verified in-place update preserving `context_id` and locked folders.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Current on-disk schema version for `vaults.json`.
pub const VAULTS_SCHEMA_VERSION: u32 = 1;

/// Filename inside `<app_config_dir>` holding the non-secret vault index.
pub const VAULTS_FILENAME: &str = "vaults.json";

/// OS Keyring service identifier shared by all vault credential slots.
pub const KEYRING_SERVICE: &str = "discord-admin-suite";

/// Account prefix for each per-server credential slot in the OS Keyring.
pub const KEYRING_ACCOUNT_PREFIX: &str = "vault:";

/// Synthetic account name used by the fail-closed OS Keyring availability probe.
const KEYRING_PROBE_ACCOUNT: &str = "probe:discord-admin-suite";

/// Maximum slug length before appending `_<guild_id>`.
const MAX_GUILD_SLUG_LEN: usize = 48;

/// Maximum length accepted for a `context_id`.
const MAX_CONTEXT_ID_LEN: usize = 128;

/// Builds the canonical OS Keyring account name for a vault context.
pub fn keyring_account(context_id: &str) -> String {
    format!("{KEYRING_ACCOUNT_PREFIX}{context_id}")
}

/// Validated 64-bit Discord Snowflake serialized strictly as a decimal JSON string.
///
/// Rejects JSON numbers so precision is never lost at the JavaScript IEEE-754 boundary.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Snowflake(String);

impl Snowflake {
    /// Parses and validates a non-zero decimal-string 64-bit Discord Snowflake.
    pub fn parse(raw: impl Into<String>) -> Result<Self, VaultError> {
        let s = raw.into();
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || s.starts_with('0')
            || s.parse::<u64>().is_err()
        {
            return Err(VaultError::InvalidSnowflake { value: s });
        }
        Ok(Self(s))
    }

    /// Returns the decimal string representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the numeric 64-bit value.
    pub fn as_u64(&self) -> Result<u64, VaultError> {
        self.0
            .parse::<u64>()
            .map_err(|_| VaultError::InvalidSnowflake {
                value: self.0.clone(),
            })
    }

    /// Returns the trailing 4 digits for disambiguated confirmation prompts.
    pub fn last4(&self) -> &str {
        let len = self.0.len();
        let start = len.saturating_sub(4);
        &self.0[start..]
    }
}

impl std::fmt::Display for Snowflake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Snowflake {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Snowflake {
    type Error = VaultError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<Snowflake> for String {
    fn from(value: Snowflake) -> Self {
        value.0
    }
}

/// Known credential health state recorded in `vaults.json` without storing secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    #[default]
    Present,
    CredentialMissing,
}

/// Zero-secret metadata record representing one isolated Discord server safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerVault {
    pub context_id: String,
    pub guild_id: Snowflake,
    pub guild_name: String,
    pub bot_app_id: Snowflake,
    pub harvest_folder_name: String,
    pub harvest_base_dir: PathBuf,
    pub audit_export_dir: PathBuf,
    #[serde(default)]
    pub credential_status: CredentialStatus,
    pub enrolled_at_unix_ms: u64,
    pub token_rotated_at_unix_ms: u64,
}

/// Top-level JSON document persisted at `<app_config_dir>/vaults.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultIndex {
    pub schema_version: u32,
    pub vaults: Vec<ServerVault>,
}

impl Default for VaultIndex {
    fn default() -> Self {
        Self {
            schema_version: VAULTS_SCHEMA_VERSION,
            vaults: Vec::new(),
        }
    }
}

/// Request payload for enrolling a new server vault.
pub struct EnrollVaultRequest {
    pub context_id: Option<String>,
    pub guild_id: Snowflake,
    pub guild_name: String,
    pub bot_app_id: Snowflake,
    pub harvest_base_dir: PathBuf,
    pub audit_export_dir: PathBuf,
    pub bot_token: Zeroizing<String>,
    pub now_unix_ms: u64,
}

/// Request payload for `guild_id`-verified in-place token rotation.
pub struct RotateTokenRequest {
    pub context_id: String,
    pub expected_guild_id: Snowflake,
    pub bot_app_id: Snowflake,
    pub new_bot_token: Zeroizing<String>,
    pub now_unix_ms: u64,
}

/// Error variants surfaced by the OS Keyring abstraction (never contains secret values).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyringError {
    #[error("keyring entry not found")]
    NoEntry,
    #[error("OS keyring is unavailable: {0}")]
    Unavailable(String),
    #[error("OS keyring operation failed: {0}")]
    Backend(String),
}

/// Error variants returned by `VaultRegistry` and `vaults.json` persistence operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VaultError {
    #[error("invalid Discord snowflake '{value}': expected positive decimal u64 string")]
    InvalidSnowflake { value: String },

    #[error("invalid context_id '{value}'")]
    InvalidContextId { value: String },

    #[error("unsupported vaults.json schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion { found: u32, expected: u32 },

    #[error("duplicate guild_id '{guild_id}' already enrolled as context '{existing_context_id}'")]
    DuplicateGuild {
        guild_id: String,
        existing_context_id: String,
    },

    #[error("duplicate context_id '{context_id}' in vaults.json")]
    DuplicateContextId { context_id: String },

    #[error("invalid harvest_folder_name '{folder}' for guild_id '{guild_id}'")]
    InvalidHarvestFolder { folder: String, guild_id: String },

    #[error("invalid {field}: path must be absolute, non-empty, and contain no '.', '..', or NUL bytes")]
    InvalidDirectory { field: &'static str },

    #[error("bot token must not be empty")]
    EmptyToken,

    #[error("vault context '{context_id}' not found")]
    NotFound { context_id: String },

    #[error(
        "guild_id mismatch during token rotation for context '{context_id}': expected '{expected}', got '{actual}'"
    )]
    GuildMismatch {
        context_id: String,
        expected: String,
        actual: String,
    },

    #[error("credential missing in OS keyring for context '{context_id}' (guild '{guild_id}')")]
    CredentialMissing {
        context_id: String,
        guild_id: String,
    },

    #[error(transparent)]
    Keyring(#[from] KeyringError),

    #[error("vaults.json I/O error: {0}")]
    Io(String),

    #[error("vaults.json serialization error: {0}")]
    Serialization(String),

    #[error(
        "enrollment index write failed for context '{context_id}' (guild '{guild_id}'); keyring slot rolled back: {index_error}"
    )]
    EnrollRolledBack {
        context_id: String,
        guild_id: String,
        index_error: String,
    },

    #[error(
        "enrollment index write failed for context '{context_id}' (guild '{guild_id}') AND compensating keyring delete failed (index: {index_error}; rollback: {rollback_error})"
    )]
    EnrollRollbackFailed {
        context_id: String,
        guild_id: String,
        index_error: String,
        rollback_error: String,
    },

    #[error(
        "keyring secret deleted for context '{context_id}' (guild '{guild_id}'), but vaults.json update failed (marked_missing={marked_missing}): {index_error}"
    )]
    ForgetIndexWriteFailed {
        context_id: String,
        guild_id: String,
        marked_missing: bool,
        index_error: String,
    },

    #[error(
        "keyring secret updated for context '{context_id}' (guild '{guild_id}'), but vaults.json metadata write failed (restored_previous={restored_previous}): {index_error}"
    )]
    RotateIndexWriteFailed {
        context_id: String,
        guild_id: String,
        restored_previous: bool,
        index_error: String,
    },

    #[error("vault registry internal lock poisoned")]
    LockPoisoned,
}

/// Converts an arbitrary label into a bounded lowercase `[a-z0-9-]` slug.
pub fn slugify_segment(raw: &str, fallback: &str, max_len: usize) -> String {
    let mut slug = String::with_capacity(raw.len().min(max_len));
    let mut prev_dash = true;

    for ch in raw.chars() {
        if slug.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }

    while slug.ends_with('-') {
        slug.pop();
    }

    if slug.is_empty() {
        fallback.to_string()
    } else {
        slug
    }
}

/// Converts a Discord guild display name into a filesystem-safe lowercase slug.
pub fn slugify_guild_name(guild_name: &str) -> String {
    slugify_segment(guild_name, "server", MAX_GUILD_SLUG_LEN)
}

/// Formats the immutable `harvest_folder_name = "<guild_slug>_<guild_id>"`.
pub fn format_harvest_folder_name(guild_name: &str, guild_id: &Snowflake) -> String {
    format!("{}_{}", slugify_guild_name(guild_name), guild_id.as_str())
}

fn validate_context_id(context_id: &str) -> Result<(), VaultError> {
    let valid = !context_id.is_empty()
        && context_id.len() <= MAX_CONTEXT_ID_LEN
        && context_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(VaultError::InvalidContextId {
            value: context_id.to_string(),
        });
    }
    Ok(())
}

pub(crate) fn validate_dir_path(field: &'static str, path: &Path) -> Result<(), VaultError> {
    let raw = path.as_os_str().to_string_lossy();
    let has_dot_segment = raw
        .split(['/', '\\'])
        .any(|seg| seg == "." || seg == "..");
    if raw.trim().is_empty()
        || raw.contains('\0')
        || !path.is_absolute()
        || has_dot_segment
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(VaultError::InvalidDirectory { field });
    }
    Ok(())
}

/// Verifies `candidate` stays lexically and canonically inside `base` with zero `.` / `..`
/// components and zero symlink escapes below `base`.
pub(crate) fn is_contained_no_traversal_or_symlink(base: &Path, candidate: &Path) -> bool {
    let raw = candidate.as_os_str().to_string_lossy();
    if raw.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || !candidate.starts_with(base)
    {
        return false;
    }

    let Ok(rel) = candidate.strip_prefix(base) else {
        return false;
    };

    let mut cur = base.to_path_buf();
    let mut deepest_existing = base.exists().then(|| base.to_path_buf());
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return false;
            }
            deepest_existing = Some(cur.clone());
        } else {
            break;
        }
    }

    if let (Ok(canon_base), Some(existing)) = (fs::canonicalize(base), deepest_existing) {
        if let Ok(canon_existing) = fs::canonicalize(&existing) {
            if !canon_existing.starts_with(&canon_base) {
                return false;
            }
        }
    }

    true
}

fn validate_harvest_folder_name(folder: &str, guild_id: &Snowflake) -> Result<(), VaultError> {
    let expected_suffix = format!("_{}", guild_id.as_str());
    let has_safe_chars = folder
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let slug_part = folder.strip_suffix(&expected_suffix);
    let valid = !folder.is_empty()
        && has_safe_chars
        && !folder.contains("..")
        && matches!(slug_part, Some(slug) if !slug.is_empty());
    if !valid {
        return Err(VaultError::InvalidHarvestFolder {
            folder: folder.to_string(),
            guild_id: guild_id.to_string(),
        });
    }
    Ok(())
}

/// Validates schema version, Snowflake format, uniqueness, and path-safety invariants.
pub fn validate_index(index: &VaultIndex) -> Result<(), VaultError> {
    if index.schema_version != VAULTS_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedSchemaVersion {
            found: index.schema_version,
            expected: VAULTS_SCHEMA_VERSION,
        });
    }

    let mut seen_contexts = HashSet::with_capacity(index.vaults.len());
    let mut seen_guilds: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::with_capacity(index.vaults.len());

    for vault in &index.vaults {
        validate_context_id(&vault.context_id)?;
        // Re-validate in case a caller mutated fields in memory after deserialization.
        let _ = Snowflake::parse(vault.guild_id.as_str())?;
        let _ = Snowflake::parse(vault.bot_app_id.as_str())?;
        validate_harvest_folder_name(&vault.harvest_folder_name, &vault.guild_id)?;
        validate_dir_path("harvest_base_dir", &vault.harvest_base_dir)?;
        validate_dir_path("audit_export_dir", &vault.audit_export_dir)?;

        if !seen_contexts.insert(vault.context_id.as_str()) {
            return Err(VaultError::DuplicateContextId {
                context_id: vault.context_id.clone(),
            });
        }
        if let Some(existing) = seen_guilds.insert(vault.guild_id.as_str(), &vault.context_id) {
            return Err(VaultError::DuplicateGuild {
                guild_id: vault.guild_id.to_string(),
                existing_context_id: existing.to_string(),
            });
        }
    }

    Ok(())
}

/// Abstraction over OS Keyring storage for deterministic fault-injection testing.
pub trait KeyringStore: Send + Sync {
    /// Fail-closed availability check against the underlying OS credential store.
    fn probe(&self) -> Result<(), KeyringError>;

    /// Stores or overwrites a secret under `account`.
    fn set_secret(&self, account: &str, secret: &str) -> Result<(), KeyringError>;

    /// Retrieves a secret into a `Zeroizing<String>` buffer.
    fn get_secret(&self, account: &str) -> Result<Zeroizing<String>, KeyringError>;

    /// Removes the credential slot for `account`.
    fn delete_secret(&self, account: &str) -> Result<(), KeyringError>;
}

/// Production `keyring` v3 adapter bound to `KEYRING_SERVICE`.
#[derive(Debug, Clone)]
pub struct OsKeyringStore {
    service: String,
}

impl Default for OsKeyringStore {
    fn default() -> Self {
        Self::new(KEYRING_SERVICE)
    }
}

impl OsKeyringStore {
    /// Creates an OS Keyring adapter targeting `service`.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, account: &str) -> Result<keyring::Entry, KeyringError> {
        keyring::Entry::new(&self.service, account).map_err(map_keyring_error)
    }
}

fn map_keyring_error(err: keyring::Error) -> KeyringError {
    match err {
        keyring::Error::NoEntry => KeyringError::NoEntry,
        keyring::Error::NoStorageAccess(inner) => KeyringError::Unavailable(inner.to_string()),
        keyring::Error::PlatformFailure(inner) => KeyringError::Unavailable(inner.to_string()),
        other => KeyringError::Backend(other.to_string()),
    }
}

impl KeyringStore for OsKeyringStore {
    fn probe(&self) -> Result<(), KeyringError> {
        let entry = self.entry(KEYRING_PROBE_ACCOUNT)?;
        match entry.get_password() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(keyring::Error::NoStorageAccess(inner)) => {
                Err(KeyringError::Unavailable(inner.to_string()))
            }
            Err(keyring::Error::PlatformFailure(inner)) => {
                Err(KeyringError::Unavailable(inner.to_string()))
            }
            Err(other) => Err(KeyringError::Unavailable(other.to_string())),
        }
    }

    fn set_secret(&self, account: &str, secret: &str) -> Result<(), KeyringError> {
        let entry = self.entry(account)?;
        entry.set_password(secret).map_err(map_keyring_error)
    }

    fn get_secret(&self, account: &str) -> Result<Zeroizing<String>, KeyringError> {
        let entry = self.entry(account)?;
        entry
            .get_password()
            .map(Zeroizing::new)
            .map_err(map_keyring_error)
    }

    fn delete_secret(&self, account: &str) -> Result<(), KeyringError> {
        let entry = self.entry(account)?;
        entry.delete_credential().map_err(map_keyring_error)
    }
}

/// Persistence trait for `vaults.json` enabling deterministic dual-write fault injection.
pub trait IndexStore: Send + Sync {
    /// Loads and validates the current index without writing to disk.
    fn load(&self) -> Result<VaultIndex, VaultError>;

    /// Validates and atomically persists `index`.
    fn save(&self, index: &VaultIndex) -> Result<(), VaultError>;
}

/// Atomic filesystem store writing `<config_dir>/vaults.json` via temp-file + `fsync` + rename.
#[derive(Debug, Clone)]
pub struct FileIndexStore {
    config_dir: PathBuf,
}

impl FileIndexStore {
    pub fn new(config_dir: PathBuf) -> Self {
        Self { config_dir }
    }

    pub fn index_path(&self) -> PathBuf {
        self.config_dir.join(VAULTS_FILENAME)
    }
}

impl IndexStore for FileIndexStore {
    fn load(&self) -> Result<VaultIndex, VaultError> {
        let path = self.index_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(VaultIndex::default());
            }
            Err(err) => return Err(VaultError::Io(err.to_string())),
        };

        let index: VaultIndex = serde_json::from_slice(&bytes)
            .map_err(|err| VaultError::Serialization(err.to_string()))?;
        validate_index(&index)?;
        Ok(index)
    }

    fn save(&self, index: &VaultIndex) -> Result<(), VaultError> {
        write_index_atomic(&self.config_dir, index)
    }
}

/// Atomically writes `payload` to `target_path` inside `parent_dir` via temp-file +
/// `0o600` permissions (Unix) + `sync_all` + `rename` + `sync_parent_dir`.
pub(crate) fn write_file_atomic(
    parent_dir: &Path,
    target_path: &Path,
    tmp_prefix: &str,
    payload: &[u8],
) -> io::Result<()> {
    fs::create_dir_all(parent_dir)?;
    let tmp_path = parent_dir.join(format!("{tmp_prefix}.tmp.{}", Uuid::new_v4()));

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, target_path)?;
        sync_parent_dir(parent_dir);
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Atomically writes `index` to `<config_dir>/vaults.json` via temp-file + `sync_all` + rename.
pub fn write_index_atomic(config_dir: &Path, index: &VaultIndex) -> Result<(), VaultError> {
    validate_index(index)?;

    let mut payload = serde_json::to_vec_pretty(index)
        .map_err(|err| VaultError::Serialization(err.to_string()))?;
    payload.push(b'\n');

    let target_path = config_dir.join(VAULTS_FILENAME);
    write_file_atomic(config_dir, &target_path, VAULTS_FILENAME, &payload)
        .map_err(|err| VaultError::Io(err.to_string()))
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(dir_handle) = File::open(dir) {
        let _ = dir_handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

/// Multi-server vault registry enforcing compensated dual-write ordering against OS Keyring.
pub struct VaultRegistry<K: KeyringStore, I: IndexStore = FileIndexStore> {
    keyring: K,
    index_store: I,
    io_lock: Mutex<()>,
}

impl<K: KeyringStore> VaultRegistry<K, FileIndexStore> {
    /// Creates a registry backed by atomic `<config_dir>/vaults.json` and `keyring`.
    pub fn new(config_dir: PathBuf, keyring: K) -> Self {
        Self {
            keyring,
            index_store: FileIndexStore::new(config_dir),
            io_lock: Mutex::new(()),
        }
    }

    /// Returns the path to `vaults.json`.
    pub fn index_path(&self) -> PathBuf {
        self.index_store.index_path()
    }
}

impl<K: KeyringStore, I: IndexStore> VaultRegistry<K, I> {
    /// Creates a registry with explicit store implementations (used by tests/fault injection).
    pub fn with_stores(keyring: K, index_store: I) -> Self {
        Self {
            keyring,
            index_store,
            io_lock: Mutex::new(()),
        }
    }

    /// Fail-closed check verifying the OS Keyring is accessible.
    pub fn probe_keyring(&self) -> Result<(), VaultError> {
        self.keyring.probe().map_err(VaultError::from)
    }

    /// Lists all enrolled server vaults without touching the OS Keyring or writing to disk.
    pub fn list_vaults(&self) -> Result<Vec<ServerVault>, VaultError> {
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        Ok(self.index_store.load()?.vaults)
    }

    /// Looks up a single enrolled vault by `context_id`.
    pub fn get_vault(&self, context_id: &str) -> Result<ServerVault, VaultError> {
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let index = self.index_store.load()?;
        index
            .vaults
            .into_iter()
            .find(|v| v.context_id == context_id)
            .ok_or_else(|| VaultError::NotFound {
                context_id: context_id.to_string(),
            })
    }

    /// Looks up an enrolled vault by its unique `guild_id`.
    pub fn find_by_guild_id(
        &self,
        guild_id: &Snowflake,
    ) -> Result<Option<ServerVault>, VaultError> {
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let index = self.index_store.load()?;
        Ok(index.vaults.into_iter().find(|v| &v.guild_id == guild_id))
    }

    /// Enrolls a new server vault using **Keyring-first** dual-write ordering with rollback.
    ///
    /// On duplicate `guild_id`, fails closed before touching Keyring or disk.
    /// On `vaults.json` write failure, performs a compensating Keyring delete so zero orphan
    /// secrets remain.
    pub fn enroll_vault(&self, req: EnrollVaultRequest) -> Result<ServerVault, VaultError> {
        if req.bot_token.is_empty() {
            return Err(VaultError::EmptyToken);
        }
        validate_dir_path("harvest_base_dir", &req.harvest_base_dir)?;
        validate_dir_path("audit_export_dir", &req.audit_export_dir)?;

        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let mut index = self.index_store.load()?;
        if let Some(existing) = index.vaults.iter().find(|v| v.guild_id == req.guild_id) {
            return Err(VaultError::DuplicateGuild {
                guild_id: req.guild_id.to_string(),
                existing_context_id: existing.context_id.clone(),
            });
        }

        let context_id = match req.context_id {
            Some(id) => {
                validate_context_id(&id)?;
                id
            }
            None => Uuid::new_v4().to_string(),
        };

        let harvest_folder_name = format_harvest_folder_name(&req.guild_name, &req.guild_id);
        let vault = ServerVault {
            context_id: context_id.clone(),
            guild_id: req.guild_id.clone(),
            guild_name: req.guild_name,
            bot_app_id: req.bot_app_id,
            harvest_folder_name,
            harvest_base_dir: req.harvest_base_dir,
            audit_export_dir: req.audit_export_dir,
            credential_status: CredentialStatus::Present,
            enrolled_at_unix_ms: req.now_unix_ms,
            token_rotated_at_unix_ms: req.now_unix_ms,
        };

        index.vaults.push(vault.clone());
        validate_index(&index)?;

        let account = keyring_account(&context_id);
        // Step 1: Keyring FIRST.
        self.keyring.set_secret(&account, req.bot_token.as_str())?;

        // Step 2: Atomic vaults.json SECOND; rollback Keyring on failure.
        if let Err(index_err) = self.index_store.save(&index) {
            let index_error = index_err.to_string();
            return match self.keyring.delete_secret(&account) {
                Ok(()) | Err(KeyringError::NoEntry) => Err(VaultError::EnrollRolledBack {
                    context_id,
                    guild_id: req.guild_id.to_string(),
                    index_error,
                }),
                Err(rollback_err) => Err(VaultError::EnrollRollbackFailed {
                    context_id,
                    guild_id: req.guild_id.to_string(),
                    index_error,
                    rollback_error: rollback_err.to_string(),
                }),
            };
        }

        Ok(vault)
    }

    /// Forgets a server vault using **Keyring-first** ordering while preserving disk archives.
    ///
    /// If removing the entry from `vaults.json` fails after the Keyring slot is deleted,
    /// performs a best-effort update marking `credential_status = CredentialMissing` and returns
    /// `VaultError::ForgetIndexWriteFailed` (zero secrets remain in the Keyring).
    pub fn forget_vault(&self, context_id: &str) -> Result<ServerVault, VaultError> {
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let index = self.index_store.load()?;
        let pos = index
            .vaults
            .iter()
            .position(|v| v.context_id == context_id)
            .ok_or_else(|| VaultError::NotFound {
                context_id: context_id.to_string(),
            })?;

        let target_vault = index.vaults[pos].clone();
        let account = keyring_account(context_id);

        // Step 1: Keyring delete FIRST. Abort before touching vaults.json on backend error.
        match self.keyring.delete_secret(&account) {
            Ok(()) | Err(KeyringError::NoEntry) => {}
            Err(err) => return Err(VaultError::Keyring(err)),
        }

        // Step 2: Remove entry from vaults.json SECOND; never delete harvested disk files.
        let mut without_vault = index.clone();
        without_vault.vaults.remove(pos);

        if let Err(err) = self.index_store.save(&without_vault) {
            let mut marked_index = index;
            marked_index.vaults[pos].credential_status = CredentialStatus::CredentialMissing;
            let marked_missing = self.index_store.save(&marked_index).is_ok();
            return Err(VaultError::ForgetIndexWriteFailed {
                context_id: target_vault.context_id,
                guild_id: target_vault.guild_id.to_string(),
                marked_missing,
                index_error: err.to_string(),
            });
        }

        Ok(target_vault)
    }

    /// Performs `guild_id`-verified in-place token rotation for an existing vault.
    ///
    /// Preserves `context_id`, `guild_id`, `harvest_folder_name`, `harvest_base_dir`, and
    /// `audit_export_dir`. Rejects mismatched `guild_id` before touching Keyring or disk.
    pub fn rotate_token(&self, req: RotateTokenRequest) -> Result<ServerVault, VaultError> {
        if req.new_bot_token.is_empty() {
            return Err(VaultError::EmptyToken);
        }

        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let mut index = self.index_store.load()?;
        let vault = index
            .vaults
            .iter_mut()
            .find(|v| v.context_id == req.context_id)
            .ok_or_else(|| VaultError::NotFound {
                context_id: req.context_id.clone(),
            })?;

        if vault.guild_id != req.expected_guild_id {
            return Err(VaultError::GuildMismatch {
                context_id: req.context_id,
                expected: vault.guild_id.to_string(),
                actual: req.expected_guild_id.to_string(),
            });
        }

        let account = keyring_account(&vault.context_id);
        // Snapshot the prior secret so we can restore it if vaults.json persistence fails.
        let previous_secret = match self.keyring.get_secret(&account) {
            Ok(secret) => Some(secret),
            Err(KeyringError::NoEntry) => None,
            Err(err) => return Err(VaultError::Keyring(err)),
        };

        // Step 1: Update Keyring slot in place.
        self.keyring
            .set_secret(&account, req.new_bot_token.as_str())?;

        // Step 2: Update non-secret rotation metadata without changing locked folder identity.
        vault.bot_app_id = req.bot_app_id;
        vault.credential_status = CredentialStatus::Present;
        vault.token_rotated_at_unix_ms = req.now_unix_ms;
        let updated = vault.clone();

        if let Err(err) = self.index_store.save(&index) {
            let restored_previous = match previous_secret {
                Some(prev) => self.keyring.set_secret(&account, prev.as_str()).is_ok(),
                None => match self.keyring.delete_secret(&account) {
                    Ok(()) | Err(KeyringError::NoEntry) => true,
                    Err(_) => false,
                },
            };
            return Err(VaultError::RotateIndexWriteFailed {
                context_id: updated.context_id,
                guild_id: updated.guild_id.to_string(),
                restored_previous,
                index_error: err.to_string(),
            });
        }

        Ok(updated)
    }

    /// Updates mutable archive/export parent directories for an enrolled vault while keeping
    /// `context_id`, `guild_id`, and `harvest_folder_name` strictly immutable.
    pub fn update_folders(
        &self,
        context_id: &str,
        harvest_base_dir: PathBuf,
        audit_export_dir: PathBuf,
    ) -> Result<ServerVault, VaultError> {
        validate_dir_path("harvest_base_dir", &harvest_base_dir)?;
        validate_dir_path("audit_export_dir", &audit_export_dir)?;

        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let mut index = self.index_store.load()?;
        let vault = index
            .vaults
            .iter_mut()
            .find(|v| v.context_id == context_id)
            .ok_or_else(|| VaultError::NotFound {
                context_id: context_id.to_string(),
            })?;

        vault.harvest_base_dir = harvest_base_dir;
        vault.audit_export_dir = audit_export_dir;
        let updated = vault.clone();
        self.index_store.save(&index)?;
        Ok(updated)
    }

    /// Reads the secret for an enrolled vault into a `Zeroizing<String>` buffer.
    pub fn read_secret_for_vault(
        &self,
        context_id: &str,
    ) -> Result<(ServerVault, Zeroizing<String>), VaultError> {
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let index = self.index_store.load()?;
        let vault = index
            .vaults
            .into_iter()
            .find(|v| v.context_id == context_id)
            .ok_or_else(|| VaultError::NotFound {
                context_id: context_id.to_string(),
            })?;
        let account = keyring_account(&vault.context_id);
        match self.keyring.get_secret(&account) {
            Ok(secret) => Ok((vault, secret)),
            Err(KeyringError::NoEntry) => Err(VaultError::CredentialMissing {
                context_id: vault.context_id,
                guild_id: vault.guild_id.to_string(),
            }),
            Err(err) => Err(VaultError::Keyring(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    const GUILD_A: &str = "18446744073709551615"; // u64::MAX verifies precision
    const GUILD_B: &str = "987654321098765432";
    const APP_A: &str = "111222333444555666";
    const APP_B: &str = "222333444555666777";
    const CANARY_TOKEN: &str = "CANARY_SECRET_MTExMjIy.ABCDEF.xyz987654321";

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let path = std::env::temp_dir().join(format!(
                "discord-admin-suite-test-{label}-{}",
                Uuid::new_v4()
            ));
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Clone, Default)]
    struct MockState {
        secrets: HashMap<String, String>,
        events: Vec<String>,
        probe_error: Option<KeyringError>,
        set_error: Option<KeyringError>,
        set_calls: usize,
        fail_set_on_call: Option<usize>,
        delete_error: Option<KeyringError>,
        fail_save_count: usize,
        always_fail_save: bool,
    }

    #[derive(Clone)]
    struct MockKeyring {
        state: Arc<Mutex<MockState>>,
    }

    impl MockKeyring {
        fn new(state: Arc<Mutex<MockState>>) -> Self {
            Self { state }
        }
    }

    impl KeyringStore for MockKeyring {
        fn probe(&self) -> Result<(), KeyringError> {
            let mut st = self
                .state
                .lock()
                .map_err(|e| KeyringError::Backend(e.to_string()))?;
            st.events.push("keyring:probe".to_string());
            if let Some(err) = st.probe_error.clone() {
                return Err(err);
            }
            Ok(())
        }

        fn set_secret(&self, account: &str, secret: &str) -> Result<(), KeyringError> {
            let mut st = self
                .state
                .lock()
                .map_err(|e| KeyringError::Backend(e.to_string()))?;
            st.set_calls += 1;
            st.events.push(format!("keyring:set:{account}"));
            if st.fail_set_on_call == Some(st.set_calls) {
                return Err(KeyringError::Backend(
                    "simulated rollback failure".to_string(),
                ));
            }
            if let Some(err) = st.set_error.clone() {
                return Err(err);
            }
            st.secrets.insert(account.to_string(), secret.to_string());
            Ok(())
        }

        fn get_secret(&self, account: &str) -> Result<Zeroizing<String>, KeyringError> {
            let mut st = self
                .state
                .lock()
                .map_err(|e| KeyringError::Backend(e.to_string()))?;
            st.events.push(format!("keyring:get:{account}"));
            st.secrets
                .get(account)
                .cloned()
                .map(Zeroizing::new)
                .ok_or(KeyringError::NoEntry)
        }

        fn delete_secret(&self, account: &str) -> Result<(), KeyringError> {
            let mut st = self
                .state
                .lock()
                .map_err(|e| KeyringError::Backend(e.to_string()))?;
            st.events.push(format!("keyring:delete:{account}"));
            if let Some(err) = st.delete_error.clone() {
                return Err(err);
            }
            if st.secrets.remove(account).is_some() {
                Ok(())
            } else {
                Err(KeyringError::NoEntry)
            }
        }
    }

    #[derive(Clone)]
    struct FaultInjectingIndexStore {
        inner: FileIndexStore,
        state: Arc<Mutex<MockState>>,
    }

    impl FaultInjectingIndexStore {
        fn new(config_dir: PathBuf, state: Arc<Mutex<MockState>>) -> Self {
            Self {
                inner: FileIndexStore::new(config_dir),
                state,
            }
        }
    }

    impl IndexStore for FaultInjectingIndexStore {
        fn load(&self) -> Result<VaultIndex, VaultError> {
            self.inner.load()
        }

        fn save(&self, index: &VaultIndex) -> Result<(), VaultError> {
            let should_fail = {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|e| VaultError::Io(e.to_string()))?;
                st.events.push("index:save".to_string());
                if st.always_fail_save {
                    true
                } else if st.fail_save_count > 0 {
                    st.fail_save_count -= 1;
                    true
                } else {
                    false
                }
            };
            if should_fail {
                return Err(VaultError::Io("injected disk write failure".to_string()));
            }
            self.inner.save(index)
        }
    }

    fn sample_enroll(
        context_id: &str,
        guild_id: &str,
        guild_name: &str,
        base_dir: &Path,
        token: &str,
    ) -> Result<EnrollVaultRequest, VaultError> {
        Ok(EnrollVaultRequest {
            context_id: Some(context_id.to_string()),
            guild_id: Snowflake::parse(guild_id)?,
            guild_name: guild_name.to_string(),
            bot_app_id: Snowflake::parse(APP_A)?,
            harvest_base_dir: base_dir.join("media"),
            audit_export_dir: base_dir.join("audits"),
            bot_token: Zeroizing::new(token.to_string()),
            now_unix_ms: 1_700_000_000_000,
        })
    }

    #[test]
    fn keyring_service_and_account_constants_match_contract() {
        assert_eq!(KEYRING_SERVICE, "discord-admin-suite");
        assert_eq!(keyring_account("ctx-123"), "vault:ctx-123");
    }

    #[test]
    fn snowflake_preserves_u64_precision_and_rejects_numbers(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let max = Snowflake::parse(GUILD_A)?;
        assert_eq!(max.as_u64()?, u64::MAX);
        assert_eq!(max.as_str(), "18446744073709551615");
        assert_eq!(max.last4(), "1615");

        let json = serde_json::to_string(&max)?;
        assert_eq!(json, "\"18446744073709551615\"");

        let numeric_err = serde_json::from_str::<Snowflake>("123456789012345678");
        assert!(numeric_err.is_err());
        assert!(Snowflake::parse("0").is_err());
        assert!(Snowflake::parse("01234").is_err());
        assert!(Snowflake::parse("18446744073709551616").is_err());
        assert!(Snowflake::parse("abc").is_err());
        assert!(Snowflake::parse("").is_err());
        Ok(())
    }

    #[test]
    fn slugify_and_harvest_folder_sanitize_untrusted_names() -> Result<(), VaultError> {
        let guild = Snowflake::parse(GUILD_B)?;
        assert_eq!(
            format_harvest_folder_name("The Buddy Squad!!", &guild),
            "the-buddy-squad_987654321098765432"
        );
        assert_eq!(
            format_harvest_folder_name("🎉🚀!!!", &guild),
            "server_987654321098765432"
        );
        assert_eq!(
            format_harvest_folder_name("../../etc/passwd", &guild),
            "etc-passwd_987654321098765432"
        );
        let long_name = "a".repeat(120);
        let slug = slugify_guild_name(&long_name);
        assert_eq!(slug.len(), MAX_GUILD_SLUG_LEN);
        Ok(())
    }

    #[test]
    fn cold_start_list_performs_zero_keyring_or_disk_writes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("cold-start")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry =
            VaultRegistry::new(tmp.path().to_path_buf(), MockKeyring::new(state.clone()));

        let vaults = registry.list_vaults()?;
        assert!(vaults.is_empty());
        assert!(!registry.index_path().exists());

        let st = state.lock().map_err(|e| e.to_string())?;
        assert!(st.events.is_empty());
        Ok(())
    }

    #[test]
    fn probe_keyring_fails_closed_when_unavailable() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("probe")?;
        let state = Arc::new(Mutex::new(MockState {
            probe_error: Some(KeyringError::Unavailable("dbus offline".to_string())),
            ..MockState::default()
        }));
        let registry = VaultRegistry::new(tmp.path().to_path_buf(), MockKeyring::new(state));

        let err = registry.probe_keyring();
        assert_eq!(
            err,
            Err(VaultError::Keyring(KeyringError::Unavailable(
                "dbus offline".to_string()
            )))
        );
        Ok(())
    }

    #[test]
    fn enroll_is_keyring_first_and_never_writes_secrets_to_vaults_json(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("enroll-canary")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        let enrolled = registry.enroll_vault(sample_enroll(
            "ctx-alpha",
            GUILD_A,
            "Alpha Gaming",
            tmp.path(),
            CANARY_TOKEN,
        )?)?;

        assert_eq!(enrolled.guild_id.as_str(), GUILD_A);
        assert_eq!(
            enrolled.harvest_folder_name,
            format!("alpha-gaming_{GUILD_A}")
        );
        assert_eq!(enrolled.credential_status, CredentialStatus::Present);

        // Verify strict Keyring-first ordering.
        let st = state.lock().map_err(|e| e.to_string())?;
        assert_eq!(
            st.events,
            vec![
                "keyring:set:vault:ctx-alpha".to_string(),
                "index:save".to_string()
            ]
        );
        assert_eq!(
            st.secrets.get("vault:ctx-alpha").map(String::as_str),
            Some(CANARY_TOKEN)
        );
        drop(st);

        // Verify canary secret never lands in vaults.json and schema uses snake_case strings.
        let raw_json = fs::read_to_string(tmp.path().join(VAULTS_FILENAME))?;
        assert!(!raw_json.contains(CANARY_TOKEN));
        assert!(raw_json.contains("\"schema_version\": 1"));
        assert!(raw_json.contains(&format!("\"guild_id\": \"{GUILD_A}\"")));
        Ok(())
    }

    #[test]
    fn enroll_rolls_back_keyring_when_index_write_fails() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = TempDir::new("enroll-rollback")?;
        let state = Arc::new(Mutex::new(MockState {
            always_fail_save: true,
            ..MockState::default()
        }));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        let err = registry.enroll_vault(sample_enroll(
            "ctx-rollback",
            GUILD_A,
            "Rollback Guild",
            tmp.path(),
            CANARY_TOKEN,
        )?);
        assert!(matches!(err, Err(VaultError::EnrollRolledBack { .. })));

        let st = state.lock().map_err(|e| e.to_string())?;
        assert!(st.secrets.is_empty(), "orphan secret must be rolled back");
        assert_eq!(
            st.events,
            vec![
                "keyring:set:vault:ctx-rollback".to_string(),
                "index:save".to_string(),
                "keyring:delete:vault:ctx-rollback".to_string(),
            ]
        );
        Ok(())
    }

    #[test]
    fn duplicate_guild_enrollment_is_rejected_before_any_writes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("dup-guild")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        registry.enroll_vault(sample_enroll(
            "ctx-first",
            GUILD_A,
            "Guild One",
            tmp.path(),
            CANARY_TOKEN,
        )?)?;
        {
            let mut st = state.lock().map_err(|e| e.to_string())?;
            st.events.clear();
        }

        let err = registry.enroll_vault(sample_enroll(
            "ctx-second",
            GUILD_A,
            "Guild One Again",
            tmp.path(),
            "SECOND_TOKEN",
        )?);
        assert_eq!(
            err,
            Err(VaultError::DuplicateGuild {
                guild_id: GUILD_A.to_string(),
                existing_context_id: "ctx-first".to_string(),
            })
        );

        let st = state.lock().map_err(|e| e.to_string())?;
        assert!(st.events.is_empty());
        assert_eq!(st.secrets.len(), 1);
        Ok(())
    }

    #[test]
    fn forget_is_keyring_first_and_preserves_harvested_disk_archives(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("forget-preserve")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        let vault = registry.enroll_vault(sample_enroll(
            "ctx-forget",
            GUILD_B,
            "Archive Keep",
            tmp.path(),
            CANARY_TOKEN,
        )?)?;

        let archive_file = vault
            .harvest_base_dir
            .join(&vault.harvest_folder_name)
            .join("general_123")
            .join("photo.png");
        if let Some(parent) = archive_file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&archive_file, b"precious-media")?;

        {
            let mut st = state.lock().map_err(|e| e.to_string())?;
            st.events.clear();
        }

        let removed = registry.forget_vault("ctx-forget")?;
        assert_eq!(removed.context_id, "ctx-forget");
        assert!(registry.list_vaults()?.is_empty());
        assert!(archive_file.exists(), "forget must preserve disk archives");

        let st = state.lock().map_err(|e| e.to_string())?;
        assert!(st.secrets.is_empty());
        assert_eq!(
            st.events,
            vec![
                "keyring:delete:vault:ctx-forget".to_string(),
                "index:save".to_string()
            ]
        );
        Ok(())
    }

    #[test]
    fn forget_fault_injection_stops_on_keyring_error_and_marks_missing_on_index_error(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("forget-faults")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        registry.enroll_vault(sample_enroll(
            "ctx-fault",
            GUILD_B,
            "Fault Test",
            tmp.path(),
            CANARY_TOKEN,
        )?)?;

        // Case 1: Keyring delete fails -> vaults.json must NOT be touched.
        {
            let mut st = state.lock().map_err(|e| e.to_string())?;
            st.delete_error = Some(KeyringError::Backend("locked".to_string()));
        }
        let err1 = registry.forget_vault("ctx-fault");
        assert!(matches!(err1, Err(VaultError::Keyring(_))));
        assert_eq!(registry.list_vaults()?.len(), 1);

        // Case 2: Keyring delete succeeds, first index save fails -> second save marks CredentialMissing.
        {
            let mut st = state.lock().map_err(|e| e.to_string())?;
            st.delete_error = None;
            st.fail_save_count = 1;
        }
        let err2 = registry.forget_vault("ctx-fault");
        assert_eq!(
            err2,
            Err(VaultError::ForgetIndexWriteFailed {
                context_id: "ctx-fault".to_string(),
                guild_id: GUILD_B.to_string(),
                marked_missing: true,
                index_error: "vaults.json I/O error: injected disk write failure".to_string(),
            })
        );

        let vaults = registry.list_vaults()?;
        assert_eq!(vaults.len(), 1);
        assert_eq!(
            vaults[0].credential_status,
            CredentialStatus::CredentialMissing
        );

        let st = state.lock().map_err(|e| e.to_string())?;
        assert!(
            st.secrets.is_empty(),
            "0 secrets must remain after Keyring-first forget"
        );
        Ok(())
    }

    #[test]
    fn rotate_token_verifies_guild_id_and_preserves_locked_folders(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("rotate")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        let original = registry.enroll_vault(sample_enroll(
            "ctx-rotate",
            GUILD_A,
            "Original Name",
            tmp.path(),
            CANARY_TOKEN,
        )?)?;

        // Mismatched guild_id must fail closed before writing Keyring or disk.
        let mismatch = registry.rotate_token(RotateTokenRequest {
            context_id: "ctx-rotate".to_string(),
            expected_guild_id: Snowflake::parse(GUILD_B)?,
            bot_app_id: Snowflake::parse(APP_B)?,
            new_bot_token: Zeroizing::new("WRONG_GUILD_TOKEN".to_string()),
            now_unix_ms: 1_700_000_009_999,
        });
        assert!(matches!(mismatch, Err(VaultError::GuildMismatch { .. })));
        let (_, current_secret) = registry.read_secret_for_vault("ctx-rotate")?;
        assert_eq!(current_secret.as_str(), CANARY_TOKEN);

        // Matching guild_id updates secret and metadata while preserving locked folder identity.
        let rotated = registry.rotate_token(RotateTokenRequest {
            context_id: "ctx-rotate".to_string(),
            expected_guild_id: Snowflake::parse(GUILD_A)?,
            bot_app_id: Snowflake::parse(APP_B)?,
            new_bot_token: Zeroizing::new("NEW_ROTATED_TOKEN".to_string()),
            now_unix_ms: 1_700_000_010_000,
        })?;
        assert_eq!(rotated.context_id, original.context_id);
        assert_eq!(rotated.guild_id, original.guild_id);
        assert_eq!(rotated.harvest_folder_name, original.harvest_folder_name);
        assert_eq!(rotated.harvest_base_dir, original.harvest_base_dir);
        assert_eq!(rotated.audit_export_dir, original.audit_export_dir);
        assert_eq!(rotated.bot_app_id.as_str(), APP_B);
        assert_eq!(rotated.token_rotated_at_unix_ms, 1_700_000_010_000);
        let (_, next_secret) = registry.read_secret_for_vault("ctx-rotate")?;
        assert_eq!(next_secret.as_str(), "NEW_ROTATED_TOKEN");
        Ok(())
    }

    #[test]
    fn validate_index_rejects_bad_schema_and_unsafe_folder_names(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let bad_schema = VaultIndex {
            schema_version: 99,
            vaults: Vec::new(),
        };
        assert!(matches!(
            validate_index(&bad_schema),
            Err(VaultError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            })
        ));

        let unsafe_folder = VaultIndex {
            schema_version: VAULTS_SCHEMA_VERSION,
            vaults: vec![ServerVault {
                context_id: "ctx-bad".to_string(),
                guild_id: Snowflake::parse(GUILD_B)?,
                guild_name: "Bad".to_string(),
                bot_app_id: Snowflake::parse(APP_A)?,
                harvest_folder_name: format!("../escape_{GUILD_B}"),
                harvest_base_dir: std::env::temp_dir().join("media"),
                audit_export_dir: std::env::temp_dir().join("audits"),
                credential_status: CredentialStatus::Present,
                enrolled_at_unix_ms: 1,
                token_rotated_at_unix_ms: 1,
            }],
        };
        assert!(matches!(
            validate_index(&unsafe_folder),
            Err(VaultError::InvalidHarvestFolder { .. })
        ));
        Ok(())
    }

    #[test]
    fn read_secret_maps_no_entry_to_credential_missing() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("missing-cred")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        registry.enroll_vault(sample_enroll(
            "ctx-gone",
            GUILD_A,
            "Gone Cred",
            tmp.path(),
            CANARY_TOKEN,
        )?)?;
        {
            let mut st = state.lock().map_err(|e| e.to_string())?;
            st.secrets.clear();
        }

        assert_eq!(
            registry.read_secret_for_vault("ctx-gone"),
            Err(VaultError::CredentialMissing {
                context_id: "ctx-gone".to_string(),
                guild_id: GUILD_A.to_string(),
            })
        );
        Ok(())
    }

    #[test]
    fn rotate_token_restores_previous_keyring_secret_on_index_save_failure(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("rotate-rollback")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        );

        registry.enroll_vault(sample_enroll(
            "ctx-rot",
            GUILD_A,
            "Rotate Rollback",
            tmp.path(),
            CANARY_TOKEN,
        )?)?;

        {
            let mut st = state.lock().map_err(|e| e.to_string())?;
            st.fail_save_count = 1;
        }

        let err = registry.rotate_token(RotateTokenRequest {
            context_id: "ctx-rot".to_string(),
            expected_guild_id: Snowflake::parse(GUILD_A)?,
            bot_app_id: Snowflake::parse(APP_B)?,
            new_bot_token: Zeroizing::new("NEW_TOKEN.BBBBBB.cccccc999999".to_string()),
            now_unix_ms: 1_700_000_009_000,
        });
        assert!(matches!(
            err,
            Err(VaultError::RotateIndexWriteFailed {
                restored_previous: true,
                ..
            })
        ));

        // Both vaults.json bot_app_id and Keyring secret must match the original APP_A / CANARY_TOKEN.
        let (vault, secret) = registry.read_secret_for_vault("ctx-rot")?;
        assert_eq!(vault.bot_app_id.as_str(), APP_A);
        assert_eq!(secret.as_str(), CANARY_TOKEN);

        // Double-fault: index save fails AND compensating keyring restore fails -> restored_previous=false.
        {
            let mut st = state.lock().map_err(|e| e.to_string())?;
            st.fail_save_count = 1;
            // Next set_secret is the rotation write (set_calls + 1); rollback is set_calls + 2.
            st.fail_set_on_call = Some(st.set_calls + 2);
        }
        let double_fault = registry.rotate_token(RotateTokenRequest {
            context_id: "ctx-rot".to_string(),
            expected_guild_id: Snowflake::parse(GUILD_A)?,
            bot_app_id: Snowflake::parse(APP_B)?,
            new_bot_token: Zeroizing::new("NEW_TOKEN_2.BBBBBB.cccccc999999".to_string()),
            now_unix_ms: 1_700_000_010_000,
        });
        assert!(matches!(
            double_fault,
            Err(VaultError::RotateIndexWriteFailed {
                restored_previous: false,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn validate_dir_path_rejects_relative_and_parent_traversal_paths(
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert!(matches!(
            validate_dir_path("harvest_base_dir", Path::new("relative/media")),
            Err(VaultError::InvalidDirectory {
                field: "harvest_base_dir"
            })
        ));
        let traversal = std::env::temp_dir().join("safe").join("..").join("escape");
        assert!(matches!(
            validate_dir_path("audit_export_dir", &traversal),
            Err(VaultError::InvalidDirectory {
                field: "audit_export_dir"
            })
        ));
        assert!(validate_dir_path("harvest_base_dir", &std::env::temp_dir().join("ok")).is_ok());
        Ok(())
    }

    #[test]
    fn concurrent_enroll_for_same_guild_leaves_zero_orphan_keyring_secrets(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new("concurrent-enroll")?;
        let state = Arc::new(Mutex::new(MockState::default()));
        let registry = Arc::new(VaultRegistry::with_stores(
            MockKeyring::new(state.clone()),
            FaultInjectingIndexStore::new(tmp.path().to_path_buf(), state.clone()),
        ));

        let mut handles = Vec::new();
        for i in 0..4 {
            let reg = Arc::clone(&registry);
            let dir = tmp.path().to_path_buf();
            handles.push(std::thread::spawn(move || {
                reg.enroll_vault(EnrollVaultRequest {
                    context_id: None,
                    guild_id: Snowflake::parse(GUILD_A).ok()?,
                    guild_name: format!("Race {i}"),
                    bot_app_id: Snowflake::parse(APP_A).ok()?,
                    harvest_base_dir: dir.join("media"),
                    audit_export_dir: dir.join("audit"),
                    bot_token: Zeroizing::new(format!("TOKEN_{i}.BBBBBB.cccccc999999")),
                    now_unix_ms: 1_700_000_000_000 + i,
                })
                .ok()
            }));
        }

        let mut successes = 0usize;
        for h in handles {
            if h.join().map_err(|_| "thread panicked")?.is_some() {
                successes += 1;
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(registry.list_vaults()?.len(), 1);
        let st = state.lock().map_err(|e| e.to_string())?;
        assert_eq!(st.secrets.len(), 1);
        Ok(())
    }
}
