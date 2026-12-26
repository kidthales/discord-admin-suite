//! Enrollment-locked, bounded streaming Discord CDN attachment harvester.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - Zero `.unwrap()` / `.expect()` panics (`[lints.clippy]` enforced).
//! - Every harvest requires a valid `&ContextLease` matching `(expected_epoch, vault.guild_id)`.
//! - Destination paths are strictly jailed to:
//!   `<per_vault_base>/<locked_guild_slug_id>/<channel_slug_id>/<YYYY-MM>/<YYYYMMDD_HHMMSS>_<author_slug>_<att_id>_<filename>`
//! - Downloads stream in bounded chunks into a same-directory `.part` file, enforcing per-file
//!   and per-run byte caps, exact byte-size verification against `attachment.size`, `sync_all`,
//!   and atomic `rename`.
//! - Idempotent `manifest.json` persists at `<guild_root>/manifest.json` via atomic
//!   temp-file + `sync_all` + `rename`, refusing foreign `guild_id` manifests.

use crate::discord_core::lease::{ContextLease, FirewallViolation};
use crate::discord_core::snowflake::{
    snowflake_to_timestamp_ms, DiscordAttachment, DiscordMessage, SnowflakeError,
};
use crate::discord_core::vault_registry::{
    is_contained_no_traversal_or_symlink, validate_dir_path, write_file_atomic, ServerVault,
    Snowflake, VaultError,
};
pub use crate::discord_core::vault_registry::slugify_segment;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use uuid::Uuid;

/// Current on-disk schema version for per-guild `manifest.json`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Filename inside each locked guild archive directory holding harvest records.
pub const MANIFEST_FILENAME: &str = "manifest.json";

/// Default maximum size of a single streamed attachment (500 MiB).
pub const DEFAULT_MAX_ATTACHMENT_BYTES: u64 = 500 * 1024 * 1024;

/// Default maximum total bytes written across a single harvest call (10 GiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Default streaming read buffer size (64 KiB).
pub const DEFAULT_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Default allowed HTTPS Discord CDN hostnames.
pub const DEFAULT_ALLOWED_CDN_HOSTS: &[&str] = &["cdn.discordapp.com", "media.discordapp.net"];

const MAX_CHANNEL_SLUG_LEN: usize = 48;
const MAX_AUTHOR_SLUG_LEN: usize = 32;
const MAX_FILENAME_LEN: usize = 120;

/// Configuration bounds and host allowlist for the media harvester.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarvesterConfig {
    pub max_attachment_bytes: u64,
    pub max_total_bytes: u64,
    pub stream_chunk_bytes: usize,
    pub allowed_cdn_hosts: Vec<String>,
    pub skip_existing: bool,
}

impl Default for HarvesterConfig {
    fn default() -> Self {
        Self {
            max_attachment_bytes: DEFAULT_MAX_ATTACHMENT_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            stream_chunk_bytes: DEFAULT_STREAM_CHUNK_BYTES,
            allowed_cdn_hosts: DEFAULT_ALLOWED_CDN_HOSTS
                .iter()
                .map(|h| (*h).to_string())
                .collect(),
            skip_existing: true,
        }
    }
}

/// Errors produced during harvester path validation, streaming download, or manifest I/O.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HarvesterError {
    #[error(transparent)]
    Firewall(#[from] FirewallViolation),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error(transparent)]
    Snowflake(#[from] SnowflakeError),

    #[error("invalid harvest config: {reason}")]
    InvalidConfig { reason: String },

    #[error("invalid locked guild folder '{folder}' for guild '{guild_id}'")]
    InvalidGuildFolder { folder: String, guild_id: String },

    #[error("path escaped guild archive jail: '{path}'")]
    PathEscape { path: String },

    #[error(
        "channel_id mismatch: expected '{expected_channel_id}', received '{received_channel_id}'"
    )]
    ChannelIdMismatch {
        expected_channel_id: String,
        received_channel_id: String,
    },

    #[error("disallowed or invalid attachment URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("attachment '{attachment_id}' size {size} exceeds per-file cap {limit}")]
    AttachmentTooLarge {
        attachment_id: String,
        size: u64,
        limit: u64,
    },

    #[error("harvest byte budget exceeded (limit: {limit} bytes)")]
    TotalBudgetExceeded { limit: u64 },

    #[error(
        "attachment '{attachment_id}' byte-size mismatch: expected {expected} bytes, received {actual} bytes"
    )]
    SizeMismatch {
        attachment_id: String,
        expected: u64,
        actual: u64,
    },

    #[error("CDN transport error for attachment '{attachment_id}': {reason}")]
    Transport {
        attachment_id: String,
        reason: String,
    },

    #[error("manifest.json schema_version {found} is unsupported; expected {expected}")]
    UnsupportedManifestSchema { found: u32, expected: u32 },

    #[error("filesystem I/O error: {0}")]
    Io(String),

    #[error("manifest serialization error: {0}")]
    Serialization(String),
}

/// Per-attachment failure detail captured without aborting unrelated valid attachments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentFailure {
    pub message_id: Snowflake,
    pub attachment_id: Snowflake,
    pub filename: String,
    pub reason: String,
}

/// Single idempotent record persisted inside `<guild_root>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub attachment_id: Snowflake,
    pub message_id: Snowflake,
    pub channel_id: Snowflake,
    pub author_id: Snowflake,
    pub original_filename: String,
    pub sanitized_filename: String,
    #[serde(default)]
    pub content_type: Option<String>,
    /// Forward-slash relative path inside `<per_vault_base>/<locked_guild_slug_id>`.
    pub relative_path: String,
    pub expected_size: u64,
    pub actual_size: u64,
    pub created_at_unix_ms: u64,
    pub harvested_at_unix_ms: u64,
}

/// Per-guild manifest document persisted at `<guild_root>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestManifest {
    pub schema_version: u32,
    pub context_id: String,
    pub guild_id: Snowflake,
    /// Keyed by `attachment_id` decimal string for deterministic ordering and idempotency.
    pub entries: BTreeMap<String, ManifestEntry>,
}

impl HarvestManifest {
    /// Creates an empty manifest bound to the given vault identity.
    pub fn empty(vault: &ServerVault) -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            context_id: vault.context_id.clone(),
            guild_id: vault.guild_id.clone(),
            entries: BTreeMap::new(),
        }
    }
}

/// Progress snapshot emitted after each processed attachment, fenced by `(lease_epoch, guild_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestProgress {
    pub lease_epoch: u64,
    pub guild_id: Snowflake,
    pub channel_id: Snowflake,
    pub completed_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub total_attachments: usize,
    pub bytes_written: u64,
    pub current_attachment_id: Option<Snowflake>,
}

/// Aggregate result returned by [`harvest_attachments`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarvestOutcome {
    pub lease_epoch: u64,
    pub guild_id: Snowflake,
    pub channel_id: Snowflake,
    pub manifest_path: PathBuf,
    pub downloaded_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub bytes_written: u64,
    pub failures: Vec<AttachmentFailure>,
    pub cancelled: bool,
}

/// Input bundle describing a lease-scoped channel harvest run.
pub struct HarvestRequest<'a> {
    pub vault: &'a ServerVault,
    pub channel_id: &'a Snowflake,
    pub channel_name: Option<&'a str>,
    pub messages: &'a [DiscordMessage],
    pub expected_epoch: u64,
    pub now_unix_ms: u64,
    /// Optional attachment-ID allowlist for filtered `"Download Media Only"` runs.
    /// `None` harvests 100% of attachments on every message (used by Two-Phase Purge).
    pub allowed_attachment_ids: Option<&'a HashSet<Snowflake>>,
}

/// Streaming CDN transport abstraction for production `reqwest` and deterministic tests.
pub trait CdnTransport: Send + Sync {
    /// Opens a readable byte stream for a validated Discord CDN URL.
    fn open_stream(&self, url: &str) -> Result<Box<dyn Read>, String>;
}

/// Production streaming HTTP downloader built on `reqwest::blocking`.
#[derive(Clone)]
pub struct ReqwestCdnTransport {
    client: reqwest::blocking::Client,
}

impl ReqwestCdnTransport {
    /// Builds a TLS-verified blocking CDN client with a connect/read timeout.
    pub fn new(timeout: Duration) -> Result<Self, HarvesterError> {
        let client = reqwest::blocking::Client::builder()
            .user_agent("discord-admin-suite/0.1.0")
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| HarvesterError::Transport {
                attachment_id: "client_init".to_string(),
                reason: err.to_string(),
            })?;
        Ok(Self { client })
    }
}

impl CdnTransport for ReqwestCdnTransport {
    fn open_stream(&self, url: &str) -> Result<Box<dyn Read>, String> {
        let response = self.client.get(url).send().map_err(|err| err.to_string())?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("HTTP {status}"));
        }
        Ok(Box::new(response))
    }
}

/// Decomposed UTC civil date-time components computed without external datetime crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UtcDateTime {
    pub(crate) year: i64,
    pub(crate) month: u32,
    pub(crate) day: u32,
    pub(crate) hour: u32,
    pub(crate) minute: u32,
    pub(crate) second: u32,
}

/// Converts Unix milliseconds into UTC civil components using Howard Hinnant's algorithm.
pub(crate) fn unix_ms_to_utc(unix_ms: u64) -> UtcDateTime {
    let total_secs = (unix_ms / 1_000) as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    UtcDateTime {
        year,
        month: m as u32,
        day: d as u32,
        hour,
        minute,
        second,
    }
}

/// Verifies that the vault's locked guild archive directory can be created and written to.
pub fn verify_harvest_dir_writable(vault: &ServerVault) -> Result<PathBuf, HarvesterError> {
    let guild_root = resolve_locked_guild_root(vault)?;
    fs::create_dir_all(&guild_root).map_err(|err| HarvesterError::Io(err.to_string()))?;
    let probe_path = guild_root.join(format!(".write-probe.{}", Uuid::new_v4()));
    let probe_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
        .and_then(|mut f| f.write_all(b"ok"));
    let _ = fs::remove_file(&probe_path);
    probe_res.map_err(|err| HarvesterError::Io(err.to_string()))?;
    Ok(guild_root)
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    if upper.len() == 4 {
        let bytes = upper.as_bytes();
        let is_digit_1_9 = matches!(bytes[3], b'1'..=b'9');
        if is_digit_1_9 && (upper.starts_with("COM") || upper.starts_with("LPT")) {
            return true;
        }
    }
    false
}

/// Sanitizes an untrusted Discord attachment filename into a safe single path segment.
///
/// Strips directory prefixes across both `/` and `\`, removes traversal segments (`..`, `.`),
/// control bytes, and Windows-forbidden characters, guards reserved device names, and enforces
/// a bounded length while preserving safe file extensions.
pub fn sanitize_filename(raw: &str) -> String {
    // Strip any directory prefix regardless of host OS separator.
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");

    let mut cleaned = String::with_capacity(base.len().min(MAX_FILENAME_LEN));
    for ch in base.chars() {
        if ch == '\0' || ch.is_control() {
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }

    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_' || c == '-');
    let candidate = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "attachment.bin".to_string()
    } else {
        trimmed.to_string()
    };

    // Guard Windows reserved device names (e.g., CON, NUL, COM1.png).
    let (stem, ext) = match candidate.rsplit_once('.') {
        Some((s, e))
            if !s.is_empty() && e.len() <= 16 && e.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            (s, Some(e))
        }
        _ => (candidate.as_str(), None),
    };

    let safe_stem = if is_windows_reserved_stem(stem) {
        format!("_{stem}")
    } else {
        stem.to_string()
    };

    let assembled = match ext {
        Some(e) => {
            let max_stem = MAX_FILENAME_LEN.saturating_sub(e.len() + 1);
            let truncated: String = safe_stem.chars().take(max_stem.max(1)).collect();
            format!("{truncated}.{e}")
        }
        None => safe_stem.chars().take(MAX_FILENAME_LEN).collect(),
    };

    if assembled.is_empty() || assembled == "." || assembled == ".." {
        "attachment.bin".to_string()
    } else {
        assembled
    }
}

/// Validates an attachment URL strictly against HTTPS and the configured CDN host allowlist.
pub fn validate_cdn_url(url: &str, allowed_hosts: &[String]) -> Result<(), HarvesterError> {
    if url.is_empty() || url.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(HarvesterError::InvalidUrl {
            url: url.to_string(),
            reason: "URL is empty or contains whitespace/control characters".to_string(),
        });
    }

    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| HarvesterError::InvalidUrl {
            url: url.to_string(),
            reason: "only https:// URLs are permitted".to_string(),
        })?;

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(HarvesterError::InvalidUrl {
            url: url.to_string(),
            reason: "URL authority is missing or contains userinfo".to_string(),
        });
    }

    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = allowed_hosts
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(&host));
    if !allowed {
        return Err(HarvesterError::InvalidUrl {
            url: url.to_string(),
            reason: format!("host '{host}' is not in the allowed CDN host list"),
        });
    }

    Ok(())
}

/// Validates and returns the locked guild root directory `<per_vault_base>/<locked_guild_slug_id>`.
pub fn resolve_locked_guild_root(vault: &ServerVault) -> Result<PathBuf, HarvesterError> {
    validate_dir_path("harvest_base_dir", &vault.harvest_base_dir)?;
    let expected_suffix = format!("_{}", vault.guild_id.as_str());
    let folder = vault.harvest_folder_name.as_str();
    let safe_chars = !folder.is_empty()
        && folder
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let has_valid_slug = matches!(folder.strip_suffix(&expected_suffix), Some(s) if !s.is_empty());
    if !safe_chars || folder.contains("..") || !has_valid_slug {
        return Err(HarvesterError::InvalidGuildFolder {
            folder: folder.to_string(),
            guild_id: vault.guild_id.to_string(),
        });
    }

    let root = vault.harvest_base_dir.join(folder);
    ensure_contained_no_traversal(&vault.harvest_base_dir, &root)?;
    Ok(root)
}

fn ensure_contained_no_traversal(base: &Path, candidate: &Path) -> Result<(), HarvesterError> {
    if !is_contained_no_traversal_or_symlink(base, candidate) {
        return Err(HarvesterError::PathEscape {
            path: candidate.display().to_string(),
        });
    }
    Ok(())
}

/// Resolved target path parts for a single attachment inside its locked guild archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAttachmentPath {
    pub absolute_path: PathBuf,
    pub relative_path: String,
    pub sanitized_filename: String,
}

/// Builds the jailed archive path:
/// `<per_vault_base>/<locked_guild_slug_id>/<channel_slug_id>/<YYYY-MM>/<YYYYMMDD_HHMMSS>_<author_slug>_<att_id>_<filename>`.
pub fn resolve_attachment_path(
    guild_root: &Path,
    channel_id: &Snowflake,
    channel_name: Option<&str>,
    msg: &DiscordMessage,
    attachment: &DiscordAttachment,
) -> Result<ResolvedAttachmentPath, HarvesterError> {
    let created_ms = snowflake_to_timestamp_ms(&msg.id)?;
    let dt = unix_ms_to_utc(created_ms);

    let channel_slug = slugify_segment(
        channel_name.unwrap_or("channel"),
        "channel",
        MAX_CHANNEL_SLUG_LEN,
    );
    let channel_dir = format!("{channel_slug}_{}", channel_id.as_str());
    let month_dir = format!("{:04}-{:02}", dt.year, dt.month);

    let author_slug = slugify_segment(&msg.author.username, "user", MAX_AUTHOR_SLUG_LEN);
    let sanitized_filename = sanitize_filename(&attachment.filename);
    let stored_name = format!(
        "{:04}{:02}{:02}_{:02}{:02}{:02}_{}_{}_{}",
        dt.year,
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second,
        author_slug,
        attachment.id.as_str(),
        sanitized_filename
    );

    let relative_path = format!("{channel_dir}/{month_dir}/{stored_name}");
    let absolute_path = guild_root
        .join(&channel_dir)
        .join(&month_dir)
        .join(&stored_name);

    ensure_contained_no_traversal(guild_root, &absolute_path)?;

    Ok(ResolvedAttachmentPath {
        absolute_path,
        relative_path,
        sanitized_filename,
    })
}

/// Loads `<guild_root>/manifest.json` if present, verifying schema and guild ownership.
pub fn load_manifest(
    guild_root: &Path,
    vault: &ServerVault,
) -> Result<HarvestManifest, HarvesterError> {
    let manifest_path = guild_root.join(MANIFEST_FILENAME);
    let bytes = match fs::read(&manifest_path) {
        Ok(b) => b,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(HarvestManifest::empty(vault));
        }
        Err(err) => return Err(HarvesterError::Io(err.to_string())),
    };

    let manifest: HarvestManifest = serde_json::from_slice(&bytes)
        .map_err(|err| HarvesterError::Serialization(err.to_string()))?;

    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(HarvesterError::UnsupportedManifestSchema {
            found: manifest.schema_version,
            expected: MANIFEST_SCHEMA_VERSION,
        });
    }

    if manifest.guild_id != vault.guild_id {
        return Err(HarvesterError::Firewall(FirewallViolation::ForeignGuild {
            active_guild_id: vault.guild_id.to_string(),
            attempted_guild_id: manifest.guild_id.to_string(),
        }));
    }

    Ok(manifest)
}

/// Atomically persists `manifest` to `<guild_root>/manifest.json` via temp-file + `sync_all` + rename.
pub fn save_manifest_atomic(
    guild_root: &Path,
    manifest: &HarvestManifest,
) -> Result<PathBuf, HarvesterError> {
    let mut payload = serde_json::to_vec_pretty(manifest)
        .map_err(|err| HarvesterError::Serialization(err.to_string()))?;
    payload.push(b'\n');

    let target_path = guild_root.join(MANIFEST_FILENAME);
    write_file_atomic(guild_root, &target_path, MANIFEST_FILENAME, &payload)
        .map_err(|err| HarvesterError::Io(err.to_string()))?;

    Ok(target_path)
}

fn part_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

fn stream_to_part_and_commit<T: CdnTransport, C: FnMut() -> bool>(
    transport: &T,
    attachment: &DiscordAttachment,
    target_path: &Path,
    config: &HarvesterConfig,
    remaining_budget: u64,
    is_cancelled: &mut C,
) -> Result<Option<u64>, HarvesterError> {
    validate_cdn_url(&attachment.url, &config.allowed_cdn_hosts)?;

    if attachment.size > config.max_attachment_bytes {
        return Err(HarvesterError::AttachmentTooLarge {
            attachment_id: attachment.id.to_string(),
            size: attachment.size,
            limit: config.max_attachment_bytes,
        });
    }
    if attachment.size > remaining_budget {
        return Err(HarvesterError::TotalBudgetExceeded {
            limit: config.max_total_bytes,
        });
    }

    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|err| HarvesterError::Io(err.to_string()))?;
    }

    let part_path = part_path_for(target_path);
    let mut reader =
        transport
            .open_stream(&attachment.url)
            .map_err(|reason| HarvesterError::Transport {
                attachment_id: attachment.id.to_string(),
                reason,
            })?;

    let mut file = File::create(&part_path).map_err(|err| HarvesterError::Io(err.to_string()))?;
    let mut buffer = vec![0u8; config.stream_chunk_bytes];
    let mut bytes_written = 0u64;

    loop {
        if is_cancelled() {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Ok(None);
        }

        let read_len = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(HarvesterError::Transport {
                    attachment_id: attachment.id.to_string(),
                    reason: err.to_string(),
                });
            }
        };

        let next_total = match bytes_written.checked_add(read_len as u64) {
            Some(total) => total,
            None => {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(HarvesterError::AttachmentTooLarge {
                    attachment_id: attachment.id.to_string(),
                    size: u64::MAX,
                    limit: config.max_attachment_bytes,
                });
            }
        };

        if next_total > config.max_attachment_bytes {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(HarvesterError::AttachmentTooLarge {
                attachment_id: attachment.id.to_string(),
                size: next_total,
                limit: config.max_attachment_bytes,
            });
        }
        if next_total > remaining_budget {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(HarvesterError::TotalBudgetExceeded {
                limit: config.max_total_bytes,
            });
        }
        if next_total > attachment.size {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(HarvesterError::SizeMismatch {
                attachment_id: attachment.id.to_string(),
                expected: attachment.size,
                actual: next_total,
            });
        }

        if let Err(err) = file.write_all(&buffer[..read_len]) {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(HarvesterError::Io(err.to_string()));
        }
        bytes_written = next_total;
    }

    if bytes_written != attachment.size {
        drop(file);
        let _ = fs::remove_file(&part_path);
        return Err(HarvesterError::SizeMismatch {
            attachment_id: attachment.id.to_string(),
            expected: attachment.size,
            actual: bytes_written,
        });
    }

    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&part_path);
        return Err(HarvesterError::Io(err.to_string()));
    }
    drop(file);

    if let Err(err) = fs::rename(&part_path, target_path) {
        let _ = fs::remove_file(&part_path);
        return Err(HarvesterError::Io(err.to_string()));
    }

    Ok(Some(bytes_written))
}

fn existing_entry_is_valid(
    guild_root: &Path,
    manifest: &HarvestManifest,
    attachment: &DiscordAttachment,
) -> bool {
    let Some(entry) = manifest.entries.get(attachment.id.as_str()) else {
        return false;
    };
    if entry.expected_size != attachment.size || entry.actual_size != attachment.size {
        return false;
    }
    let path = guild_root.join(&entry.relative_path);
    if ensure_contained_no_traversal(guild_root, &path).is_err() {
        return false;
    }
    match fs::metadata(&path) {
        Ok(meta) => meta.is_file() && meta.len() == attachment.size,
        Err(_) => false,
    }
}

/// Harvests all `attachments[]` from `req.messages` into `req.vault`'s locked guild directory.
///
/// Verifies `&ContextLease` binding (`lease_epoch` and `guild_id`), loads/updates `manifest.json`
/// idempotently, streams each file via atomic `.part` writes with exact byte-size verification,
/// and reports progress fenced by `(lease_epoch, guild_id)`.
pub fn harvest_attachments<T, P, C>(
    transport: &T,
    lease: &ContextLease,
    req: &HarvestRequest<'_>,
    config: &HarvesterConfig,
    mut on_progress: P,
    mut is_cancelled: C,
) -> Result<HarvestOutcome, HarvesterError>
where
    T: CdnTransport,
    P: FnMut(&HarvestProgress),
    C: FnMut() -> bool,
{
    lease.verify_request(&req.vault.guild_id, req.expected_epoch)?;
    if config.stream_chunk_bytes == 0 {
        return Err(HarvesterError::InvalidConfig {
            reason: "stream_chunk_bytes must be greater than 0".to_string(),
        });
    }
    if config.allowed_cdn_hosts.is_empty() {
        return Err(HarvesterError::InvalidConfig {
            reason: "allowed_cdn_hosts must not be empty".to_string(),
        });
    }

    let guild_root = resolve_locked_guild_root(req.vault)?;
    let mut manifest = load_manifest(&guild_root, req.vault)?;

    let total_attachments: usize = req
        .messages
        .iter()
        .map(|m| {
            m.attachments
                .iter()
                .filter(|att| {
                    req.allowed_attachment_ids
                        .is_none_or(|allowed| allowed.contains(&att.id))
                })
                .count()
        })
        .sum();
    let mut downloaded_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;
    let mut bytes_written = 0u64;
    let mut failures: Vec<AttachmentFailure> = Vec::new();
    let mut cancelled = false;

    'outer: for msg in req.messages {
        if msg.channel_id != *req.channel_id {
            return Err(HarvesterError::ChannelIdMismatch {
                expected_channel_id: req.channel_id.to_string(),
                received_channel_id: msg.channel_id.to_string(),
            });
        }
        for att in &msg.attachments {
            if let Some(allowed) = req.allowed_attachment_ids {
                if !allowed.contains(&att.id) {
                    continue;
                }
            }
            if is_cancelled() {
                cancelled = true;
                break 'outer;
            }

            if config.skip_existing && existing_entry_is_valid(&guild_root, &manifest, att) {
                skipped_count += 1;
                on_progress(&HarvestProgress {
                    lease_epoch: lease.lease_epoch(),
                    guild_id: lease.guild_id().clone(),
                    channel_id: req.channel_id.clone(),
                    completed_count: downloaded_count,
                    skipped_count,
                    failed_count,
                    total_attachments,
                    bytes_written,
                    current_attachment_id: Some(att.id.clone()),
                });
                continue;
            }

            let resolved = match resolve_attachment_path(
                &guild_root,
                req.channel_id,
                req.channel_name,
                msg,
                att,
            ) {
                Ok(r) => r,
                Err(err) => {
                    failed_count += 1;
                    failures.push(AttachmentFailure {
                        message_id: msg.id.clone(),
                        attachment_id: att.id.clone(),
                        filename: att.filename.clone(),
                        reason: err.to_string(),
                    });
                    continue;
                }
            };

            let remaining_budget = config.max_total_bytes.saturating_sub(bytes_written);
            match stream_to_part_and_commit(
                transport,
                att,
                &resolved.absolute_path,
                config,
                remaining_budget,
                &mut is_cancelled,
            ) {
                Ok(None) => {
                    cancelled = true;
                    break 'outer;
                }
                Ok(Some(written)) => {
                    let created_at_unix_ms = snowflake_to_timestamp_ms(&msg.id)?;
                    manifest.entries.insert(
                        att.id.as_str().to_string(),
                        ManifestEntry {
                            attachment_id: att.id.clone(),
                            message_id: msg.id.clone(),
                            channel_id: req.channel_id.clone(),
                            author_id: msg.author.id.clone(),
                            original_filename: att.filename.clone(),
                            sanitized_filename: resolved.sanitized_filename,
                            content_type: att.content_type.clone(),
                            relative_path: resolved.relative_path,
                            expected_size: att.size,
                            actual_size: written,
                            created_at_unix_ms,
                            harvested_at_unix_ms: req.now_unix_ms,
                        },
                    );
                    save_manifest_atomic(&guild_root, &manifest)?;
                    downloaded_count += 1;
                    bytes_written = bytes_written.saturating_add(written);
                }
                Err(HarvesterError::TotalBudgetExceeded { limit }) => {
                    return Err(HarvesterError::TotalBudgetExceeded { limit });
                }
                Err(err) => {
                    failed_count += 1;
                    failures.push(AttachmentFailure {
                        message_id: msg.id.clone(),
                        attachment_id: att.id.clone(),
                        filename: att.filename.clone(),
                        reason: err.to_string(),
                    });
                }
            }

            on_progress(&HarvestProgress {
                lease_epoch: lease.lease_epoch(),
                guild_id: lease.guild_id().clone(),
                channel_id: req.channel_id.clone(),
                completed_count: downloaded_count,
                skipped_count,
                failed_count,
                total_attachments,
                bytes_written,
                current_attachment_id: Some(att.id.clone()),
            });
        }
    }

    let manifest_path = if total_attachments == 0 && !guild_root.join(MANIFEST_FILENAME).exists() {
        guild_root.join(MANIFEST_FILENAME)
    } else if !manifest.entries.is_empty() || guild_root.join(MANIFEST_FILENAME).exists() {
        save_manifest_atomic(&guild_root, &manifest)?
    } else {
        guild_root.join(MANIFEST_FILENAME)
    };

    Ok(HarvestOutcome {
        lease_epoch: lease.lease_epoch(),
        guild_id: lease.guild_id().clone(),
        channel_id: req.channel_id.clone(),
        manifest_path,
        downloaded_count,
        skipped_count,
        failed_count,
        bytes_written,
        failures,
        cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discord_core::lease::LeaseManager;
    use crate::discord_core::snowflake::{timestamp_ms_to_snowflake, DiscordAuthor};
    use crate::discord_core::vault_registry::{format_harvest_folder_name, CredentialStatus};
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};
    use zeroize::Zeroizing;

    #[derive(Clone, Default)]
    struct MockCdn {
        blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl MockCdn {
        fn insert(&self, url: &str, bytes: &[u8]) {
            if let Ok(mut map) = self.blobs.lock() {
                map.insert(url.to_string(), bytes.to_vec());
            }
        }

        fn call_count(&self) -> usize {
            self.calls.lock().map(|c| c.len()).unwrap_or(0)
        }
    }

    impl CdnTransport for MockCdn {
        fn open_stream(&self, url: &str) -> Result<Box<dyn Read>, String> {
            if let Ok(mut calls) = self.calls.lock() {
                calls.push(url.to_string());
            }
            let bytes = self
                .blobs
                .lock()
                .map_err(|_| "lock poisoned".to_string())?
                .get(url)
                .cloned()
                .ok_or_else(|| format!("missing mock blob for {url}"))?;
            Ok(Box::new(Cursor::new(bytes)))
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "discord-admin-suite-harvester-{label}-{}",
            Uuid::new_v4()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn make_vault(
        base_dir: &Path,
        guild_name: &str,
        guild_id: &str,
    ) -> Result<ServerVault, VaultError> {
        let gid = Snowflake::parse(guild_id)?;
        Ok(ServerVault {
            context_id: format!("ctx-{guild_id}"),
            harvest_folder_name: format_harvest_folder_name(guild_name, &gid),
            guild_id: gid,
            guild_name: guild_name.to_string(),
            bot_app_id: Snowflake::parse("900000000000000001")?,
            harvest_base_dir: base_dir.to_path_buf(),
            audit_export_dir: base_dir.join("exports"),
            credential_status: CredentialStatus::Present,
            enrolled_at_unix_ms: 1_735_689_600_000,
            token_rotated_at_unix_ms: 1_735_689_600_000,
        })
    }

    fn make_message(
        ts_ms: u64,
        channel_id: &str,
        author_name: &str,
        attachments: Vec<DiscordAttachment>,
    ) -> Result<DiscordMessage, Box<dyn std::error::Error>> {
        Ok(DiscordMessage {
            id: timestamp_ms_to_snowflake(ts_ms)?,
            channel_id: Snowflake::parse(channel_id)?,
            author: DiscordAuthor {
                id: Snowflake::parse("700000000000000001")?,
                username: author_name.to_string(),
                global_name: None,
                bot: false,
            },
            content: String::new(),
            timestamp: String::new(),
            pinned: false,
            attachments,
            reactions: Vec::new(),
            message_type: 0,
        })
    }

    #[test]
    fn sanitize_filename_neutralizes_traversal_and_reserved_names() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename(r"C:\secret\..\evil.png"), "evil.png");
        assert_eq!(sanitize_filename(".."), "attachment.bin");
        assert_eq!(sanitize_filename("CON.png"), "_CON.png");
        assert_eq!(sanitize_filename("nul"), "_nul");
        assert_eq!(sanitize_filename("hello world?.jpg"), "hello_world_.jpg");
        assert!(!sanitize_filename("a\0b\nc.txt").contains('\0'));
    }

    #[test]
    fn validate_cdn_url_enforces_https_and_host_allowlist() {
        let hosts: Vec<String> = DEFAULT_ALLOWED_CDN_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect();
        assert!(
            validate_cdn_url("https://cdn.discordapp.com/attachments/1/2/pic.png", &hosts).is_ok()
        );
        assert!(validate_cdn_url(
            "https://media.discordapp.net/attachments/1/2/pic.png",
            &hosts
        )
        .is_ok());
        assert!(
            validate_cdn_url("http://cdn.discordapp.com/attachments/1/2/pic.png", &hosts).is_err()
        );
        assert!(validate_cdn_url("https://evil.example.com/pic.png", &hosts).is_err());
        assert!(validate_cdn_url("https://user@cdn.discordapp.com/pic.png", &hosts).is_err());
    }

    #[test]
    fn harvest_writes_jailed_layout_and_is_idempotent() -> Result<(), Box<dyn std::error::Error>> {
        let base = temp_dir("idempotent");
        let vault = make_vault(&base, "Alpha Guild", "111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok".to_string()))?;
        let lease = manager.active_lease()?;

        let url = "https://cdn.discordapp.com/attachments/222/333/photo.png";
        let payload = b"PNG-BINARY-DATA-1234";
        let cdn = MockCdn::default();
        cdn.insert(url, payload);

        let channel_id = Snowflake::parse("222222222222222222")?;
        let att = DiscordAttachment {
            id: Snowflake::parse("333333333333333333")?,
            filename: "../../unsafe folder/photo?.png".to_string(),
            content_type: Some("image/png".to_string()),
            size: payload.len() as u64,
            url: url.to_string(),
            proxy_url: None,
            width: None,
            height: None,
        };
        let msg = make_message(
            1_735_689_600_000,
            channel_id.as_str(),
            "Alice Doe",
            vec![att],
        )?;

        let req = HarvestRequest {
            vault: &vault,
            channel_id: &channel_id,
            channel_name: Some("General Chat"),
            messages: &[msg],
            expected_epoch: snap.lease_epoch,
            now_unix_ms: 1_735_689_700_000,
            allowed_attachment_ids: None,
        };

        let mut progress_events = Vec::new();
        let first = harvest_attachments(
            &cdn,
            lease,
            &req,
            &HarvesterConfig::default(),
            |p| progress_events.push(p.clone()),
            || false,
        )?;
        assert_eq!(first.downloaded_count, 1);
        assert_eq!(first.skipped_count, 0);
        assert_eq!(first.failed_count, 0);
        assert_eq!(first.bytes_written, payload.len() as u64);
        assert_eq!(cdn.call_count(), 1);
        assert_eq!(progress_events.len(), 1);
        assert_eq!(progress_events[0].lease_epoch, snap.lease_epoch);
        assert_eq!(progress_events[0].guild_id, vault.guild_id);

        let guild_root = resolve_locked_guild_root(&vault)?;
        let manifest = load_manifest(&guild_root, &vault)?;
        let entry = manifest
            .entries
            .get("333333333333333333")
            .ok_or("missing manifest entry")?;
        assert!(entry.relative_path.starts_with(
            "general-chat_222222222222222222/2025-01/20250101_000000_alice-doe_333333333333333333_"
        ));
        assert_eq!(entry.sanitized_filename, "photo_.png");
        let saved_bytes = fs::read(guild_root.join(&entry.relative_path))?;
        assert_eq!(saved_bytes, payload);

        // Second run must skip existing without re-downloading.
        let second = harvest_attachments(
            &cdn,
            lease,
            &req,
            &HarvesterConfig::default(),
            |_| {},
            || false,
        )?;
        assert_eq!(second.downloaded_count, 0);
        assert_eq!(second.skipped_count, 1);
        assert_eq!(second.failed_count, 0);
        assert_eq!(cdn.call_count(), 1);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn harvest_rejects_size_mismatch_and_cleans_part_file() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = temp_dir("size-mismatch");
        let vault = make_vault(&base, "Alpha Guild", "111111111111114821")?;
        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault, Zeroizing::new("tok".to_string()))?;
        let lease = manager.active_lease()?;

        let url = "https://cdn.discordapp.com/attachments/222/444/short.bin";
        let cdn = MockCdn::default();
        cdn.insert(url, b"short");

        let channel_id = Snowflake::parse("222222222222222222")?;
        let att = DiscordAttachment {
            id: Snowflake::parse("444444444444444444")?,
            filename: "short.bin".to_string(),
            content_type: None,
            size: 100, // Declared size != actual 5 bytes
            url: url.to_string(),
            proxy_url: None,
            width: None,
            height: None,
        };
        let msg = make_message(1_735_689_600_000, channel_id.as_str(), "bob", vec![att])?;
        let req = HarvestRequest {
            vault: &vault,
            channel_id: &channel_id,
            channel_name: Some("files"),
            messages: &[msg],
            expected_epoch: snap.lease_epoch,
            now_unix_ms: 1_735_689_700_000,
            allowed_attachment_ids: None,
        };

        let outcome = harvest_attachments(
            &cdn,
            lease,
            &req,
            &HarvesterConfig::default(),
            |_| {},
            || false,
        )?;
        assert_eq!(outcome.downloaded_count, 0);
        assert_eq!(outcome.failed_count, 1);
        assert!(outcome.failures[0].reason.contains("byte-size mismatch"));

        // Verify zero leftover .part files exist anywhere under base.
        let guild_root = resolve_locked_guild_root(&vault)?;
        let expected = resolve_attachment_path(
            &guild_root,
            &channel_id,
            Some("files"),
            &req.messages[0],
            &req.messages[0].attachments[0],
        )?;
        assert!(!expected.absolute_path.exists());
        assert!(!part_path_for(&expected.absolute_path).exists());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn harvest_rejects_foreign_guild_lease_and_manifest() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = temp_dir("foreign-guild");
        let vault_a = make_vault(&base, "Shared Name", "111111111111114821")?;
        let vault_b = make_vault(&base, "Shared Name", "999999999999999999")?;

        let mut manager = LeaseManager::new();
        let snap = manager.open_lease(&vault_a, Zeroizing::new("tok".to_string()))?;
        let lease_a = manager.active_lease()?;
        let channel_id = Snowflake::parse("222222222222222222")?;

        let req_b = HarvestRequest {
            vault: &vault_b,
            channel_id: &channel_id,
            channel_name: Some("general"),
            messages: &[],
            expected_epoch: snap.lease_epoch,
            now_unix_ms: 1_735_689_700_000,
            allowed_attachment_ids: None,
        };
        let err = harvest_attachments(
            &MockCdn::default(),
            lease_a,
            &req_b,
            &HarvesterConfig::default(),
            |_| {},
            || false,
        );
        assert!(matches!(
            err,
            Err(HarvesterError::Firewall(
                FirewallViolation::ForeignGuild { .. }
            ))
        ));

        // Poison vault_a directory with vault_b's manifest -> must fail closed.
        let guild_root_a = resolve_locked_guild_root(&vault_a)?;
        save_manifest_atomic(&guild_root_a, &HarvestManifest::empty(&vault_b))?;
        let err2 = load_manifest(&guild_root_a, &vault_a);
        assert!(matches!(
            err2,
            Err(HarvesterError::Firewall(
                FirewallViolation::ForeignGuild { .. }
            ))
        ));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
