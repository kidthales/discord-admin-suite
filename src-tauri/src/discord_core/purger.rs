//! Two-Phase lease-scoped Discord message purger with `<guild_id_last4>/#<channel-name>`
//! confirmation guard, `<14d` bulk (`2..=100`) vs. `>=14d` throttled single delete,
//! and Pause/Cancel-and-Drain control.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - Zero `.unwrap()` / `.expect()` panics (`[lints.clippy]` enforced).
//! - All wire types serialize in `snake_case`; 64-bit Snowflakes serialize strictly as decimal strings.
//! - Server-side confirmation guard strictly enforces `<guild_id_last4>/#<channel-name>` before
//!   either Phase 1 or Phase 2 executes.
//! - Two-Phase barrier: when `backup_before_purge` is `true` and any message has attachments,
//!   Phase 1 (`harvester::harvest_attachments`) must complete with zero failures and zero
//!   cancellation before any DELETE or bulk-delete request is dispatched. On any Phase 1 error,
//!   failure, or cancellation, Phase 2 is aborted with `deleted_count == 0`.
//! - Discord's bulk-delete window (`<14d`) batches `2..=100` IDs per `POST /messages/bulk-delete`
//!   (a trailing singleton `<14d` message uses single `DELETE`), while `>=14d` messages always use
//!   throttled single `DELETE`.

use crate::discord_core::client::{
    AuthorizedRequest, ClientError, Clock, DiscordRestClient, HttpMethod, HttpTransport, MajorParam,
};
use crate::discord_core::harvester::{
    self, CdnTransport, HarvestOutcome, HarvestProgress, HarvestRequest, HarvesterConfig,
    HarvesterError,
};
use crate::discord_core::lease::{ContextLease, FirewallViolation};
use crate::discord_core::permissions::ChannelPermissionReport;
use crate::discord_core::snowflake::{
    self, is_older_than_14_days, DiscordMessage, PagerError, SnowflakeError,
};
use crate::discord_core::vault_registry::{ServerVault, Snowflake};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use thiserror::Error;

/// Minimum number of message IDs required by Discord's bulk-delete endpoint.
pub const BULK_DELETE_MIN_BATCH: usize = 2;

/// Maximum number of message IDs allowed by Discord's bulk-delete endpoint.
pub const BULK_DELETE_MAX_BATCH: usize = 100;

/// Default throttle delay inserted between consecutive `>=14d` single-message deletes.
pub const DEFAULT_SINGLE_DELETE_DELAY: Duration = Duration::from_millis(350);

/// Default poll interval used while waiting in the paused state.
pub const DEFAULT_PAUSE_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Phase marker attached to every [`PurgeProgress`] event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PurgePhase {
    Confirming,
    ArchivingMedia,
    DeletingBulk,
    DeletingSingle,
    Completed,
    Aborted,
    Cancelled,
}

/// Cooperative Pause / Cancel-and-Drain handle shared between the caller and purge loop.
#[derive(Debug, Default)]
pub struct PurgeControl {
    paused: AtomicBool,
    cancelled: AtomicBool,
}

impl PurgeControl {
    /// Creates a new active (unpaused, uncancelled) purge control handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests that the purge pause between batches/messages.
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    /// Resumes a paused purge.
    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }

    /// Requests cooperative cancel-and-drain at the next safe checkpoint.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
    }

    /// Returns `true` when pause has been requested and not yet resumed or cancelled.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Returns `true` when cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Blocks via `clock.sleep` while paused; returns `true` if cancelled before resuming.
    pub fn wait_if_paused<C: Clock>(&self, clock: &C, poll_interval: Duration) -> bool {
        while self.is_paused() {
            if self.is_cancelled() {
                return true;
            }
            clock.sleep(poll_interval);
        }
        self.is_cancelled()
    }
}

/// Configuration for the Two-Phase purger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeConfig {
    /// When `true` (default), Phase 1 must archive all attachments cleanly before Phase 2 deletes.
    pub backup_before_purge: bool,
    /// When `true`, skips all archive writes and DELETE/bulk-delete requests and returns plan counts.
    pub dry_run: bool,
    /// When `false` (default), rejects any request containing a pinned message (`msg.pinned == true`).
    pub allow_pinned: bool,
    /// Maximum batch size for `<14d` bulk deletes (`2..=100`).
    pub bulk_batch_size: usize,
    /// Delay inserted between consecutive `>=14d` single deletes.
    pub single_delete_delay: Duration,
    /// Poll interval while paused between checkpoints.
    pub pause_poll_interval: Duration,
    /// Optional `X-Audit-Log-Reason` header passed to Discord delete endpoints.
    pub audit_log_reason: Option<String>,
    /// Configuration forwarded to `harvester::harvest_attachments` during Phase 1.
    pub harvester: HarvesterConfig,
}

impl Default for PurgeConfig {
    fn default() -> Self {
        Self {
            backup_before_purge: true,
            dry_run: false,
            allow_pinned: false,
            bulk_batch_size: BULK_DELETE_MAX_BATCH,
            single_delete_delay: DEFAULT_SINGLE_DELETE_DELAY,
            pause_poll_interval: DEFAULT_PAUSE_POLL_INTERVAL,
            audit_log_reason: None,
            harvester: HarvesterConfig::default(),
        }
    }
}

/// Per-message or per-batch failure recorded during Phase 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeDeleteFailure {
    pub message_ids: Vec<Snowflake>,
    pub mode: String,
    pub status: Option<u16>,
    pub reason: String,
}

/// Progress snapshot emitted during Phase 1 and Phase 2, fenced by `(lease_epoch, guild_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeProgress {
    pub lease_epoch: u64,
    pub guild_id: Snowflake,
    pub channel_id: Snowflake,
    pub phase: PurgePhase,
    pub archived_count: usize,
    pub archived_skipped: usize,
    pub deleted_count: usize,
    pub failed_count: usize,
    pub total_messages: usize,
    pub bulk_eligible_count: usize,
    pub single_eligible_count: usize,
    pub paused: bool,
}

/// Outcome returned by [`execute_two_phase_purge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PurgeOutcome {
    pub lease_epoch: u64,
    pub guild_id: Snowflake,
    pub channel_id: Snowflake,
    pub dry_run: bool,
    pub phase1_completed: bool,
    pub phase1_aborted: bool,
    pub archived_count: usize,
    pub archived_skipped: usize,
    pub deleted_count: usize,
    pub bulk_deleted_count: usize,
    pub single_deleted_count: usize,
    pub failed_count: usize,
    pub total_messages: usize,
    pub bulk_eligible_count: usize,
    pub single_eligible_count: usize,
    pub failures: Vec<PurgeDeleteFailure>,
    pub cancelled: bool,
}

/// Input bundle describing a Two-Phase purge run.
pub struct PurgeRequest<'a> {
    pub vault: &'a ServerVault,
    pub channel_id: &'a Snowflake,
    pub channel_name: &'a str,
    pub confirmation_token: &'a str,
    pub messages: &'a [DiscordMessage],
    pub expected_epoch: u64,
    pub now_unix_ms: u64,
}

/// Errors produced by confirmation checks, Phase 1 barrier aborts, or Phase 2 deletion.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PurgerError {
    #[error(transparent)]
    Firewall(#[from] FirewallViolation),

    #[error(transparent)]
    Client(#[from] ClientError),

    #[error(transparent)]
    Snowflake(#[from] SnowflakeError),

    #[error(transparent)]
    Harvester(#[from] HarvesterError),

    #[error(transparent)]
    Pager(#[from] PagerError),

    #[error("purge confirmation mismatch: expected '{expected}', received '{received}'")]
    ConfirmationMismatch { expected: String, received: String },

    #[error(
        "channel_id mismatch: expected '{expected_channel_id}', received '{received_channel_id}'"
    )]
    ChannelIdMismatch {
        expected_channel_id: String,
        received_channel_id: String,
    },

    #[error(
        "invalid bulk_batch_size {size}; expected {BULK_DELETE_MIN_BATCH}..={BULK_DELETE_MAX_BATCH}"
    )]
    InvalidBatchSize { size: usize },

    #[error(
        "Phase 1 backup barrier aborted ({failed_count} attachment failure(s), cancelled={cancelled}); 0 messages deleted"
    )]
    Phase1BarrierAborted {
        failed_count: usize,
        cancelled: bool,
        reason: String,
    },

    #[error("missing required permissions for channel '{channel_id}': {}", missing.join(", "))]
    MissingPermissions {
        channel_id: String,
        missing: Vec<String>,
    },

    #[error(
        "pinned message '{message_id}' is protected; set allow_pinned=true to override pinned protection"
    )]
    PinnedMessageProtected { message_id: String },

    #[error("purge request serialization error: {0}")]
    Serialization(String),
}

/// Verifies pre-flight channel permissions (`VIEW_CHANNEL`, `READ_MESSAGE_HISTORY`, `MANAGE_MESSAGES`, `CONNECT`).
pub fn verify_channel_purge_permissions(
    report: &ChannelPermissionReport,
) -> Result<(), PurgerError> {
    if !report.missing_for_purge.is_empty() {
        return Err(PurgerError::MissingPermissions {
            channel_id: report.channel_id.to_string(),
            missing: report.missing_for_purge.clone(),
        });
    }
    Ok(())
}

/// Returns the canonical server-side purge confirmation token: `<guild_id_last4>/#<channel-name>`.
pub fn expected_confirmation_token(guild_id: &Snowflake, channel_name: &str) -> String {
    let last4 = guild_id.last4();
    let clean_channel = channel_name.trim().trim_start_matches('#');
    format!("{last4}/#{clean_channel}")
}

/// Verifies that the caller supplied the exact `<guild_id_last4>/#<channel-name>` confirmation token.
pub fn verify_purge_confirmation(
    guild_id: &Snowflake,
    channel_name: &str,
    provided_token: &str,
) -> Result<(), PurgerError> {
    let expected = expected_confirmation_token(guild_id, channel_name);
    let provided = provided_token.trim();
    if provided != expected {
        return Err(PurgerError::ConfirmationMismatch {
            expected,
            received: provided.to_string(),
        });
    }
    Ok(())
}

/// Partitions messages into `(<14d bulk eligible, >=14d single delete only)`.
pub fn partition_by_bulk_cutoff(
    messages: &[DiscordMessage],
    now_unix_ms: u64,
) -> Result<(Vec<&DiscordMessage>, Vec<&DiscordMessage>), SnowflakeError> {
    let mut bulk = Vec::new();
    let mut single = Vec::new();
    for msg in messages {
        if is_older_than_14_days(&msg.id, now_unix_ms)? {
            single.push(msg);
        } else {
            bulk.push(msg);
        }
    }
    Ok((bulk, single))
}

fn emit_progress<F: FnMut(&PurgeProgress)>(
    on_progress: &mut F,
    lease: &ContextLease,
    channel_id: &Snowflake,
    phase: PurgePhase,
    outcome: &PurgeOutcome,
    paused: bool,
) {
    on_progress(&PurgeProgress {
        lease_epoch: lease.lease_epoch(),
        guild_id: lease.guild_id().clone(),
        channel_id: channel_id.clone(),
        phase,
        archived_count: outcome.archived_count,
        archived_skipped: outcome.archived_skipped,
        deleted_count: outcome.deleted_count,
        failed_count: outcome.failed_count,
        total_messages: outcome.total_messages,
        bulk_eligible_count: outcome.bulk_eligible_count,
        single_eligible_count: outcome.single_eligible_count,
        paused,
    });
}

fn delete_single_message<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    channel_id: &Snowflake,
    message_id: &Snowflake,
    expected_epoch: u64,
    audit_log_reason: Option<&str>,
) -> Result<Option<PurgeDeleteFailure>, PurgerError> {
    let request = AuthorizedRequest {
        method: HttpMethod::Delete,
        route: "DELETE /channels/{channel_id}/messages/{message_id}".to_string(),
        path: format!("/channels/{channel_id}/messages/{message_id}"),
        major_param: MajorParam::Channel(channel_id.clone()),
        target_guild_id: Some(lease.guild_id().clone()),
        expected_epoch,
        body: None,
        audit_log_reason: audit_log_reason.map(str::to_string),
    };
    let response = client.execute_authorized(lease, &request)?;
    if (200..300).contains(&response.status) {
        return Ok(None);
    }
    Ok(Some(PurgeDeleteFailure {
        message_ids: vec![message_id.clone()],
        mode: "single".to_string(),
        status: Some(response.status),
        reason: format!("HTTP {}: {}", response.status, response.body),
    }))
}

fn delete_bulk_batch<T: HttpTransport, C: Clock>(
    client: &DiscordRestClient<T, C>,
    lease: &ContextLease,
    channel_id: &Snowflake,
    batch_ids: &[Snowflake],
    expected_epoch: u64,
    audit_log_reason: Option<&str>,
) -> Result<Option<PurgeDeleteFailure>, PurgerError> {
    #[derive(Serialize)]
    struct BulkDeletePayload<'a> {
        messages: &'a [Snowflake],
    }
    let body = serde_json::to_string(&BulkDeletePayload {
        messages: batch_ids,
    })
    .map_err(|err| PurgerError::Serialization(err.to_string()))?;

    let request = AuthorizedRequest {
        method: HttpMethod::Post,
        route: "POST /channels/{channel_id}/messages/bulk-delete".to_string(),
        path: format!("/channels/{channel_id}/messages/bulk-delete"),
        major_param: MajorParam::Channel(channel_id.clone()),
        target_guild_id: Some(lease.guild_id().clone()),
        expected_epoch,
        body: Some(body),
        audit_log_reason: audit_log_reason.map(str::to_string),
    };
    let response = client.execute_authorized(lease, &request)?;
    if (200..300).contains(&response.status) {
        return Ok(None);
    }
    Ok(Some(PurgeDeleteFailure {
        message_ids: batch_ids.to_vec(),
        mode: "bulk".to_string(),
        status: Some(response.status),
        reason: format!("HTTP {}: {}", response.status, response.body),
    }))
}

fn validate_phase1_outcome(outcome: HarvestOutcome) -> Result<(usize, usize), PurgerError> {
    if outcome.cancelled {
        return Err(PurgerError::Phase1BarrierAborted {
            failed_count: outcome.failed_count,
            cancelled: true,
            reason: "archive cancelled before completion".to_string(),
        });
    }
    if outcome.failed_count > 0 {
        let detail = outcome
            .failures
            .first()
            .map(|f| f.reason.clone())
            .unwrap_or_else(|| "attachment download failure".to_string());
        return Err(PurgerError::Phase1BarrierAborted {
            failed_count: outcome.failed_count,
            cancelled: false,
            reason: detail,
        });
    }
    Ok((outcome.downloaded_count, outcome.skipped_count))
}

/// Executes a lease-scoped, confirmation-guarded Two-Phase message purge.
///
/// Guarantees `0` deletes if:
/// - `lease` fails `expected_epoch` or `vault.guild_id` verification,
/// - `confirmation_token` does not match `<guild_id_last4>/#<channel-name>`,
/// - any message's `channel_id` differs from `req.channel_id`, or
/// - Phase 1 attachment archiving fails, records any attachment failure, or is cancelled.
pub fn execute_two_phase_purge<T, C, D, P>(
    rest_client: &DiscordRestClient<T, C>,
    cdn_transport: &D,
    lease: &ContextLease,
    req: &PurgeRequest<'_>,
    config: &PurgeConfig,
    control: &PurgeControl,
    mut on_progress: P,
) -> Result<PurgeOutcome, PurgerError>
where
    T: HttpTransport,
    C: Clock,
    D: CdnTransport,
    P: FnMut(&PurgeProgress),
{
    lease.verify_request(&req.vault.guild_id, req.expected_epoch)?;
    if config.bulk_batch_size < BULK_DELETE_MIN_BATCH
        || config.bulk_batch_size > BULK_DELETE_MAX_BATCH
    {
        return Err(PurgerError::InvalidBatchSize {
            size: config.bulk_batch_size,
        });
    }
    verify_purge_confirmation(
        &req.vault.guild_id,
        req.channel_name,
        req.confirmation_token,
    )?;

    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(req.messages.len());
    let mut unique_messages: Vec<DiscordMessage> = Vec::with_capacity(req.messages.len());
    for msg in req.messages {
        if msg.channel_id != *req.channel_id {
            return Err(PurgerError::ChannelIdMismatch {
                expected_channel_id: req.channel_id.to_string(),
                received_channel_id: msg.channel_id.to_string(),
            });
        }
        if !config.allow_pinned && msg.pinned {
            return Err(PurgerError::PinnedMessageProtected {
                message_id: msg.id.to_string(),
            });
        }
        if seen_ids.insert(msg.id.as_str()) {
            unique_messages.push(msg.clone());
        }
    }

    // Verify authoritative guild ownership via Discord channel metadata before any archive or delete.
    let channel_meta = snowflake::verify_channel_belongs_to_lease(
        rest_client,
        lease,
        req.channel_id,
        req.expected_epoch,
    )?;
    if let Some(authoritative_name) = channel_meta
        .name
        .as_deref()
        .filter(|n| !n.trim().is_empty())
    {
        verify_purge_confirmation(
            &req.vault.guild_id,
            authoritative_name,
            req.confirmation_token,
        )?;
    }

    let (bulk_msgs, single_msgs) = partition_by_bulk_cutoff(&unique_messages, req.now_unix_ms)?;
    let mut outcome = PurgeOutcome {
        lease_epoch: lease.lease_epoch(),
        guild_id: lease.guild_id().clone(),
        channel_id: req.channel_id.clone(),
        dry_run: config.dry_run,
        phase1_completed: false,
        phase1_aborted: false,
        archived_count: 0,
        archived_skipped: 0,
        deleted_count: 0,
        bulk_deleted_count: 0,
        single_deleted_count: 0,
        failed_count: 0,
        total_messages: unique_messages.len(),
        bulk_eligible_count: bulk_msgs.len(),
        single_eligible_count: single_msgs.len(),
        failures: Vec::new(),
        cancelled: false,
    };

    emit_progress(
        &mut on_progress,
        lease,
        req.channel_id,
        PurgePhase::Confirming,
        &outcome,
        control.is_paused(),
    );

    if config.dry_run {
        outcome.phase1_completed = true;
        emit_progress(
            &mut on_progress,
            lease,
            req.channel_id,
            PurgePhase::Completed,
            &outcome,
            false,
        );
        return Ok(outcome);
    }

    // Phase 1: Backup/Archive barrier (must finish with 0 failures and 0 cancel before any delete).
    let has_attachments = unique_messages.iter().any(|m| !m.attachments.is_empty());
    if config.backup_before_purge && has_attachments {
        if control.wait_if_paused(rest_client.clock(), config.pause_poll_interval) {
            outcome.phase1_aborted = true;
            outcome.cancelled = true;
            emit_progress(
                &mut on_progress,
                lease,
                req.channel_id,
                PurgePhase::Aborted,
                &outcome,
                false,
            );
            return Err(PurgerError::Phase1BarrierAborted {
                failed_count: 0,
                cancelled: true,
                reason: "cancelled before Phase 1 archive started".to_string(),
            });
        }

        let harvest_req = HarvestRequest {
            vault: req.vault,
            channel_id: req.channel_id,
            channel_name: Some(req.channel_name),
            messages: &unique_messages,
            expected_epoch: req.expected_epoch,
            now_unix_ms: req.now_unix_ms,
            allowed_attachment_ids: None,
        };

        let harvest_result = harvester::harvest_attachments(
            cdn_transport,
            lease,
            &harvest_req,
            &config.harvester,
            |hp: &HarvestProgress| {
                outcome.archived_count = hp.completed_count;
                outcome.archived_skipped = hp.skipped_count;
                emit_progress(
                    &mut on_progress,
                    lease,
                    req.channel_id,
                    PurgePhase::ArchivingMedia,
                    &outcome,
                    control.is_paused(),
                );
            },
            || control.is_cancelled(),
        );

        let (downloaded, skipped) = match harvest_result {
            Ok(h_outcome) => match validate_phase1_outcome(h_outcome) {
                Ok(counts) => counts,
                Err(err) => {
                    outcome.phase1_aborted = true;
                    outcome.cancelled = matches!(
                        err,
                        PurgerError::Phase1BarrierAborted {
                            cancelled: true,
                            ..
                        }
                    );
                    emit_progress(
                        &mut on_progress,
                        lease,
                        req.channel_id,
                        PurgePhase::Aborted,
                        &outcome,
                        false,
                    );
                    return Err(err);
                }
            },
            Err(err) => {
                outcome.phase1_aborted = true;
                outcome.cancelled = control.is_cancelled();
                emit_progress(
                    &mut on_progress,
                    lease,
                    req.channel_id,
                    PurgePhase::Aborted,
                    &outcome,
                    false,
                );
                return Err(PurgerError::Phase1BarrierAborted {
                    failed_count: 1,
                    cancelled: outcome.cancelled,
                    reason: err.to_string(),
                });
            }
        };

        outcome.archived_count = downloaded;
        outcome.archived_skipped = skipped;
    }

    outcome.phase1_completed = true;

    // Phase 2a: `<14d` bulk-delete in chunks of `2..=bulk_batch_size` (trailing singleton uses single DELETE).
    let mut deferred_single: Vec<&DiscordMessage> = Vec::new();
    for chunk in bulk_msgs.chunks(config.bulk_batch_size) {
        if control.wait_if_paused(rest_client.clock(), config.pause_poll_interval) {
            outcome.cancelled = true;
            emit_progress(
                &mut on_progress,
                lease,
                req.channel_id,
                PurgePhase::Cancelled,
                &outcome,
                false,
            );
            return Ok(outcome);
        }

        if chunk.len() < BULK_DELETE_MIN_BATCH {
            deferred_single.extend_from_slice(chunk);
            continue;
        }

        let ids: Vec<Snowflake> = chunk.iter().map(|m| m.id.clone()).collect();
        match delete_bulk_batch(
            rest_client,
            lease,
            req.channel_id,
            &ids,
            req.expected_epoch,
            config.audit_log_reason.as_deref(),
        )? {
            None => {
                outcome.deleted_count += ids.len();
                outcome.bulk_deleted_count += ids.len();
            }
            Some(failure) => {
                outcome.failed_count += ids.len();
                outcome.failures.push(failure);
            }
        }

        emit_progress(
            &mut on_progress,
            lease,
            req.channel_id,
            PurgePhase::DeletingBulk,
            &outcome,
            control.is_paused(),
        );
    }

    // Phase 2b: Trailing `<14d` singleton (if any) + all `>=14d` throttled single deletes.
    let all_single: Vec<&DiscordMessage> = deferred_single.into_iter().chain(single_msgs).collect();

    for (idx, msg) in all_single.iter().enumerate() {
        if control.wait_if_paused(rest_client.clock(), config.pause_poll_interval) {
            outcome.cancelled = true;
            emit_progress(
                &mut on_progress,
                lease,
                req.channel_id,
                PurgePhase::Cancelled,
                &outcome,
                false,
            );
            return Ok(outcome);
        }

        if idx > 0 && !config.single_delete_delay.is_zero() {
            rest_client.clock().sleep(config.single_delete_delay);
            if control.is_cancelled() {
                outcome.cancelled = true;
                emit_progress(
                    &mut on_progress,
                    lease,
                    req.channel_id,
                    PurgePhase::Cancelled,
                    &outcome,
                    false,
                );
                return Ok(outcome);
            }
        }

        match delete_single_message(
            rest_client,
            lease,
            req.channel_id,
            &msg.id,
            req.expected_epoch,
            config.audit_log_reason.as_deref(),
        )? {
            None => {
                outcome.deleted_count += 1;
                outcome.single_deleted_count += 1;
            }
            Some(failure) => {
                outcome.failed_count += 1;
                outcome.failures.push(failure);
            }
        }

        emit_progress(
            &mut on_progress,
            lease,
            req.channel_id,
            PurgePhase::DeletingSingle,
            &outcome,
            control.is_paused(),
        );
    }

    emit_progress(
        &mut on_progress,
        lease,
        req.channel_id,
        PurgePhase::Completed,
        &outcome,
        false,
    );

    Ok(outcome)
}
