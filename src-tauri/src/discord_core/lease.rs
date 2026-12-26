//! Exclusive single-active `ContextLease` runtime firewall and active-operation close guard.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - At most one `ContextLease` may be active at any time (`"One Safe Open"`).
//! - Only `LeaseManager` can mint a `ContextLease`, ensuring strictly monotonic `lease_epoch`
//!   progression on both open and close (zero wraparound via `checked_add`).
//! - The bot token lives solely inside a `Zeroizing<String>` buffer that zeroes heap memory on
//!   drop and is always redacted in `Debug` output.
//! - Every guild-scoped request must pass `FirewallViolation` checks against the active lease's
//!   `lease_epoch` and `guild_id` (and optionally `context_id`).
//! - Closing a safe while `ScanningPreview`, `HarvestingMedia`, or `PurgingMessages` is active
//!   fails closed with `LeaseError::CloseBlocked` until the operation completes/drains.

use crate::discord_core::vault_registry::{
    IndexStore, KeyringStore, ServerVault, Snowflake, VaultError, VaultRegistry,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use zeroize::Zeroizing;

/// Long-running data-plane operation that blocks `close_lease` until completed or drained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveOperationKind {
    ScanningPreview,
    HarvestingMedia,
    PurgingMessages,
}

impl fmt::Display for ActiveOperationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::ScanningPreview => "scanning_preview",
            Self::HarvestingMedia => "harvesting_media",
            Self::PurgingMessages => "purging_messages",
        };
        f.write_str(label)
    }
}

/// Non-secret handle representing an in-flight operation registered against an active lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationToken {
    pub id: u64,
    pub kind: ActiveOperationKind,
    pub lease_epoch: u64,
    pub guild_id: Snowflake,
}

/// Internal tracking record for the active blocking operation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveOperation {
    id: u64,
    kind: ActiveOperationKind,
    lease_epoch: u64,
    guild_id: Snowflake,
    cancel_requested: bool,
}

/// Non-secret metadata snapshot of the currently active server vault lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeaseSnapshot {
    pub context_id: String,
    pub guild_id: Snowflake,
    pub bot_app_id: Snowflake,
    pub lease_epoch: u64,
    pub active_operation: Option<ActiveOperationKind>,
    pub cancel_requested: bool,
}

/// Non-secret confirmation emitted after a lease is closed and its secret buffer dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClosedLeaseReceipt {
    pub context_id: String,
    pub guild_id: Snowflake,
    pub previous_epoch: u64,
    pub next_epoch: u64,
}

/// Fail-closed Server Context Firewall violation errors (never contains secret material).
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FirewallViolation {
    #[error("operation rejected: no server vault lease is currently active")]
    Unleased,

    #[error(
        "stale lease_epoch rejected: active epoch is {active_epoch}, received {attempted_epoch}"
    )]
    StaleEpoch {
        active_epoch: u64,
        attempted_epoch: u64,
    },

    #[error(
        "foreign context_id rejected: active lease is bound to context '{active_context_id}', received '{attempted_context_id}'"
    )]
    ForeignContext {
        active_context_id: String,
        attempted_context_id: String,
    },

    #[error(
        "foreign guild_id rejected: active lease is bound to guild '{active_guild_id}', received '{attempted_guild_id}'"
    )]
    ForeignGuild {
        active_guild_id: String,
        attempted_guild_id: String,
    },
}

/// Errors returned by `LeaseManager` lifecycle and active-operation guard transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LeaseError {
    #[error(transparent)]
    Firewall(#[from] FirewallViolation),

    #[error(
        "cannot open vault '{requested_context_id}': lease already active for context '{active_context_id}' (guild '{active_guild_id}', epoch {active_epoch})"
    )]
    LeaseAlreadyActive {
        active_context_id: String,
        active_guild_id: String,
        active_epoch: u64,
        requested_context_id: String,
    },

    #[error(
        "cannot close safe for context '{context_id}' (guild '{guild_id}', epoch {lease_epoch}) while '{operation}' is active (cancel_requested={cancel_requested})"
    )]
    CloseBlocked {
        operation: ActiveOperationKind,
        context_id: String,
        guild_id: String,
        lease_epoch: u64,
        cancel_requested: bool,
    },

    #[error("cannot start '{requested}' while '{active}' is already running")]
    OperationAlreadyActive {
        active: ActiveOperationKind,
        requested: ActiveOperationKind,
    },

    #[error("operation token {token_id} ({token_kind}) does not match the active operation")]
    InvalidOperationToken {
        token_id: u64,
        token_kind: ActiveOperationKind,
    },

    #[error("bot token must not be empty when opening a context lease")]
    EmptyToken,

    #[error("context_id must not be empty when opening a context lease")]
    EmptyContextId,

    #[error("monotonic lease_epoch counter exhausted")]
    EpochExhausted,

    #[error("monotonic operation id counter exhausted")]
    OperationIdExhausted,

    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Immutable, non-cloneable capability bound to a single Discord server vault.
///
/// The hydrated bot token is wrapped in `Zeroizing<String>` so heap bytes are wiped on drop,
/// and `Debug` always redacts the token value.
pub struct ContextLease {
    context_id: String,
    guild_id: Snowflake,
    bot_app_id: Snowflake,
    lease_epoch: u64,
    bot_token: Zeroizing<String>,
}

impl fmt::Debug for ContextLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextLease")
            .field("context_id", &self.context_id)
            .field("guild_id", &self.guild_id)
            .field("bot_app_id", &self.bot_app_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("bot_token", &"[REDACTED]")
            .finish()
    }
}

impl ContextLease {
    /// Returns the enrolled vault `context_id` bound to this lease.
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns the unique Discord `guild_id` bound to this lease.
    pub fn guild_id(&self) -> &Snowflake {
        &self.guild_id
    }

    /// Returns the Discord `bot_app_id` bound to this lease.
    pub fn bot_app_id(&self) -> &Snowflake {
        &self.bot_app_id
    }

    /// Returns the monotonic `lease_epoch` assigned when this lease was opened.
    pub fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }

    /// Returns the hydrated bot token strictly for authorized REST requests.
    pub fn bot_token(&self) -> &str {
        self.bot_token.as_str()
    }

    /// Returns a non-secret snapshot suitable for UI/IPC reporting.
    pub fn snapshot(
        &self,
        active_operation: Option<ActiveOperationKind>,
        cancel_requested: bool,
    ) -> LeaseSnapshot {
        LeaseSnapshot {
            context_id: self.context_id.clone(),
            guild_id: self.guild_id.clone(),
            bot_app_id: self.bot_app_id.clone(),
            lease_epoch: self.lease_epoch,
            active_operation,
            cancel_requested,
        }
    }

    /// Rejects any `lease_epoch` that does not exactly match this lease.
    pub fn verify_epoch(&self, expected_epoch: u64) -> Result<(), FirewallViolation> {
        if expected_epoch != self.lease_epoch {
            return Err(FirewallViolation::StaleEpoch {
                active_epoch: self.lease_epoch,
                attempted_epoch: expected_epoch,
            });
        }
        Ok(())
    }

    /// Rejects any `context_id` that does not exactly match this lease.
    pub fn verify_context(&self, expected_context_id: &str) -> Result<(), FirewallViolation> {
        if expected_context_id != self.context_id {
            return Err(FirewallViolation::ForeignContext {
                active_context_id: self.context_id.clone(),
                attempted_context_id: expected_context_id.to_string(),
            });
        }
        Ok(())
    }

    /// Rejects any `guild_id` that does not exactly match this lease.
    pub fn verify_guild(&self, target_guild_id: &Snowflake) -> Result<(), FirewallViolation> {
        if target_guild_id != &self.guild_id {
            return Err(FirewallViolation::ForeignGuild {
                active_guild_id: self.guild_id.to_string(),
                attempted_guild_id: target_guild_id.to_string(),
            });
        }
        Ok(())
    }

    /// Enforces `lease_epoch` and `guild_id` binding for any server-scoped operation.
    pub fn verify_request(
        &self,
        target_guild_id: &Snowflake,
        expected_epoch: u64,
    ) -> Result<(), FirewallViolation> {
        self.verify_epoch(expected_epoch)?;
        self.verify_guild(target_guild_id)
    }

    /// Enforces full `(context_id, guild_id, lease_epoch)` binding.
    pub fn verify_bound(
        &self,
        expected_context_id: &str,
        target_guild_id: &Snowflake,
        expected_epoch: u64,
    ) -> Result<(), FirewallViolation> {
        self.verify_epoch(expected_epoch)?;
        self.verify_context(expected_context_id)?;
        self.verify_guild(target_guild_id)
    }
}

/// Exclusive single-active lease coordinator enforcing monotonic epochs and close guards.
#[derive(Debug, Default)]
pub struct LeaseManager {
    current_epoch: u64,
    next_operation_id: u64,
    active: Option<Arc<ContextLease>>,
    active_operation: Option<ActiveOperation>,
    in_flight_tasks: usize,
}

impl LeaseManager {
    /// Creates a new idle manager starting at epoch `0` with no active lease.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the latest monotonic `lease_epoch` (advances on both open and close).
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Returns `true` when a server vault lease is currently open.
    pub fn is_leased(&self) -> bool {
        self.active.is_some()
    }

    /// Returns `true` when a blocking scan/harvest/purge operation is running.
    pub fn has_active_operation(&self) -> bool {
        self.active_operation.is_some()
    }

    /// Returns `true` if the active operation has a pending cancellation request.
    pub fn is_cancel_requested(&self) -> bool {
        self.active_operation
            .as_ref()
            .is_some_and(|op| op.cancel_requested)
    }

    /// Returns a non-secret snapshot of the active lease, if one is open.
    pub fn active_snapshot(&self) -> Option<LeaseSnapshot> {
        self.active.as_ref().map(|lease| {
            let (kind, cancel_requested) = match &self.active_operation {
                Some(op) => (Some(op.kind), op.cancel_requested),
                None => (None, false),
            };
            lease.snapshot(kind, cancel_requested)
        })
    }

    /// Borrows the active `ContextLease`, failing closed with `Unleased` if closed.
    pub fn active_lease(&self) -> Result<&ContextLease, FirewallViolation> {
        self.active.as_deref().ok_or(FirewallViolation::Unleased)
    }

    /// Returns the number of transient in-flight tasks currently holding a cloned `Arc<ContextLease>`.
    pub fn in_flight_tasks(&self) -> usize {
        self.in_flight_tasks
    }

    /// Clones a shared handle to the active `ContextLease` after verifying `expected_epoch`,
    /// incrementing the in-flight task counter so `close_lease` can drain all secret-bearing
    /// handles before reporting zeroization.
    pub fn acquire_lease_handle(
        &mut self,
        expected_epoch: u64,
    ) -> Result<Arc<ContextLease>, FirewallViolation> {
        let lease = self.active.as_ref().ok_or(FirewallViolation::Unleased)?;
        lease.verify_epoch(expected_epoch)?;
        self.in_flight_tasks = self.in_flight_tasks.saturating_add(1);
        Ok(Arc::clone(lease))
    }

    /// Releases one transient `Arc<ContextLease>` task handle acquired via `acquire_lease_handle`.
    pub fn release_lease_handle(&mut self) {
        self.in_flight_tasks = self.in_flight_tasks.saturating_sub(1);
    }

    /// Returns `true` when `active` has no outstanding external `Arc` clones or in-flight tasks.
    pub fn is_lease_exclusive(&self) -> bool {
        self.in_flight_tasks == 0
            && self
                .active
                .as_ref()
                .is_none_or(|arc| Arc::strong_count(arc) == 1)
    }

    /// Clones a shared handle to the active `ContextLease` so callers can drop the
    /// `LeaseManager` mutex before blocking I/O while keeping `close_lease` guarded by
    /// an active `OperationToken`.
    pub fn active_lease_arc(&self) -> Result<Arc<ContextLease>, FirewallViolation> {
        self.active
            .as_ref()
            .map(Arc::clone)
            .ok_or(FirewallViolation::Unleased)
    }

    /// Verifies that a lease is active and matches `(guild_id, lease_epoch)`.
    pub fn verify_active_request(
        &self,
        target_guild_id: &Snowflake,
        expected_epoch: u64,
    ) -> Result<&ContextLease, FirewallViolation> {
        let lease = self.active_lease()?;
        lease.verify_request(target_guild_id, expected_epoch)?;
        Ok(lease)
    }

    /// Verifies that a lease is active and matches `(context_id, guild_id, lease_epoch)`.
    pub fn verify_active_bound(
        &self,
        expected_context_id: &str,
        target_guild_id: &Snowflake,
        expected_epoch: u64,
    ) -> Result<&ContextLease, FirewallViolation> {
        let lease = self.active_lease()?;
        lease.verify_bound(expected_context_id, target_guild_id, expected_epoch)?;
        Ok(lease)
    }

    /// Opens an exclusive lease for `vault` using an already-hydrated `Zeroizing<String>` token.
    ///
    /// Fails closed if another lease is already active, if `context_id` or `bot_token` is empty,
    /// or if the epoch counter is exhausted.
    pub fn open_lease(
        &mut self,
        vault: &ServerVault,
        bot_token: Zeroizing<String>,
    ) -> Result<LeaseSnapshot, LeaseError> {
        if let Some(existing) = &self.active {
            return Err(LeaseError::LeaseAlreadyActive {
                active_context_id: existing.context_id.clone(),
                active_guild_id: existing.guild_id.to_string(),
                active_epoch: existing.lease_epoch,
                requested_context_id: vault.context_id.clone(),
            });
        }
        if vault.context_id.is_empty() {
            return Err(LeaseError::EmptyContextId);
        }
        if bot_token.is_empty() {
            return Err(LeaseError::EmptyToken);
        }

        // Defense in depth: re-validate Snowflakes even for externally supplied ServerVault values.
        let guild_id = Snowflake::parse(vault.guild_id.as_str())?;
        let bot_app_id = Snowflake::parse(vault.bot_app_id.as_str())?;
        let next_epoch = self
            .current_epoch
            .checked_add(1)
            .ok_or(LeaseError::EpochExhausted)?;

        let lease = ContextLease {
            context_id: vault.context_id.clone(),
            guild_id,
            bot_app_id,
            lease_epoch: next_epoch,
            bot_token,
        };
        let snapshot = lease.snapshot(None, false);
        self.current_epoch = next_epoch;
        self.active = Some(Arc::new(lease));
        self.active_operation = None;
        Ok(snapshot)
    }

    /// Lazily reads a single vault credential from `registry` and opens an exclusive lease.
    ///
    /// Checks exclusivity **before** reading from the OS Keyring so a rejected duplicate open
    /// performs zero credential reads.
    pub fn open_from_registry<K: KeyringStore, I: IndexStore>(
        &mut self,
        registry: &VaultRegistry<K, I>,
        context_id: &str,
    ) -> Result<LeaseSnapshot, LeaseError> {
        if let Some(existing) = &self.active {
            return Err(LeaseError::LeaseAlreadyActive {
                active_context_id: existing.context_id.clone(),
                active_guild_id: existing.guild_id.to_string(),
                active_epoch: existing.lease_epoch,
                requested_context_id: context_id.to_string(),
            });
        }

        let (vault, secret) = registry.read_secret_for_vault(context_id)?;
        self.open_lease(&vault, secret)
    }

    /// Registers a blocking scan/harvest/purge operation against the active lease.
    ///
    /// While registered, `close_lease` fails closed with `LeaseError::CloseBlocked`.
    pub fn begin_operation(
        &mut self,
        kind: ActiveOperationKind,
        target_guild_id: &Snowflake,
        expected_epoch: u64,
    ) -> Result<OperationToken, LeaseError> {
        let lease = self.verify_active_request(target_guild_id, expected_epoch)?;
        if let Some(active_op) = &self.active_operation {
            return Err(LeaseError::OperationAlreadyActive {
                active: active_op.kind,
                requested: kind,
            });
        }

        let id = self
            .next_operation_id
            .checked_add(1)
            .ok_or(LeaseError::OperationIdExhausted)?;
        let guild_id = lease.guild_id.clone();
        let lease_epoch = lease.lease_epoch;

        self.next_operation_id = id;
        self.active_operation = Some(ActiveOperation {
            id,
            kind,
            lease_epoch,
            guild_id: guild_id.clone(),
            cancel_requested: false,
        });

        Ok(OperationToken {
            id,
            kind,
            lease_epoch,
            guild_id,
        })
    }

    /// Signals cancellation for the active operation without releasing the close guard.
    ///
    /// Returns `Ok(true)` if an active operation was flagged, or `Ok(false)` if idle.
    pub fn request_cancel(&mut self, expected_epoch: u64) -> Result<bool, LeaseError> {
        let lease = self.active_lease()?;
        lease.verify_epoch(expected_epoch)?;
        if let Some(op) = self.active_operation.as_mut() {
            op.cancel_requested = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// Marks the active operation completed/drained so `close_lease` may proceed.
    pub fn finish_operation(&mut self, token: &OperationToken) -> Result<(), LeaseError> {
        let lease = self.active_lease()?;
        lease.verify_request(&token.guild_id, token.lease_epoch)?;

        let matches_active = self.active_operation.as_ref().is_some_and(|op| {
            op.id == token.id
                && op.kind == token.kind
                && op.lease_epoch == token.lease_epoch
                && op.guild_id == token.guild_id
        });
        if !matches_active {
            return Err(LeaseError::InvalidOperationToken {
                token_id: token.id,
                token_kind: token.kind,
            });
        }

        self.active_operation = None;
        Ok(())
    }

    /// Closes the active lease, bumps `lease_epoch`, and drops the `Zeroizing<String>` secret.
    ///
    /// Fails closed with `CloseBlocked` if any scan/harvest/purge operation is still running,
    /// or `FirewallViolation::Unleased` if no lease is open.
    pub fn close_lease(&mut self) -> Result<ClosedLeaseReceipt, LeaseError> {
        let lease = self.active.as_ref().ok_or(FirewallViolation::Unleased)?;
        if let Some(op) = &self.active_operation {
            return Err(LeaseError::CloseBlocked {
                operation: op.kind,
                context_id: lease.context_id.clone(),
                guild_id: lease.guild_id.to_string(),
                lease_epoch: lease.lease_epoch,
                cancel_requested: op.cancel_requested,
            });
        }

        let next_epoch = self
            .current_epoch
            .checked_add(1)
            .ok_or(LeaseError::EpochExhausted)?;
        let dropped = self.active.take().ok_or(FirewallViolation::Unleased)?;
        let receipt = ClosedLeaseReceipt {
            context_id: dropped.context_id.clone(),
            guild_id: dropped.guild_id.clone(),
            previous_epoch: dropped.lease_epoch,
            next_epoch,
        };
        // Explicit drop zeroes the inner `Zeroizing<String>` buffer immediately.
        drop(dropped);
        self.current_epoch = next_epoch;
        Ok(receipt)
    }

    /// Closes the active lease only if the caller holds the current `lease_epoch`.
    pub fn close_lease_for_epoch(
        &mut self,
        expected_epoch: u64,
    ) -> Result<ClosedLeaseReceipt, LeaseError> {
        let lease = self.active_lease()?;
        lease.verify_epoch(expected_epoch)?;
        self.close_lease()
    }
}
