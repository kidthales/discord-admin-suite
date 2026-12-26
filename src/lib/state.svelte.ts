import {
  clearEnrollmentCandidate,
  closeVaultLease,
  confirmEnrollmentGuild,
  executeChannelPurge,
  exportAuditLog,
  fetchAuditLog,
  fetchGuildChannelTree,
  forgetVault,
  harvestChannelMedia,
  listVaults,
  normalizeIpcError,
  openVaultLease,
  pauseActivePurge,
  probeKeyring,
  recheckEnrollmentIntent,
  refreshEnrollmentGuilds,
  requestLeaseCancel,
  resumeActivePurge,
  rotateVaultToken,
  scanChannelMessages,
  updateVaultFolders,
  validateTokenShape,
  verifyEnrollmentCandidate,
  verifyHarvestDirectoryWritable,
  type AppInfo,
  type AuditActionCategory,
  type AuditActorOption,
  type AuditExportFormat,
  type AuditExportReceipt,
  type DecodedAuditEntry,
  type EnrollmentCandidateSnapshot,
  type GuildChannelTree,
  type HarvestProgress,
  type IpcError,
  type LeaseSnapshot,
  type PurgeProgress,
  type ServerVault,
} from "./ipc";
import {
  filterAuditEntries,
  flattenChannelTreeChannels,
} from "./audit";
import { guildLast4 } from "./accent";
import {
  MAX_AUDIT_LOG_REASON_LENGTH,
  getExecutionModeOption,
  isExecutionModeDestructive,
  isUnlockPhraseValid,
  type ExecutionJobState,
  type ExecutionMode,
} from "./execution";
import {
  buildBackendMessageFilter,
  createDefaultWorkbenchFilters,
  discordMessageToPreviewItem,
  filterPreviewMessages,
  getMatchingAttachments,
  isMessageSpared,
  previewItemToDiscordMessage,
  type MessagePreviewItem,
  type WorkbenchFilters,
} from "./workbench";

export type { AppInfo } from "./ipc";

export type EnrollmentDoor = "choose" | "create_bot" | "paste_token";
export type EnrollmentStep = "guide" | "token" | "confirm";

export type MaintenanceModalState =
  | { kind: "none" }
  | { kind: "rotate"; contextId: string; guildName: string; guildId: string }
  | {
      kind: "folders";
      contextId: string;
      guildName: string;
      guildId: string;
      harvestFolderName: string;
      harvestBaseDir: string;
      auditExportDir: string;
    }
  | {
      kind: "forget";
      contextId: string;
      guildName: string;
      guildId: string;
      harvestFolderName: string;
    };

const DEFAULT_APP_NAME = "Discord Admin Suite";
const DEFAULT_APP_VERSION = "0.1.0";

class StudioState {
  appName = $state(DEFAULT_APP_NAME);
  appVersion = $state(DEFAULT_APP_VERSION);
  activeView = $state<"hallway" | "workbench">("hallway");

  vaults = $state<ServerVault[]>([]);
  vaultsLoaded = $state(false);
  activeLease = $state<LeaseSnapshot | null>(null);
  hallwayBusy = $state(false);
  hallwayError = $state<IpcError | null>(null);
  hallwayNotice = $state<string | null>(null);

  keyringStatus = $state<"unknown" | "available" | "unavailable">("unknown");
  keyringError = $state<string | null>(null);
  keyringTesting = $state(false);

  // Ephemeral UI-only map for vaults that failed reachability with `access_lost`.
  accessLostIds = $state<Record<string, string>>({});

  // Repeatable 2-door `+ Add Server` wizard state (zero secret persistence).
  wizardOpen = $state(false);
  wizardDoor = $state<EnrollmentDoor>("choose");
  wizardStep = $state<EnrollmentStep>("guide");
  wizardBusy = $state(false);
  wizardError = $state<IpcError | null>(null);
  candidate = $state<EnrollmentCandidateSnapshot | null>(null);
  selectedGuildId = $state("");

  // Per-vault maintenance modal state.
  maintenance = $state<MaintenanceModalState>({ kind: "none" });
  maintenanceBusy = $state(false);
  maintenanceError = $state<IpcError | null>(null);

  // Single-Safe Server Workspace state (wiped completely on Close Safe).
  channelTree = $state<GuildChannelTree | null>(null);
  channelsLoading = $state(false);
  channelsError = $state<IpcError | null>(null);
  selectedChannelId = $state<string | null>(null);
  selectedThreadId = $state<string | null>(null);
  botUsername = $state<string | null>(null);
  previewMessages = $state<MessagePreviewItem[]>([]);
  sparedMessageIds = $state<string[]>([]);
  workbenchFilters = $state<WorkbenchFilters>(createDefaultWorkbenchFilters());
  protectPinnedUnlocked = $state(false);
  advancedDrawerOpen = $state(false);
  scanLoading = $state(false);
  scanLoadingMore = $state(false);
  scanError = $state<IpcError | null>(null);
  scanNextBefore = $state<string | null>(null);
  scanExhausted = $state(false);
  scanPagesFetched = $state(0);
  closeSafeConfirmPending = $state(false);
  workspaceClosing = $state(false);
  workspaceError = $state<IpcError | null>(null);
  staleEventCount = $state(0);

  // Execution & Confirmation Modal state (MVP 4, wiped on Close Safe).
  executionModalOpen = $state(false);
  executionMode = $state<ExecutionMode>("download_then_purge");
  executionJob = $state<ExecutionJobState | null>(null);
  executionBusy = $state(false);

  // Lease-scoped Audit Log tab state (wiped completely on Close Safe).
  workspaceTab = $state<"channels" | "audit_log">("channels");
  auditEntries = $state<DecodedAuditEntry[]>([]);
  auditActors = $state<AuditActorOption[]>([]);
  auditSelectedCategory = $state<AuditActionCategory>("all");
  auditSelectedActorId = $state("");
  auditNextBefore = $state<string | null>(null);
  auditHasMore = $state(false);
  auditLoading = $state(false);
  auditLoadingMore = $state(false);
  auditError = $state<IpcError | null>(null);
  auditLoaded = $state(false);
  auditExporting = $state(false);
  auditExportReceipt = $state<AuditExportReceipt | null>(null);
  auditExportError = $state<IpcError | null>(null);

  statusLabel = $derived(
    this.activeView === "hallway" ? "Vault Hallway" : "Workbench"
  );

  hasUnavailableKeyring = $derived(this.keyringStatus === "unavailable");

  activeVault = $derived(
    this.activeLease
      ? this.vaults.find((v) => v.context_id === this.activeLease?.context_id) ??
          null
      : null
  );

  isJobActive = $derived(
    this.activeLease !== null && this.activeLease.active_operation !== null
  );

  canCloseSafe = $derived(
    this.activeLease !== null && !this.isJobActive && !this.workspaceClosing
  );

  setAppInfo(info: AppInfo): void {
    this.appName = info.name;
    this.appVersion = info.version;
  }

  private handlePossibleKeyringError(err: IpcError): void {
    if (err.code === "keyring_unavailable") {
      this.keyringStatus = "unavailable";
      this.keyringError = err.message;
    }
  }

  /**
   * Zero-secret cold boot: invokes ONLY `list_vaults` (0 OS Keyring reads / 0 network calls).
   */
  async loadVaults(): Promise<void> {
    this.hallwayBusy = true;
    this.hallwayError = null;
    try {
      this.vaults = await listVaults();
      this.vaultsLoaded = true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.hallwayError = ipcErr;
    } finally {
      this.hallwayBusy = false;
    }
  }

  async retestKeyring(): Promise<boolean> {
    this.keyringTesting = true;
    this.keyringError = null;
    try {
      await probeKeyring();
      this.keyringStatus = "available";
      this.hallwayNotice = "OS credential store is available.";
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.keyringStatus = "unavailable";
      this.keyringError = ipcErr.message;
      return false;
    } finally {
      this.keyringTesting = false;
    }
  }

  async openSafe(contextId: string): Promise<boolean> {
    this.hallwayBusy = true;
    this.hallwayError = null;
    this.hallwayNotice = null;
    try {
      const lease = await openVaultLease(contextId);
      this.clearWorkspaceState();
      this.activeLease = lease;
      this.botUsername = lease.bot_username ?? null;
      const nextLost = { ...this.accessLostIds };
      delete nextLost[contextId];
      this.accessLostIds = nextLost;
      this.activeView = "workbench";
      void this.loadChannelTree();
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      if (ipcErr.code === "access_lost") {
        this.accessLostIds = {
          ...this.accessLostIds,
          [contextId]: ipcErr.message,
        };
      } else if (ipcErr.code === "credential_missing") {
        this.vaults = this.vaults.map((v) =>
          v.context_id === contextId
            ? { ...v, credential_status: "credential_missing" }
            : v
        );
      }
      this.hallwayError = ipcErr;
      return false;
    } finally {
      this.hallwayBusy = false;
    }
  }

  // ---- Single-Safe Server Workspace ----

  clearWorkspaceState(): void {
    this.channelTree = null;
    this.channelsLoading = false;
    this.channelsError = null;
    this.selectedChannelId = null;
    this.selectedThreadId = null;
    this.botUsername = null;
    this.previewMessages = [];
    this.sparedMessageIds = [];
    this.workbenchFilters = createDefaultWorkbenchFilters();
    this.protectPinnedUnlocked = false;
    this.advancedDrawerOpen = false;
    this.scanLoading = false;
    this.scanLoadingMore = false;
    this.scanError = null;
    this.scanNextBefore = null;
    this.scanExhausted = false;
    this.scanPagesFetched = 0;
    this.closeSafeConfirmPending = false;
    this.workspaceClosing = false;
    this.workspaceError = null;
    this.staleEventCount = 0;
    this.executionModalOpen = false;
    this.executionMode = "download_then_purge";
    this.executionJob = null;
    this.executionBusy = false;
    this.workspaceTab = "channels";
    this.auditEntries = [];
    this.auditActors = [];
    this.auditSelectedCategory = "all";
    this.auditSelectedActorId = "";
    this.auditNextBefore = null;
    this.auditHasMore = false;
    this.auditLoading = false;
    this.auditLoadingMore = false;
    this.auditError = null;
    this.auditLoaded = false;
    this.auditExporting = false;
    this.auditExportReceipt = null;
    this.auditExportError = null;
  }

  // ---- Lease-Scoped Audit Log Tab ----

  setWorkspaceTab(tab: "channels" | "audit_log"): void {
    this.workspaceTab = tab;
    if (
      tab === "audit_log" &&
      this.activeLease &&
      !this.auditLoaded &&
      !this.auditLoading
    ) {
      void this.loadAuditLog();
    }
  }

  async loadAuditLog(options?: { append?: boolean }): Promise<boolean> {
    const lease = this.activeLease;
    if (!lease) return false;
    const append = options?.append === true;
    const expectedEpoch = lease.lease_epoch;
    const expectedGuildId = lease.guild_id;

    if (append) {
      if (!this.auditHasMore || !this.auditNextBefore || this.auditLoadingMore) {
        return false;
      }
      this.auditLoadingMore = true;
    } else {
      this.auditLoading = true;
      this.auditExportReceipt = null;
      this.auditExportError = null;
    }
    this.auditError = null;

    try {
      const page = await fetchAuditLog({
        expected_epoch: expectedEpoch,
        user_id: this.auditSelectedActorId || null,
        category:
          this.auditSelectedCategory === "all"
            ? null
            : this.auditSelectedCategory,
        before: append ? this.auditNextBefore : null,
        guild_channels: flattenChannelTreeChannels(this.channelTree),
      });

      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId ||
        page.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return false;
      }

      if (append) {
        const seenIds = new Set(this.auditEntries.map((e) => e.id));
        const mergedEntries = [...this.auditEntries];
        for (const entry of page.entries) {
          if (!seenIds.has(entry.id)) {
            seenIds.add(entry.id);
            mergedEntries.push(entry);
          }
        }
        this.auditEntries = mergedEntries;

        const actorMap = new Map(this.auditActors.map((a) => [a.id, a]));
        for (const actor of page.actors) {
          actorMap.set(actor.id, actor);
        }
        this.auditActors = Array.from(actorMap.values()).sort((a, b) =>
          a.display_name.localeCompare(b.display_name)
        );
      } else {
        this.auditEntries = page.entries;
        this.auditActors = page.actors;
      }

      this.auditNextBefore = page.next_before;
      this.auditHasMore = page.has_more;
      this.auditLoaded = true;
      return true;
    } catch (err) {
      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return false;
      }
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.auditError = ipcErr;
      return false;
    } finally {
      if (
        this.activeLease &&
        this.activeLease.lease_epoch === expectedEpoch &&
        this.activeLease.guild_id === expectedGuildId
      ) {
        if (append) {
          this.auditLoadingMore = false;
        } else {
          this.auditLoading = false;
        }
      }
    }
  }

  async setAuditCategory(category: AuditActionCategory): Promise<boolean> {
    this.auditSelectedCategory = category;
    this.auditNextBefore = null;
    this.auditHasMore = false;
    return this.loadAuditLog({ append: false });
  }

  async setAuditActor(actorId: string): Promise<boolean> {
    this.auditSelectedActorId = actorId;
    this.auditNextBefore = null;
    this.auditHasMore = false;
    return this.loadAuditLog({ append: false });
  }

  async loadMoreAuditLog(): Promise<boolean> {
    return this.loadAuditLog({ append: true });
  }

  async exportAuditLogAs(
    format: AuditExportFormat
  ): Promise<AuditExportReceipt | null> {
    const lease = this.activeLease;
    if (!lease || this.auditExporting) return null;
    const expectedEpoch = lease.lease_epoch;
    const expectedGuildId = lease.guild_id;

    const entriesToExport = filterAuditEntries(
      this.auditEntries,
      this.auditSelectedCategory,
      this.auditSelectedActorId
    );
    if (entriesToExport.length === 0) return null;

    this.auditExporting = true;
    this.auditExportReceipt = null;
    this.auditExportError = null;

    try {
      const receipt = await exportAuditLog({
        expected_epoch: expectedEpoch,
        format,
        filters: {
          user_id: this.auditSelectedActorId || null,
          category:
            this.auditSelectedCategory === "all"
              ? null
              : this.auditSelectedCategory,
          before: null,
        },
        entries: entriesToExport,
      });

      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId ||
        receipt.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return null;
      }

      this.auditExportReceipt = receipt;
      return receipt;
    } catch (err) {
      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return null;
      }
      const ipcErr = normalizeIpcError(err);
      this.auditExportError = ipcErr;
      return null;
    } finally {
      if (
        this.activeLease &&
        this.activeLease.lease_epoch === expectedEpoch &&
        this.activeLease.guild_id === expectedGuildId
      ) {
        this.auditExporting = false;
      }
    }
  }

  // ---- Execution & Confirmation Modal (MVP 4) ----

  openExecutionModal(initialMode?: ExecutionMode): void {
    if (!this.activeLease) return;
    if (initialMode) {
      this.executionMode = initialMode;
    }
    this.executionModalOpen = true;
    this.workspaceError = null;
  }

  closeExecutionModal(): void {
    const job = this.executionJob;
    if (
      job &&
      (job.phase === "downloading" ||
        job.phase === "purging" ||
        job.phase === "paused" ||
        job.phase === "draining")
    ) {
      return;
    }
    this.executionModalOpen = false;
    if (job && (job.phase === "completed" || job.phase === "cancelled")) {
      this.executionJob = null;
    }
  }

  setExecutionMode(mode: ExecutionMode): void {
    this.executionMode = mode;
  }

  async scanChannel(options?: {
    channelId?: string;
    append?: boolean;
    maxPages?: number;
  }): Promise<boolean> {
    const lease = this.activeLease;
    const targetId =
      options?.channelId ?? this.selectedThreadId ?? this.selectedChannelId;
    if (!lease || !targetId) return false;

    const append = options?.append === true;
    const expectedEpoch = lease.lease_epoch;
    const expectedGuildId = lease.guild_id;

    if (append) {
      if (this.scanExhausted || !this.scanNextBefore || this.scanLoadingMore) {
        return false;
      }
      this.scanLoadingMore = true;
    } else {
      this.scanLoading = true;
      this.scanNextBefore = null;
      this.scanExhausted = false;
      this.scanPagesFetched = 0;
    }
    this.scanError = null;
    this.workspaceError = null;
    this.activeLease = {
      ...lease,
      active_operation: "scanning_preview",
      cancel_requested: false,
    };

    try {
      const result = await scanChannelMessages({
        expected_epoch: expectedEpoch,
        channel_id: targetId,
        before: append ? this.scanNextBefore : null,
        max_pages: options?.maxPages ?? 3,
        filter: buildBackendMessageFilter(this.workbenchFilters),
      });

      const currentTarget = this.selectedThreadId ?? this.selectedChannelId;
      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId ||
        result.lease_epoch !== expectedEpoch ||
        result.guild_id !== expectedGuildId ||
        result.channel_id !== targetId ||
        currentTarget !== targetId
      ) {
        this.staleEventCount += 1;
        return false;
      }

      const mapped = result.matched_messages.map((msg) =>
        discordMessageToPreviewItem(msg, result.matched_attachment_ids?.[msg.id])
      );

      if (append) {
        const seen = new Set(this.previewMessages.map((m) => m.id));
        const merged = [...this.previewMessages];
        for (const item of mapped) {
          if (!seen.has(item.id)) {
            seen.add(item.id);
            merged.push(item);
          }
        }
        this.previewMessages = merged;
        this.scanPagesFetched += result.pages_fetched;
      } else {
        this.previewMessages = mapped;
        this.sparedMessageIds = [];
        this.scanPagesFetched = result.pages_fetched;
      }

      this.scanNextBefore = result.next_before;
      this.scanExhausted = result.exhausted;
      return true;
    } catch (err) {
      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return false;
      }
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.scanError = ipcErr;
      return false;
    } finally {
      if (
        this.activeLease &&
        this.activeLease.lease_epoch === expectedEpoch &&
        this.activeLease.guild_id === expectedGuildId
      ) {
        this.scanLoading = false;
        this.scanLoadingMore = false;
        if (this.activeLease.active_operation === "scanning_preview") {
          this.activeLease = {
            ...this.activeLease,
            active_operation: null,
            cancel_requested: false,
          };
        }
      }
    }
  }

  async loadMoreScanMessages(channelId?: string): Promise<boolean> {
    return this.scanChannel({ channelId, append: true });
  }

  async startExecution(params: {
    mode: ExecutionMode;
    channelId: string;
    channelName: string;
    confirmText: string;
    auditLogReason: string;
    messages: readonly MessagePreviewItem[];
    sparedIds: readonly string[];
    protectPinned: boolean;
  }): Promise<boolean> {
    const lease = this.activeLease;
    if (!lease) {
      this.workspaceError = {
        code: "no_active_lease",
        message: "Open a server vault before starting an execution job.",
      };
      return false;
    }
    if (lease.active_operation !== null) {
      this.workspaceError = {
        code: "operation_already_active",
        message: `Another operation (${lease.active_operation}) is already active.`,
      };
      return false;
    }

    if (
      isExecutionModeDestructive(params.mode) &&
      !isUnlockPhraseValid(
        params.confirmText,
        lease.guild_id,
        params.channelName
      )
    ) {
      this.workspaceError = {
        code: "confirmation_mismatch",
        message: `Type ${guildLast4(lease.guild_id)}/#${params.channelName.replace(/^#/, "")} to unlock this destructive action.`,
      };
      return false;
    }

    const sparedSet = new Set(params.sparedIds);
    const targeted = params.messages.filter(
      (m) => !isMessageSpared(m, sparedSet, params.protectPinned)
    );
    if (targeted.length === 0) {
      this.workspaceError = {
        code: "no_targeted_messages",
        message: "At least one targeted message is required to execute.",
      };
      return false;
    }

    const option = getExecutionModeOption(params.mode);
    const expectedEpoch = lease.lease_epoch;
    const expectedGuildId = lease.guild_id;

    // Pre-flight writable-directory check before entering HarvestingMedia.
    if (option.downloads_media) {
      this.executionBusy = true;
      this.workspaceError = null;
      try {
        await verifyHarvestDirectoryWritable(expectedEpoch);
      } catch (err) {
        const ipcErr = normalizeIpcError(err);
        this.workspaceError = ipcErr;
        this.executionBusy = false;
        return false;
      }
    }

    // Scope attachment list to matched attachments for Download Media Only;
    // preserve 100% of attachments on a message prior to deleting it in Download Then Purge.
    const allowedAttachmentIds =
      params.mode === "download_only"
        ? targeted.flatMap((msg) =>
            getMatchingAttachments(msg, this.workbenchFilters).map((a) => a.id)
          )
        : null;

    const totalAttachments =
      allowedAttachmentIds !== null
        ? allowedAttachmentIds.length
        : targeted.reduce((sum, msg) => sum + msg.attachments.length, 0);

    const initialPhase: "downloading" | "purging" = option.downloads_media
      ? "downloading"
      : "purging";
    const activeOp = option.downloads_media
      ? "harvesting_media"
      : "purging_messages";
    const trimmedReason = params.auditLogReason
      .trim()
      .slice(0, MAX_AUDIT_LOG_REASON_LENGTH);

    this.workspaceError = null;
    this.executionMode = params.mode;
    this.executionModalOpen = true;
    this.executionBusy = false;
    this.executionJob = {
      mode: params.mode,
      phase: initialPhase,
      previous_phase: initialPhase,
      target_channel_id: params.channelId,
      target_channel_name: params.channelName.replace(/^#/, ""),
      guild_id: expectedGuildId,
      guild_name:
        this.activeVault?.guild_name ?? `Guild •${guildLast4(expectedGuildId)}`,
      guild_last4: guildLast4(expectedGuildId),
      lease_epoch: expectedEpoch,
      audit_log_reason: trimmedReason,
      total_messages: targeted.length,
      downloaded_messages: 0,
      purged_messages: 0,
      failed_messages: 0,
      total_attachments: totalAttachments,
      downloaded_attachments: 0,
      paused: false,
      cancel_requested: false,
      status_message: option.downloads_media
        ? "Phase 1: Downloading media attachments to locked archive folder…"
        : "Purging targeted messages in Discord…",
    };
    this.activeLease = {
      ...lease,
      active_operation: activeOp,
      cancel_requested: false,
    };

    const discordMessages = targeted.map(previewItemToDiscordMessage);

    try {
      if (params.mode === "download_only") {
        const outcome = await harvestChannelMedia({
          expected_epoch: expectedEpoch,
          channel_id: params.channelId,
          channel_name: params.channelName.replace(/^#/, ""),
          messages: discordMessages,
          allowed_attachment_ids: allowedAttachmentIds,
        });
        if (
          !this.activeLease ||
          this.activeLease.lease_epoch !== expectedEpoch ||
          this.activeLease.guild_id !== expectedGuildId
        ) {
          this.staleEventCount += 1;
          return false;
        }
        const finalPhase = outcome.cancelled ? "cancelled" : "completed";
        if (this.executionJob) {
          this.executionJob = {
            ...this.executionJob,
            phase: finalPhase,
            paused: false,
            downloaded_attachments:
              outcome.downloaded_count + outcome.skipped_count,
            downloaded_messages: outcome.cancelled
              ? this.executionJob.downloaded_messages
              : targeted.length,
            failed_messages: outcome.failed_count,
            cancel_requested: outcome.cancelled,
            status_message: outcome.cancelled
              ? "Media harvest cancelled and drained. Safe can now be closed."
              : `Harvest complete: ${outcome.downloaded_count} downloaded, ${outcome.skipped_count} skipped, ${outcome.failed_count} failed.`,
          };
        }
      } else {
        const outcome = await executeChannelPurge({
          expected_epoch: expectedEpoch,
          channel_id: params.channelId,
          channel_name: params.channelName.replace(/^#/, ""),
          confirmation_token: params.confirmText.trim(),
          messages: discordMessages,
          backup_before_purge: option.downloads_media,
          dry_run: false,
          allow_pinned: !params.protectPinned,
          audit_log_reason: trimmedReason || null,
        });
        if (
          !this.activeLease ||
          this.activeLease.lease_epoch !== expectedEpoch ||
          this.activeLease.guild_id !== expectedGuildId
        ) {
          this.staleEventCount += 1;
          return false;
        }
        const finalPhase = outcome.cancelled ? "cancelled" : "completed";
        if (this.executionJob) {
          this.executionJob = {
            ...this.executionJob,
            phase: finalPhase,
            paused: false,
            downloaded_attachments:
              outcome.archived_count + outcome.archived_skipped,
            purged_messages: outcome.deleted_count,
            failed_messages: outcome.failed_count,
            cancel_requested: outcome.cancelled,
            status_message: outcome.cancelled
              ? "Purge cancelled and drained. Safe can now be closed."
              : `Purge complete: ${outcome.deleted_count} deleted (${outcome.bulk_deleted_count} bulk, ${outcome.single_deleted_count} single), ${outcome.failed_count} failed.`,
          };
        }
      }

      if (
        this.activeLease &&
        this.activeLease.lease_epoch === expectedEpoch
      ) {
        this.activeLease = {
          ...this.activeLease,
          active_operation: null,
          cancel_requested: false,
        };
      }
      return true;
    } catch (err) {
      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return false;
      }
      const ipcErr = normalizeIpcError(err);
      this.workspaceError = ipcErr;
      if (this.executionJob) {
        this.executionJob = {
          ...this.executionJob,
          phase: "cancelled",
          paused: false,
          status_message: `${ipcErr.code}: ${ipcErr.message}`,
        };
      }
      this.activeLease = {
        ...this.activeLease,
        active_operation: null,
        cancel_requested: false,
      };
      return false;
    }
  }

  async pauseExecution(): Promise<boolean> {
    const lease = this.activeLease;
    const job = this.executionJob;
    if (
      !lease ||
      !job ||
      job.mode === "download_only" ||
      (job.phase !== "downloading" && job.phase !== "purging")
    ) {
      return false;
    }
    this.executionBusy = true;
    try {
      await pauseActivePurge(lease.lease_epoch);
      if (this.executionJob && this.executionJob.lease_epoch === lease.lease_epoch) {
        this.executionJob = {
          ...this.executionJob,
          previous_phase:
            this.executionJob.phase === "downloading" ||
            this.executionJob.phase === "purging"
              ? this.executionJob.phase
              : this.executionJob.previous_phase,
          phase: "paused",
          paused: true,
          status_message: "Paused. In-flight requests have settled.",
        };
      }
      return true;
    } catch (err) {
      this.workspaceError = normalizeIpcError(err);
      return false;
    } finally {
      this.executionBusy = false;
    }
  }

  async resumeExecution(): Promise<boolean> {
    const lease = this.activeLease;
    const job = this.executionJob;
    if (
      !lease ||
      !job ||
      job.mode === "download_only" ||
      job.phase !== "paused" ||
      job.cancel_requested
    ) {
      return false;
    }
    this.executionBusy = true;
    try {
      await resumeActivePurge(lease.lease_epoch);
      if (this.executionJob && this.executionJob.lease_epoch === lease.lease_epoch) {
        const resumed = this.executionJob.previous_phase;
        this.executionJob = {
          ...this.executionJob,
          phase: resumed,
          paused: false,
          status_message:
            resumed === "downloading"
              ? "Phase 1: Resumed downloading media attachments…"
              : "Phase 2: Resumed purging targeted messages…",
        };
        if (this.activeLease) {
          this.activeLease = {
            ...this.activeLease,
            active_operation:
              resumed === "downloading"
                ? "harvesting_media"
                : "purging_messages",
          };
        }
      }
      return true;
    } catch (err) {
      this.workspaceError = normalizeIpcError(err);
      return false;
    } finally {
      this.executionBusy = false;
    }
  }

  async cancelAndDrainExecution(): Promise<boolean> {
    const lease = this.activeLease;
    const job = this.executionJob;
    if (!lease || !job) return false;
    if (job.phase === "completed" || job.phase === "cancelled") return false;

    this.executionBusy = true;
    this.executionJob = {
      ...job,
      phase: "draining",
      paused: false,
      cancel_requested: true,
      status_message:
        "Cancel requested — draining in-flight requests safely before releasing the safe…",
    };
    this.activeLease = {
      ...lease,
      cancel_requested: true,
    };

    try {
      await requestLeaseCancel(lease.lease_epoch);
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.workspaceError = ipcErr;
      return false;
    } finally {
      this.executionBusy = false;
    }
  }

  async loadChannelTree(): Promise<boolean> {
    const lease = this.activeLease;
    if (!lease) return false;
    const expectedEpoch = lease.lease_epoch;
    const expectedGuildId = lease.guild_id;

    this.channelsLoading = true;
    this.channelsError = null;
    try {
      const tree = await fetchGuildChannelTree(expectedEpoch);
      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId ||
        tree.lease_epoch !== expectedEpoch ||
        tree.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return false;
      }
      this.channelTree = tree;
      if (tree.bot_username) {
        this.botUsername = tree.bot_username;
      }
      return true;
    } catch (err) {
      if (
        !this.activeLease ||
        this.activeLease.lease_epoch !== expectedEpoch ||
        this.activeLease.guild_id !== expectedGuildId
      ) {
        this.staleEventCount += 1;
        return false;
      }
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.channelsError = ipcErr;
      return false;
    } finally {
      if (
        this.activeLease &&
        this.activeLease.lease_epoch === expectedEpoch &&
        this.activeLease.guild_id === expectedGuildId
      ) {
        this.channelsLoading = false;
      }
    }
  }

  setPreviewMessages(messages: MessagePreviewItem[]): void {
    this.previewMessages = [...messages];
    this.sparedMessageIds = [];
  }

  updateWorkbenchFilters(patch: Partial<WorkbenchFilters>): void {
    const next: WorkbenchFilters = {
      ...this.workbenchFilters,
      ...patch,
    };
    // Enforce Protect Pinned safety lock: cannot be turned off while locked.
    if (!this.protectPinnedUnlocked) {
      next.protect_pinned = true;
    }
    this.workbenchFilters = next;
  }

  setProtectPinnedUnlocked(unlocked: boolean): void {
    this.protectPinnedUnlocked = unlocked;
    if (!unlocked && !this.workbenchFilters.protect_pinned) {
      this.workbenchFilters = {
        ...this.workbenchFilters,
        protect_pinned: true,
      };
    }
  }

  setAdvancedDrawerOpen(open: boolean): void {
    this.advancedDrawerOpen = open;
  }

  resetWorkbenchFilters(): void {
    this.protectPinnedUnlocked = false;
    this.workbenchFilters = createDefaultWorkbenchFilters();
  }

  toggleSpareMessage(messageId: string): void {
    const target = this.previewMessages.find((m) => m.id === messageId);
    if (!target) return;
    if (this.workbenchFilters.protect_pinned && target.pinned) return;

    if (this.sparedMessageIds.includes(messageId)) {
      this.sparedMessageIds = this.sparedMessageIds.filter((id) => id !== messageId);
    } else {
      this.sparedMessageIds = [...this.sparedMessageIds, messageId];
    }
  }

  spareAllShown(): void {
    const shown = filterPreviewMessages(
      this.previewMessages,
      this.workbenchFilters,
      this.sparedMessageIds
    );
    const merged = new Set(this.sparedMessageIds);
    for (const msg of shown) {
      merged.add(msg.id);
    }
    this.sparedMessageIds = Array.from(merged);
  }

  includeAllShown(): void {
    const shownIds = new Set(
      filterPreviewMessages(
        this.previewMessages,
        this.workbenchFilters,
        this.sparedMessageIds
      ).map((m) => m.id)
    );
    this.sparedMessageIds = this.sparedMessageIds.filter((id) => !shownIds.has(id));
  }

  selectChannel(channelId: string): void {
    this.selectedChannelId = channelId;
    this.selectedThreadId = null;
    this.protectPinnedUnlocked = false;
    this.workbenchFilters = createDefaultWorkbenchFilters();
    this.previewMessages = [];
    this.sparedMessageIds = [];
    this.scanNextBefore = null;
    this.scanExhausted = false;
    this.scanPagesFetched = 0;
    this.scanError = null;
    this.closeSafeConfirmPending = false;
  }

  selectThread(parentChannelId: string | null, threadId: string): void {
    this.selectedChannelId = parentChannelId;
    this.selectedThreadId = threadId;
    this.protectPinnedUnlocked = false;
    this.workbenchFilters = createDefaultWorkbenchFilters();
    this.previewMessages = [];
    this.sparedMessageIds = [];
    this.scanNextBefore = null;
    this.scanExhausted = false;
    this.scanPagesFetched = 0;
    this.scanError = null;
    this.closeSafeConfirmPending = false;
  }

  /**
   * `(lease_epoch, guild_id, channel_id)`-fenced handler for backend `"harvest_progress"` events.
   */
  handleHarvestProgress(progress: HarvestProgress): boolean {
    const lease = this.activeLease;
    const job = this.executionJob;
    if (!lease || !job) {
      this.staleEventCount += 1;
      return false;
    }
    if (
      progress.lease_epoch !== lease.lease_epoch ||
      progress.guild_id !== lease.guild_id ||
      progress.channel_id !== job.target_channel_id ||
      job.lease_epoch !== lease.lease_epoch
    ) {
      this.staleEventCount += 1;
      return false;
    }

    const doneAttachments = progress.completed_count + progress.skipped_count;
    this.executionJob = {
      ...job,
      phase: job.cancel_requested ? "draining" : "downloading",
      previous_phase: "downloading",
      downloaded_attachments: doneAttachments,
      total_attachments: Math.max(job.total_attachments, progress.total_attachments),
      failed_messages: progress.failed_count,
      status_message: `Downloading media: ${doneAttachments}/${progress.total_attachments} attachments (${progress.failed_count} failed)…`,
    };
    return true;
  }

  /**
   * `(lease_epoch, guild_id, channel_id)`-fenced handler for backend `"purge_progress"` events.
   */
  handlePurgeProgress(progress: PurgeProgress): boolean {
    const lease = this.activeLease;
    const job = this.executionJob;
    if (!lease || !job) {
      this.staleEventCount += 1;
      return false;
    }
    if (
      progress.lease_epoch !== lease.lease_epoch ||
      progress.guild_id !== lease.guild_id ||
      progress.channel_id !== job.target_channel_id ||
      job.lease_epoch !== lease.lease_epoch
    ) {
      this.staleEventCount += 1;
      return false;
    }

    let nextPhase: ExecutionJobState["phase"] = job.phase;
    let statusMsg = job.status_message;
    if (progress.paused) {
      nextPhase = "paused";
      statusMsg = "Paused. In-flight requests have settled.";
    } else if (progress.phase === "archiving_media") {
      nextPhase = job.cancel_requested ? "draining" : "downloading";
      statusMsg = `Phase 1: Archiving media (${progress.archived_count + progress.archived_skipped} processed)…`;
    } else if (
      progress.phase === "deleting_bulk" ||
      progress.phase === "deleting_single"
    ) {
      nextPhase = job.cancel_requested ? "draining" : "purging";
      statusMsg = `Phase 2: Purging messages (${progress.deleted_count}/${progress.total_messages})…`;
    } else if (progress.phase === "completed") {
      nextPhase = "completed";
      statusMsg = "Execution complete. Safe can now be closed.";
    } else if (progress.phase === "cancelled" || progress.phase === "aborted") {
      nextPhase = "cancelled";
      statusMsg = "Execution cancelled and drained. Safe can now be closed.";
    }

    const nextPrev =
      nextPhase === "downloading" || nextPhase === "purging"
        ? nextPhase
        : job.previous_phase;

    this.executionJob = {
      ...job,
      phase: nextPhase,
      previous_phase: nextPrev,
      downloaded_attachments:
        progress.archived_count + progress.archived_skipped,
      purged_messages: progress.deleted_count,
      failed_messages: progress.failed_count,
      total_messages: Math.max(job.total_messages, progress.total_messages),
      paused: progress.paused,
      cancel_requested:
        nextPhase === "draining" || nextPhase === "cancelled"
          ? true
          : job.cancel_requested,
      status_message: statusMsg,
    };

    if (nextPhase === "completed" || nextPhase === "cancelled") {
      this.activeLease = {
        ...lease,
        active_operation: null,
        cancel_requested: false,
      };
    } else {
      this.activeLease = {
        ...lease,
        active_operation:
          nextPhase === "purging" ? "purging_messages" : "harvesting_media",
        cancel_requested:
          nextPhase === "draining" ? true : lease.cancel_requested,
      };
    }
    return true;
  }

  cancelCloseSafeConfirm(): void {
    this.closeSafeConfirmPending = false;
  }

  async closeSafe(force: boolean = false): Promise<boolean> {
    const lease = this.activeLease;
    if (!lease || this.workspaceClosing) return false;
    if (lease.active_operation !== null) {
      this.workspaceError = {
        code: "close_blocked",
        message: `Cannot close safe while "${lease.active_operation}" is active.`,
      };
      return false;
    }

    if (!force && this.previewMessages.length > 0) {
      this.closeSafeConfirmPending = true;
      return false;
    }

    this.closeSafeConfirmPending = false;
    this.workspaceClosing = true;
    this.workspaceError = null;
    try {
      await closeVaultLease(lease.lease_epoch);
      this.activeLease = null;
      this.clearWorkspaceState();
      this.activeView = "hallway";
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.workspaceError = ipcErr;
      return false;
    } finally {
      this.workspaceClosing = false;
    }
  }

  // ---- Enrollment Wizard ----

  openAddServerWizard(): void {
    if (this.activeLease !== null) {
      this.workspaceError = {
        code: "lease_active",
        message: "Close the active server safe before adding another server.",
      };
      this.hallwayError = {
        code: "lease_active",
        message: "Close the active server safe before adding another server.",
      };
      return;
    }
    this.wizardOpen = true;
    this.wizardDoor = "choose";
    this.wizardStep = "guide";
    this.wizardBusy = false;
    this.wizardError = null;
    this.candidate = null;
    this.selectedGuildId = "";
    this.hallwayNotice = null;
  }

  selectWizardDoor(door: Exclude<EnrollmentDoor, "choose">): void {
    this.wizardDoor = door;
    this.wizardError = null;
    this.candidate = null;
    this.selectedGuildId = "";
    this.wizardStep = door === "create_bot" ? "guide" : "token";
  }

  advanceToTokenStep(): void {
    this.wizardError = null;
    this.wizardStep = "token";
  }

  backToDoorChoice(): void {
    void this.clearStagedCandidate();
    this.wizardDoor = "choose";
    this.wizardStep = "guide";
    this.wizardError = null;
    this.candidate = null;
    this.selectedGuildId = "";
  }

  async closeAddServerWizard(): Promise<void> {
    this.wizardOpen = false;
    this.wizardDoor = "choose";
    this.wizardStep = "guide";
    this.wizardBusy = false;
    this.wizardError = null;
    this.candidate = null;
    this.selectedGuildId = "";
    await this.clearStagedCandidate();
  }

  private async clearStagedCandidate(): Promise<void> {
    try {
      await clearEnrollmentCandidate();
    } catch {
      // Best-effort zeroization cleanup on dialog dismiss.
    }
  }

  private applyCandidateSnapshot(snapshot: EnrollmentCandidateSnapshot): void {
    this.candidate = snapshot;
    if (snapshot.gate.state === "ready_single_guild") {
      this.selectedGuildId = snapshot.gate.guild.guild_id;
    } else if (snapshot.gate.state === "select_guild") {
      const firstAvailable = snapshot.gate.choices.find(
        (c) => c.existing_context_id === null
      );
      this.selectedGuildId = firstAvailable
        ? firstAvailable.guild.guild_id
        : "";
    } else {
      this.selectedGuildId = "";
    }
  }

  async verifyToken(rawToken: string): Promise<boolean> {
    if (this.activeLease !== null) {
      this.wizardError = {
        code: "lease_active",
        message: "Close the active server safe before staging a new bot token.",
      };
      return false;
    }
    this.wizardBusy = true;
    this.wizardError = null;
    try {
      await validateTokenShape(rawToken);
      const snapshot = await verifyEnrollmentCandidate(rawToken);
      this.applyCandidateSnapshot(snapshot);
      this.wizardStep = "confirm";
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.wizardError = ipcErr;
      return false;
    } finally {
      this.wizardBusy = false;
    }
  }

  async recheckIntent(): Promise<boolean> {
    this.wizardBusy = true;
    this.wizardError = null;
    try {
      const snapshot = await recheckEnrollmentIntent();
      this.applyCandidateSnapshot(snapshot);
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.wizardError = ipcErr;
      if (ipcErr.code === "unauthorized" || ipcErr.code === "no_enrollment_candidate") {
        this.candidate = null;
        this.wizardStep = "token";
      }
      this.wizardError = ipcErr;
      return false;
    } finally {
      this.wizardBusy = false;
    }
  }

  async refreshGuilds(): Promise<boolean> {
    this.wizardBusy = true;
    this.wizardError = null;
    try {
      const snapshot = await refreshEnrollmentGuilds();
      this.applyCandidateSnapshot(snapshot);
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.wizardError = ipcErr;
      if (ipcErr.code === "unauthorized" || ipcErr.code === "no_enrollment_candidate") {
        this.candidate = null;
        this.wizardStep = "token";
      }
      return false;
    } finally {
      this.wizardBusy = false;
    }
  }

  async confirmEnrollment(
    guildId: string,
    harvestBaseDir: string,
    auditExportDir: string
  ): Promise<boolean> {
    this.wizardBusy = true;
    this.wizardError = null;
    try {
      const vault = await confirmEnrollmentGuild(
        guildId,
        harvestBaseDir.trim(),
        auditExportDir.trim()
      );
      this.vaults = [...this.vaults, vault];
      this.hallwayNotice = `Enrolled "${vault.guild_name}" (•${vault.guild_id.slice(-4)}).`;
      this.wizardOpen = false;
      this.wizardDoor = "choose";
      this.wizardStep = "guide";
      this.candidate = null;
      this.selectedGuildId = "";
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.wizardError = ipcErr;
      return false;
    } finally {
      this.wizardBusy = false;
    }
  }

  async steerDuplicateToRotate(existingContextId: string): Promise<void> {
    const existing = this.vaults.find((v) => v.context_id === existingContextId);
    await this.closeAddServerWizard();
    if (existing) {
      this.openRotateModal(existing);
    } else {
      this.hallwayError = {
        code: "vault_not_found",
        message: "Enrolled vault not found in current hallway index.",
      };
    }
  }

  // ---- Maintenance Modals ----

  openRotateModal(vault: ServerVault): void {
    this.maintenanceError = null;
    this.maintenance = {
      kind: "rotate",
      contextId: vault.context_id,
      guildName: vault.guild_name,
      guildId: vault.guild_id,
    };
  }

  openFoldersModal(vault: ServerVault): void {
    this.maintenanceError = null;
    this.maintenance = {
      kind: "folders",
      contextId: vault.context_id,
      guildName: vault.guild_name,
      guildId: vault.guild_id,
      harvestFolderName: vault.harvest_folder_name,
      harvestBaseDir: vault.harvest_base_dir,
      auditExportDir: vault.audit_export_dir,
    };
  }

  openForgetModal(vault: ServerVault): void {
    this.maintenanceError = null;
    this.maintenance = {
      kind: "forget",
      contextId: vault.context_id,
      guildName: vault.guild_name,
      guildId: vault.guild_id,
      harvestFolderName: vault.harvest_folder_name,
    };
  }

  closeMaintenanceModal(): void {
    this.maintenance = { kind: "none" };
    this.maintenanceBusy = false;
    this.maintenanceError = null;
    this.clearWorkspaceState();
  }

  async submitRotateToken(contextId: string, newToken: string): Promise<boolean> {
    this.maintenanceBusy = true;
    this.maintenanceError = null;
    try {
      await validateTokenShape(newToken);
      const updated = await rotateVaultToken(contextId, newToken);
      this.vaults = this.vaults.map((v) =>
        v.context_id === updated.context_id ? updated : v
      );
      const nextLost = { ...this.accessLostIds };
      delete nextLost[contextId];
      this.accessLostIds = nextLost;
      this.hallwayNotice = `Rotated token for "${updated.guild_name}" (•${updated.guild_id.slice(-4)}).`;
      this.closeMaintenanceModal();
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.maintenanceError = ipcErr;
      return false;
    } finally {
      this.maintenanceBusy = false;
    }
  }

  async submitUpdateFolders(
    contextId: string,
    harvestBaseDir: string,
    auditExportDir: string
  ): Promise<boolean> {
    this.maintenanceBusy = true;
    this.maintenanceError = null;
    try {
      const updated = await updateVaultFolders(
        contextId,
        harvestBaseDir.trim(),
        auditExportDir.trim()
      );
      this.vaults = this.vaults.map((v) =>
        v.context_id === updated.context_id ? updated : v
      );
      this.hallwayNotice = `Updated folders for "${updated.guild_name}".`;
      this.closeMaintenanceModal();
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.maintenanceError = ipcErr;
      return false;
    } finally {
      this.maintenanceBusy = false;
    }
  }

  async submitForgetVault(contextId: string): Promise<boolean> {
    this.maintenanceBusy = true;
    this.maintenanceError = null;
    try {
      const removed = await forgetVault(contextId);
      this.vaults = this.vaults.filter((v) => v.context_id !== contextId);
      const nextLost = { ...this.accessLostIds };
      delete nextLost[contextId];
      this.accessLostIds = nextLost;
      this.hallwayNotice = `Forgot "${removed.guild_name}". Existing archive and export files on disk were preserved.`;
      this.closeMaintenanceModal();
      return true;
    } catch (err) {
      const ipcErr = normalizeIpcError(err);
      this.handlePossibleKeyringError(ipcErr);
      this.maintenanceError = ipcErr;
      return false;
    } finally {
      this.maintenanceBusy = false;
    }
  }

  reset(): void {
    this.appName = DEFAULT_APP_NAME;
    this.appVersion = DEFAULT_APP_VERSION;
    this.activeView = "hallway";
    this.vaults = [];
    this.vaultsLoaded = false;
    this.activeLease = null;
    this.hallwayBusy = false;
    this.hallwayError = null;
    this.hallwayNotice = null;
    this.keyringStatus = "unknown";
    this.keyringError = null;
    this.keyringTesting = false;
    this.accessLostIds = {};
    this.wizardOpen = false;
    this.wizardDoor = "choose";
    this.wizardStep = "guide";
    this.wizardBusy = false;
    this.wizardError = null;
    this.candidate = null;
    this.selectedGuildId = "";
    this.maintenance = { kind: "none" };
    this.maintenanceBusy = false;
    this.maintenanceError = null;
    this.clearWorkspaceState();
  }
}

export const state = new StudioState();
