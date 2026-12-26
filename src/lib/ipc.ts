import { invoke } from "@tauri-apps/api/core";

export interface AppInfo {
  name: string;
  version: string;
}

export interface IpcError {
  code: string;
  message: string;
}

export type CredentialStatus = "present" | "credential_missing";

export type ActiveOperationKind =
  | "scanning_preview"
  | "harvesting_media"
  | "purging_messages";

export interface ServerVault {
  context_id: string;
  guild_id: string;
  guild_name: string;
  bot_app_id: string;
  harvest_folder_name: string;
  harvest_base_dir: string;
  audit_export_dir: string;
  credential_status: CredentialStatus;
  enrolled_at_unix_ms: number;
  token_rotated_at_unix_ms: number;
  guild_icon?: string | null;
}

export interface LeaseSnapshot {
  context_id: string;
  guild_id: string;
  bot_app_id: string;
  lease_epoch: number;
  active_operation: ActiveOperationKind | null;
  cancel_requested: boolean;
  bot_username?: string | null;
}

export interface ClosedLeaseReceipt {
  context_id: string;
  guild_id: string;
  previous_epoch: number;
  next_epoch: number;
}

export type OverwriteKind = "role" | "member";

export interface PermissionOverwrite {
  id: string;
  kind: OverwriteKind;
  allow: string;
  deny: string;
}

export interface GuildChannel {
  id: string;
  guild_id: string;
  name: string;
  channel_type: number;
  parent_id: string | null;
  position: number;
  permission_overwrites: PermissionOverwrite[];
}

export interface ChannelPermissionReport {
  channel_id: string;
  guild_id: string;
  effective_bits: string;
  is_administrator: boolean;
  can_view_channel: boolean;
  can_read_history: boolean;
  can_manage_messages: boolean;
  can_manage_threads: boolean;
  inherited_from_parent_id: string | null;
  missing_for_scan: string[];
  missing_for_purge: string[];
}

export interface ThreadWithPermissions {
  thread: GuildChannel;
  permissions: ChannelPermissionReport;
}

export interface ChannelWithPermissions {
  channel: GuildChannel;
  permissions: ChannelPermissionReport;
  threads: ThreadWithPermissions[];
}

export interface CategoryGroup {
  category_id: string | null;
  category_name: string;
  position: number;
  channels: ChannelWithPermissions[];
}

export interface GuildChannelTree {
  guild_id: string;
  lease_epoch: number;
  base_permissions: string;
  has_view_audit_log: boolean;
  categories: CategoryGroup[];
  orphan_threads: ThreadWithPermissions[];
  bot_username?: string | null;
}

export const EVENT_HARVEST_PROGRESS = "harvest_progress";
export const EVENT_PURGE_PROGRESS = "purge_progress";

export interface DiscordAuthor {
  id: string;
  username: string;
  global_name?: string | null;
  bot: boolean;
}

export interface DiscordAttachment {
  id: string;
  filename: string;
  content_type: string | null;
  size: number;
  url: string;
  proxy_url?: string | null;
  width?: number | null;
  height?: number | null;
}

export interface DiscordReaction {
  count: number;
  me: boolean;
}

export interface DiscordMessage {
  id: string;
  channel_id: string;
  author: DiscordAuthor;
  content: string;
  timestamp: string;
  pinned: boolean;
  attachments: DiscordAttachment[];
  reactions: DiscordReaction[];
  type: number;
}

export type BackendDatePreset =
  | "all"
  | "last24_hours"
  | "last7_days"
  | "last14_days"
  | "last30_days"
  | "older_than14_days"
  | "older_than30_days"
  | "older_than1_year"
  | "custom";

export type BackendAuthorKindFilter = "any" | "human_only" | "bot_only";

export type BackendMediaChip =
  | "image"
  | "video"
  | "audio"
  | "document"
  | "archive";

export interface BackendMessageFilter {
  exclude_pinned: boolean;
  date_range: {
    preset: BackendDatePreset;
    after_unix_ms: number | null;
    before_unix_ms: number | null;
  };
  author: {
    kind: BackendAuthorKindFilter;
    include_ids: string[];
    exclude_ids: string[];
  };
  attachments: {
    require_attachments: boolean;
    media_chips: BackendMediaChip[];
    mime_prefixes: string[];
    extensions: string[];
    min_size_bytes: number | null;
    max_size_bytes: number | null;
    filename_regex: string | null;
  };
  reactions: {
    min_total_reactions: number | null;
    max_total_reactions: number | null;
    exclude_if_me_reacted: boolean;
  };
  content_regex: string | null;
  keep_recent_n: number;
}

export interface FilterStats {
  total_scanned: number;
  kept_recent: number;
  excluded_pinned: number;
  excluded_date: number;
  excluded_author: number;
  excluded_reaction: number;
  excluded_regex: number;
  excluded_attachments: number;
  matched_messages: number;
  matched_attachments: number;
}

export interface ScanChannelResult {
  lease_epoch: number;
  guild_id: string;
  channel_id: string;
  channel_name: string | null;
  matched_messages: DiscordMessage[];
  matched_attachment_ids: Record<string, string[]>;
  filter_stats: FilterStats;
  pages_fetched: number;
  exhausted: boolean;
  next_before: string | null;
}

export interface HarvestProgress {
  lease_epoch: number;
  guild_id: string;
  channel_id: string;
  completed_count: number;
  skipped_count: number;
  failed_count: number;
  total_attachments: number;
  bytes_written: number;
  current_attachment_id: string | null;
}

export interface AttachmentFailure {
  message_id: string;
  attachment_id: string;
  filename: string;
  reason: string;
}

export interface HarvestOutcome {
  lease_epoch: number;
  guild_id: string;
  channel_id: string;
  manifest_path: string;
  downloaded_count: number;
  skipped_count: number;
  failed_count: number;
  bytes_written: number;
  failures: AttachmentFailure[];
  cancelled: boolean;
}

export type PurgePhase =
  | "confirming"
  | "archiving_media"
  | "deleting_bulk"
  | "deleting_single"
  | "completed"
  | "aborted"
  | "cancelled";

export interface PurgeProgress {
  lease_epoch: number;
  guild_id: string;
  channel_id: string;
  phase: PurgePhase;
  archived_count: number;
  archived_skipped: number;
  deleted_count: number;
  failed_count: number;
  total_messages: number;
  bulk_eligible_count: number;
  single_eligible_count: number;
  paused: boolean;
}

export interface PurgeDeleteFailure {
  message_ids: string[];
  mode: string;
  status: number | null;
  reason: string;
}

export interface PurgeOutcome {
  lease_epoch: number;
  guild_id: string;
  channel_id: string;
  dry_run: boolean;
  phase1_completed: boolean;
  phase1_aborted: boolean;
  archived_count: number;
  archived_skipped: number;
  deleted_count: number;
  bulk_deleted_count: number;
  single_deleted_count: number;
  failed_count: number;
  total_messages: number;
  bulk_eligible_count: number;
  single_eligible_count: number;
  failures: PurgeDeleteFailure[];
  cancelled: boolean;
}

export type MessageContentIntentStatus = "verified" | "limited" | "missing";

export interface CandidateGuild {
  guild_id: string;
  name: string;
  icon: string | null;
  permissions: string | null;
}

export interface GuildChoice {
  guild: CandidateGuild;
  existing_context_id: string | null;
}

export type GuildGateOutcome =
  | { state: "no_guilds"; invite_url: string }
  | { state: "ready_single_guild"; guild: CandidateGuild }
  | {
      state: "duplicate_guild";
      guild: CandidateGuild;
      existing_context_id: string;
      existing_guild_name: string;
    }
  | { state: "select_guild"; choices: GuildChoice[] };

export interface EnrollmentCandidateSnapshot {
  bot_user_id: string;
  bot_username: string;
  bot_app_id: string;
  application_name: string | null;
  application_flags: number;
  intent_status: MessageContentIntentStatus;
  invite_url: string;
  gate: GuildGateOutcome;
}

export function normalizeIpcError(err: unknown): IpcError {
  if (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    "message" in err &&
    typeof (err as Record<string, unknown>).code === "string" &&
    typeof (err as Record<string, unknown>).message === "string"
  ) {
    return {
      code: (err as { code: string }).code,
      message: (err as { message: string }).message,
    };
  }
  if (err instanceof Error) {
    return { code: "unknown_error", message: err.message };
  }
  return { code: "unknown_error", message: String(err) };
}

export function getAppInfo(): Promise<AppInfo> {
  return invoke<AppInfo>("get_app_info");
}

export function probeKeyring(): Promise<void> {
  return invoke<void>("probe_keyring");
}

export function listVaults(): Promise<ServerVault[]> {
  return invoke<ServerVault[]>("list_vaults");
}

export function openVaultLease(contextId: string): Promise<LeaseSnapshot> {
  return invoke<LeaseSnapshot>("open_vault_lease", { contextId });
}

export function closeVaultLease(
  expectedEpoch: number
): Promise<ClosedLeaseReceipt> {
  return invoke<ClosedLeaseReceipt>("close_vault_lease", { expectedEpoch });
}

export function forgetVault(contextId: string): Promise<ServerVault> {
  return invoke<ServerVault>("forget_vault", { contextId });
}

export function updateVaultFolders(
  contextId: string,
  harvestBaseDir: string,
  auditExportDir: string
): Promise<ServerVault> {
  return invoke<ServerVault>("update_vault_folders", {
    contextId,
    harvestBaseDir,
    auditExportDir,
  });
}

export function rotateVaultToken(
  contextId: string,
  newToken: string
): Promise<ServerVault> {
  return invoke<ServerVault>("rotate_vault_token", { contextId, newToken });
}

export function validateTokenShape(token: string): Promise<void> {
  return invoke<void>("validate_token_shape", { token });
}

export function verifyEnrollmentCandidate(
  token: string
): Promise<EnrollmentCandidateSnapshot> {
  return invoke<EnrollmentCandidateSnapshot>("verify_enrollment_candidate", {
    token,
  });
}

export function recheckEnrollmentIntent(): Promise<EnrollmentCandidateSnapshot> {
  return invoke<EnrollmentCandidateSnapshot>("recheck_enrollment_intent");
}

export function refreshEnrollmentGuilds(): Promise<EnrollmentCandidateSnapshot> {
  return invoke<EnrollmentCandidateSnapshot>("refresh_enrollment_guilds");
}

export function clearEnrollmentCandidate(): Promise<void> {
  return invoke<void>("clear_enrollment_candidate");
}

export function confirmEnrollmentGuild(
  guildId: string,
  harvestBaseDir: string,
  auditExportDir: string
): Promise<ServerVault> {
  return invoke<ServerVault>("confirm_enrollment_guild", {
    guildId,
    harvestBaseDir,
    auditExportDir,
  });
}

export function getActiveLease(): Promise<LeaseSnapshot | null> {
  return invoke<LeaseSnapshot | null>("get_active_lease");
}

export function requestLeaseCancel(expectedEpoch: number): Promise<boolean> {
  return invoke<boolean>("request_lease_cancel", { expectedEpoch });
}

export function openExternalUrl(url: string): Promise<void> {
  return invoke<void>("open_external_url", { url });
}

export function fetchGuildChannelTree(
  expectedEpoch: number
): Promise<GuildChannelTree> {
  return invoke<GuildChannelTree>("fetch_guild_channel_tree", {
    expectedEpoch,
  });
}

export interface ScanChannelParams {
  expected_epoch: number;
  channel_id: string;
  before?: string | null;
  max_pages?: number | null;
  filter: BackendMessageFilter;
}

export function scanChannelMessages(
  params: ScanChannelParams
): Promise<ScanChannelResult> {
  return invoke<ScanChannelResult>("scan_channel_messages", {
    expectedEpoch: params.expected_epoch,
    channelId: params.channel_id,
    before: params.before ?? null,
    maxPages: params.max_pages ?? null,
    filter: params.filter,
  });
}

export function verifyHarvestDirectoryWritable(
  expectedEpoch: number
): Promise<string> {
  return invoke<string>("verify_harvest_directory_writable", {
    expectedEpoch,
  });
}

export interface HarvestChannelParams {
  expected_epoch: number;
  channel_id: string;
  channel_name?: string | null;
  messages: DiscordMessage[];
  allowed_attachment_ids?: string[] | null;
}

export function harvestChannelMedia(
  params: HarvestChannelParams
): Promise<HarvestOutcome> {
  return invoke<HarvestOutcome>("harvest_channel_media", {
    expectedEpoch: params.expected_epoch,
    channelId: params.channel_id,
    channelName: params.channel_name ?? null,
    messages: params.messages,
    allowedAttachmentIds: params.allowed_attachment_ids ?? null,
  });
}

export interface ExecutePurgeParams {
  expected_epoch: number;
  channel_id: string;
  channel_name: string;
  confirmation_token: string;
  messages: DiscordMessage[];
  backup_before_purge: boolean;
  dry_run: boolean;
  allow_pinned?: boolean;
  audit_log_reason?: string | null;
}

export function executeChannelPurge(
  params: ExecutePurgeParams
): Promise<PurgeOutcome> {
  return invoke<PurgeOutcome>("execute_channel_purge", {
    expectedEpoch: params.expected_epoch,
    channelId: params.channel_id,
    channelName: params.channel_name,
    confirmationToken: params.confirmation_token,
    messages: params.messages,
    backupBeforePurge: params.backup_before_purge,
    dryRun: params.dry_run,
    allowPinned: params.allow_pinned ?? false,
    auditLogReason: params.audit_log_reason ?? null,
  });
}

export function pauseActivePurge(expectedEpoch: number): Promise<boolean> {
  return invoke<boolean>("pause_active_purge", { expectedEpoch });
}

export function resumeActivePurge(expectedEpoch: number): Promise<boolean> {
  return invoke<boolean>("resume_active_purge", { expectedEpoch });
}

export type AuditActionCategory =
  | "all"
  | "messages_and_pins"
  | "members_and_bans"
  | "roles_and_permissions"
  | "channels_and_threads"
  | "bots_and_webhooks"
  | "other";

export type ResolvedEntityKind =
  | "user"
  | "webhook"
  | "thread"
  | "channel"
  | "role"
  | "message"
  | "guild"
  | "unknown";

export interface ResolvedEntity {
  id: string | null;
  kind: ResolvedEntityKind;
  display_name: string;
  is_bot: boolean;
}

export type AuditDiffValue =
  | { kind: "none" }
  | { kind: "text"; value: string }
  | { kind: "bool"; value: boolean }
  | { kind: "integer"; value: number }
  | { kind: "unsigned"; value: number }
  | { kind: "float"; value: number }
  | { kind: "permission_bitmask"; raw: string }
  | { kind: "color_hex"; value: string }
  | {
      kind: "entity_ref";
      id: string;
      display_name: string;
      entity_kind: ResolvedEntityKind;
    }
  | { kind: "list"; items: string[] }
  | { kind: "json"; value: string };

export interface AuditChangeDiff {
  key: string;
  label: string;
  old_value: AuditDiffValue;
  new_value: AuditDiffValue;
  summary: string;
}

export interface AuditActorOption {
  id: string;
  display_name: string;
  username: string;
  is_bot: boolean;
}

export interface DecodedAuditEntry {
  id: string;
  guild_id: string;
  timestamp_ms: number;
  action_type: number;
  action_label: string;
  category: AuditActionCategory;
  actor: ResolvedEntity | null;
  target: ResolvedEntity | null;
  channel: ResolvedEntity | null;
  summary: string;
  reason: string | null;
  message_id: string | null;
  count: number | null;
  changes: AuditChangeDiff[];
}

export interface DecodedAuditLogPage {
  guild_id: string;
  entries: DecodedAuditEntry[];
  actors: AuditActorOption[];
  next_before: string | null;
  has_more: boolean;
}

export type AuditExportFormat = "json" | "csv";

export interface AuditExportFilters {
  user_id?: string | null;
  action_type?: number | null;
  category?: AuditActionCategory | null;
  before?: string | null;
}

export interface AuditExportEnvelope {
  schema_version: number;
  exported_at: string;
  context_id: string;
  guild_id: string;
  guild_name: string;
  bot_app_id: string;
  filters: AuditExportFilters;
  entries: DecodedAuditEntry[];
}

export interface AuditExportReceipt {
  path: string;
  format: AuditExportFormat;
  entry_count: number;
  bytes_written: number;
  guild_id: string;
  context_id: string;
}

export interface FetchAuditLogParams {
  expected_epoch: number;
  user_id?: string | null;
  action_type?: number | null;
  category?: AuditActionCategory | null;
  before?: string | null;
  limit?: number | null;
  guild_channels?: GuildChannel[] | null;
}

export interface ExportAuditLogParams {
  expected_epoch: number;
  format: AuditExportFormat;
  filters: AuditExportFilters;
  entries: DecodedAuditEntry[];
}

export function fetchAuditLog(
  params: FetchAuditLogParams
): Promise<DecodedAuditLogPage> {
  return invoke<DecodedAuditLogPage>("fetch_audit_log", {
    expectedEpoch: params.expected_epoch,
    userId: params.user_id ?? null,
    actionType: params.action_type ?? null,
    category: params.category ?? null,
    before: params.before ?? null,
    limit: params.limit ?? null,
    guildChannels: params.guild_channels ?? null,
  });
}

export function exportAuditLog(
  params: ExportAuditLogParams
): Promise<AuditExportReceipt> {
  return invoke<AuditExportReceipt>("export_audit_log", {
    expectedEpoch: params.expected_epoch,
    format: params.format,
    filters: params.filters,
    entries: params.entries,
  });
}
