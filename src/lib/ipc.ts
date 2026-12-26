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

export type LeaseScopedEventPayload =
  | {
      kind: "lease_status";
      lease_epoch: number;
      guild_id: string;
      context_id?: string;
      active_operation: ActiveOperationKind | null;
      cancel_requested: boolean;
    }
  | {
      kind: "channel_tree";
      lease_epoch: number;
      guild_id: string;
      context_id?: string;
      tree: GuildChannelTree;
    }
  | {
      kind: "bot_identity";
      lease_epoch: number;
      guild_id: string;
      context_id?: string;
      bot_username: string;
    }
  | {
      kind: "execution_progress";
      lease_epoch: number;
      guild_id: string;
      context_id?: string;
      phase:
        | "downloading"
        | "purging"
        | "paused"
        | "draining"
        | "completed"
        | "cancelled";
      downloaded_messages: number;
      purged_messages: number;
      failed_messages: number;
      downloaded_attachments: number;
      message?: string;
    };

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

export function fetchGuildChannelTree(
  expectedEpoch: number
): Promise<GuildChannelTree> {
  return invoke<GuildChannelTree>("fetch_guild_channel_tree", {
    expectedEpoch,
  });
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
