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
}

export interface LeaseSnapshot {
  context_id: string;
  guild_id: string;
  guild_name: string;
  bot_app_id: string;
  lease_epoch: number;
  operation_active: boolean;
  cancel_requested: boolean;
}

export interface ClosedLeaseReceipt {
  context_id: string;
  guild_id: string;
  closed_epoch: number;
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
