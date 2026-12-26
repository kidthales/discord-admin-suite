import { guildLast4 } from "./accent";
import {
  isMessageOlderThan14Days,
  isMessageSpared,
  type MessagePreviewItem,
} from "./workbench";

export type ExecutionMode =
  | "download_only"
  | "purge_only"
  | "download_then_purge";

export type ExecutionPhase =
  | "confirming"
  | "downloading"
  | "purging"
  | "paused"
  | "draining"
  | "completed"
  | "cancelled";

export interface ExecutionModeOption {
  value: ExecutionMode;
  label: string;
  description: string;
  destructive: boolean;
  downloads_media: boolean;
  purges_messages: boolean;
}

export const EXECUTION_MODE_OPTIONS: readonly ExecutionModeOption[] = [
  {
    value: "download_only",
    label: "Download Media Only",
    description:
      "Save targeted attachments to your locked archive folder without deleting any messages.",
    destructive: false,
    downloads_media: true,
    purges_messages: false,
  },
  {
    value: "purge_only",
    label: "Purge Messages",
    description:
      "Permanently delete targeted messages in Discord without archiving attachments first.",
    destructive: true,
    downloads_media: false,
    purges_messages: true,
  },
  {
    value: "download_then_purge",
    label: "Download Media Then Purge",
    description:
      "Two-phase safe workflow: archive attachments to disk first, then delete verified messages.",
    destructive: true,
    downloads_media: true,
    purges_messages: true,
  },
];

export const MAX_AUDIT_LOG_REASON_LENGTH = 512;

export interface ExecutionEtaEstimate {
  total_targeted: number;
  recent_count: number;
  older_than_14d_count: number;
  attachment_count: number;
  estimated_download_seconds: number;
  estimated_purge_seconds: number;
  estimated_total_seconds: number;
  uses_slow_delete: boolean;
  eta_label: string;
}

export interface ExecutionJobState {
  mode: ExecutionMode;
  phase: ExecutionPhase;
  previous_phase: "downloading" | "purging";
  target_channel_id: string;
  target_channel_name: string;
  guild_id: string;
  guild_name: string;
  guild_last4: string;
  lease_epoch: number;
  audit_log_reason: string;
  total_messages: number;
  downloaded_messages: number;
  purged_messages: number;
  failed_messages: number;
  total_attachments: number;
  downloaded_attachments: number;
  paused: boolean;
  cancel_requested: boolean;
  status_message: string | null;
}

export function getExecutionModeOption(
  mode: ExecutionMode
): ExecutionModeOption {
  const found = EXECUTION_MODE_OPTIONS.find((opt) => opt.value === mode);
  return found ?? EXECUTION_MODE_OPTIONS[2];
}

export function isExecutionModeDestructive(mode: ExecutionMode): boolean {
  return getExecutionModeOption(mode).destructive;
}

export function expectedUnlockPhrase(
  guildId: string,
  channelName: string
): string {
  const last4 = guildLast4(guildId);
  const cleanChannel = channelName.replace(/^#/, "").trim();
  return `${last4}/#${cleanChannel}`;
}

export function isUnlockPhraseValid(
  input: string,
  guildId: string,
  channelName: string
): boolean {
  const expected = expectedUnlockPhrase(guildId, channelName);
  return input.trim() === expected;
}

export function formatDuration(seconds: number): string {
  const rounded = Math.max(0, Math.ceil(seconds));
  if (rounded < 60) return `~${rounded}s`;
  const mins = Math.floor(rounded / 60);
  const remSec = rounded % 60;
  if (mins < 60) {
    return remSec > 0 ? `~${mins}m ${remSec}s` : `~${mins}m`;
  }
  const hrs = Math.floor(mins / 60);
  const remMin = mins % 60;
  return remMin > 0 ? `~${hrs}h ${remMin}m` : `~${hrs}h`;
}

export function estimateExecutionEta(
  mode: ExecutionMode,
  messages: readonly MessagePreviewItem[],
  sparedIds: readonly string[],
  protectPinned: boolean,
  nowMs: number = Date.now()
): ExecutionEtaEstimate {
  const option = getExecutionModeOption(mode);
  const sparedSet = new Set(sparedIds);

  let total_targeted = 0;
  let recent_count = 0;
  let older_than_14d_count = 0;
  let attachment_count = 0;

  for (const msg of messages) {
    if (isMessageSpared(msg, sparedSet, protectPinned)) continue;
    total_targeted += 1;
    attachment_count += msg.attachments.length;
    if (isMessageOlderThan14Days(msg.timestamp_iso, nowMs)) {
      older_than_14d_count += 1;
    } else {
      recent_count += 1;
    }
  }

  // Conservative local-disk download rate: 0.4s per attachment + 0.15s per message.
  const estimated_download_seconds = option.downloads_media
    ? Math.ceil(attachment_count * 0.4 + total_targeted * 0.15)
    : 0;

  // Discord rate-limit honest math:
  // - Recent (<=14d) bulk delete: ~1.5s per 100-message batch.
  // - Older (>14d) single delete: ~1.2s per message (1-by-1).
  const bulkBatches = recent_count > 0 ? Math.ceil(recent_count / 100) : 0;
  const estimated_purge_seconds = option.purges_messages
    ? Math.ceil(bulkBatches * 1.5 + older_than_14d_count * 1.2)
    : 0;

  const estimated_total_seconds =
    estimated_download_seconds + estimated_purge_seconds;
  const uses_slow_delete = option.purges_messages && older_than_14d_count > 0;

  const baseLabel = formatDuration(estimated_total_seconds);
  const eta_label = uses_slow_delete
    ? `${baseLabel} (includes >14d 1-by-1 rate limit)`
    : baseLabel;

  return {
    total_targeted,
    recent_count,
    older_than_14d_count,
    attachment_count,
    estimated_download_seconds,
    estimated_purge_seconds,
    estimated_total_seconds,
    uses_slow_delete,
    eta_label,
  };
}
