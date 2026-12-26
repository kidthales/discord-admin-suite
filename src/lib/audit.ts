import type {
  AuditActionCategory,
  AuditDiffValue,
  DecodedAuditEntry,
  GuildChannel,
  GuildChannelTree,
} from "./ipc";

export interface AuditCategoryPill {
  value: AuditActionCategory;
  label: string;
}

export const AUDIT_CATEGORY_PILLS: readonly AuditCategoryPill[] = [
  { value: "all", label: "All" },
  { value: "messages_and_pins", label: "Messages & Pins" },
  { value: "members_and_bans", label: "Members & Bans" },
  { value: "roles_and_permissions", label: "Roles & Permissions" },
  { value: "channels_and_threads", label: "Channels & Threads" },
  { value: "bots_and_webhooks", label: "Bots & Webhooks" },
];

export function auditCategoryLabel(category: AuditActionCategory): string {
  const found = AUDIT_CATEGORY_PILLS.find((pill) => pill.value === category);
  return found ? found.label : "Other";
}

export function formatAuditTimestamp(timestampMs: number): string {
  if (!Number.isFinite(timestampMs) || timestampMs <= 0) {
    return "Unknown time";
  }
  return `${new Date(timestampMs).toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

export function formatAuditDiffValue(value: AuditDiffValue): string {
  switch (value.kind) {
    case "none":
      return "—";
    case "text":
      return value.value.length > 0 ? value.value : '""';
    case "bool":
      return value.value ? "true" : "false";
    case "integer":
    case "unsigned":
    case "float":
      return String(value.value);
    case "permission_bitmask":
      return `bits(${value.raw})`;
    case "color_hex":
      return value.value;
    case "entity_ref":
      return `${value.display_name} (${value.entity_kind})`;
    case "list":
      return value.items.length > 0 ? value.items.join(", ") : "[]";
    case "json":
      return value.value;
  }
}

export function flattenChannelTreeChannels(
  tree: GuildChannelTree | null
): GuildChannel[] {
  if (!tree) return [];
  const channels: GuildChannel[] = [];
  for (const category of tree.categories) {
    for (const entry of category.channels) {
      channels.push(entry.channel);
      for (const threadEntry of entry.threads) {
        channels.push(threadEntry.thread);
      }
    }
  }
  for (const orphan of tree.orphan_threads) {
    channels.push(orphan.thread);
  }
  return channels;
}

export function filterAuditEntries(
  entries: readonly DecodedAuditEntry[],
  category: AuditActionCategory,
  actorId: string
): DecodedAuditEntry[] {
  return entries.filter((entry) => {
    if (category !== "all" && entry.category !== category) {
      return false;
    }
    if (actorId && entry.actor?.id !== actorId) {
      return false;
    }
    return true;
  });
}
