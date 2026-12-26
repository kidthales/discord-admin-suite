import type {
  BackendAuthorKindFilter,
  BackendDatePreset,
  BackendMediaChip,
  BackendMessageFilter,
  DiscordAttachment,
  DiscordMessage,
  DiscordReaction,
} from "./ipc";

export type DatePreset =
  | "all"
  | "7d"
  | "14d"
  | "30d"
  | "90d"
  | "older_14d"
  | "older_30d"
  | "older_1y"
  | "custom";

export type MediaTypeFilter = "all" | "image" | "video" | "audio" | "file";

export type AuthorKindFilter = "all" | "human" | "bot";

export type AttachmentKind = "image" | "video" | "audio" | "file";

export interface MessageAttachment {
  id: string;
  filename: string;
  content_type: string | null;
  size_bytes: number;
  kind: AttachmentKind;
  url?: string;
  proxy_url?: string | null;
  width?: number | null;
  height?: number | null;
}

export interface MessagePreviewItem {
  id: string;
  channel_id: string;
  author_id: string;
  author_username: string;
  author_is_bot: boolean;
  content: string;
  timestamp_iso: string;
  pinned: boolean;
  is_reply: boolean;
  attachments: MessageAttachment[];
  reactions?: DiscordReaction[];
  message_type?: number;
  matched_attachment_ids?: string[];
}

export interface WorkbenchFilters {
  date_preset: DatePreset;
  date_from: string;
  date_to: string;
  media_type: MediaTypeFilter;
  author_kind: AuthorKindFilter;
  author_username: string;
  protect_pinned: boolean;
  query: string;
  filename_filter: string;
  attachments_only: boolean;
  min_age_days: number | null;
  hide_spared: boolean;
  keep_recent_n: number | null;
  max_total_reactions: number | null;
  exclude_if_me_reacted: boolean;
  content_regex: string;
}

export const BULK_DELETE_WINDOW_DAYS = 14;
const MS_PER_DAY = 86_400_000;

export const DATE_PRESETS: readonly { value: DatePreset; label: string }[] = [
  { value: "all", label: "All Time" },
  { value: "7d", label: "7d" },
  { value: "14d", label: "14d" },
  { value: "30d", label: "30d" },
  { value: "90d", label: "90d" },
  { value: "older_14d", label: "Older than 14d" },
  { value: "older_30d", label: "Older than 30d" },
  { value: "older_1y", label: "Older than 1y" },
  { value: "custom", label: "Custom" },
];

export const MEDIA_TYPE_CHIPS: readonly {
  value: MediaTypeFilter;
  label: string;
}[] = [
  { value: "all", label: "All" },
  { value: "image", label: "Images" },
  { value: "video", label: "Video" },
  { value: "audio", label: "Audio" },
  { value: "file", label: "Files" },
];

export const AUTHOR_KIND_OPTIONS: readonly {
  value: AuthorKindFilter;
  label: string;
}[] = [
  { value: "all", label: "All Authors" },
  { value: "human", label: "Human" },
  { value: "bot", label: "Bot" },
];

export function createDefaultWorkbenchFilters(): WorkbenchFilters {
  return {
    date_preset: "all",
    date_from: "",
    date_to: "",
    media_type: "all",
    author_kind: "all",
    author_username: "",
    protect_pinned: true,
    query: "",
    filename_filter: "",
    attachments_only: false,
    min_age_days: null,
    hide_spared: false,
    keep_recent_n: null,
    max_total_reactions: null,
    exclude_if_me_reacted: false,
    content_regex: "",
  };
}

export function classifyAttachmentKind(
  contentType: string | null,
  filename: string
): AttachmentKind {
  const mime = (contentType ?? "").toLowerCase();
  if (mime.startsWith("image/")) return "image";
  if (mime.startsWith("video/")) return "video";
  if (mime.startsWith("audio/")) return "audio";
  const ext = filename.split(".").pop()?.toLowerCase() ?? "";
  if (["png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "avif", "heic"].includes(ext)) {
    return "image";
  }
  if (["mp4", "mov", "webm", "mkv", "avi", "m4v"].includes(ext)) return "video";
  if (["mp3", "wav", "ogg", "flac", "m4a", "aac", "opus"].includes(ext)) {
    return "audio";
  }
  return "file";
}

export function discordMessageToPreviewItem(
  msg: DiscordMessage,
  matchedAttachmentIds?: string[]
): MessagePreviewItem {
  return {
    id: msg.id,
    channel_id: msg.channel_id,
    author_id: msg.author.id,
    author_username: msg.author.global_name || msg.author.username,
    author_is_bot: msg.author.bot,
    content: msg.content,
    timestamp_iso: msg.timestamp,
    pinned: msg.pinned,
    is_reply: msg.type === 19,
    attachments: msg.attachments.map((att) => ({
      id: att.id,
      filename: att.filename,
      content_type: att.content_type,
      size_bytes: att.size,
      kind: classifyAttachmentKind(att.content_type, att.filename),
      url: att.url,
      proxy_url: att.proxy_url ?? null,
      width: att.width ?? null,
      height: att.height ?? null,
    })),
    reactions: msg.reactions ?? [],
    message_type: msg.type ?? 0,
    matched_attachment_ids: matchedAttachmentIds,
  };
}

export function previewItemToDiscordMessage(
  item: MessagePreviewItem
): DiscordMessage {
  return {
    id: item.id,
    channel_id: item.channel_id,
    author: {
      id: item.author_id,
      username: item.author_username,
      global_name: null,
      bot: item.author_is_bot,
    },
    content: item.content,
    timestamp: item.timestamp_iso,
    pinned: item.pinned,
    attachments: item.attachments.map(
      (att): DiscordAttachment => ({
        id: att.id,
        filename: att.filename,
        content_type: att.content_type,
        size: att.size_bytes,
        url: att.url ?? "",
        proxy_url: att.proxy_url ?? null,
        width: att.width ?? null,
        height: att.height ?? null,
      })
    ),
    reactions: item.reactions ?? [],
    type: item.message_type ?? (item.is_reply ? 19 : 0),
  };
}

export function buildBackendMessageFilter(
  filters: WorkbenchFilters
): BackendMessageFilter {
  let preset: BackendDatePreset = "all";
  let afterUnixMs: number | null = null;
  let beforeUnixMs: number | null = null;

  if (filters.date_preset === "7d") preset = "last7_days";
  else if (filters.date_preset === "14d") preset = "last14_days";
  else if (filters.date_preset === "30d") preset = "last30_days";
  else if (filters.date_preset === "older_14d") preset = "older_than14_days";
  else if (filters.date_preset === "older_30d") preset = "older_than30_days";
  else if (filters.date_preset === "older_1y") preset = "older_than1_year";
  else if (filters.date_preset === "90d") {
    preset = "custom";
    afterUnixMs = Date.now() - 90 * MS_PER_DAY;
  } else if (filters.date_preset === "custom") {
    preset = "custom";
    if (filters.date_from.trim() !== "") {
      const parsed = Date.parse(`${filters.date_from.trim()}T00:00:00.000Z`);
      if (!Number.isNaN(parsed)) afterUnixMs = parsed;
    }
    if (filters.date_to.trim() !== "") {
      const parsed = Date.parse(`${filters.date_to.trim()}T23:59:59.999Z`);
      if (!Number.isNaN(parsed)) beforeUnixMs = parsed;
    }
  }

  let authorKind: BackendAuthorKindFilter = "any";
  if (filters.author_kind === "human") authorKind = "human_only";
  else if (filters.author_kind === "bot") authorKind = "bot_only";

  const mediaChips: BackendMediaChip[] = [];
  if (filters.media_type === "image") mediaChips.push("image");
  else if (filters.media_type === "video") mediaChips.push("video");
  else if (filters.media_type === "audio") mediaChips.push("audio");
  else if (filters.media_type === "file") {
    mediaChips.push("document", "archive");
  }

  return {
    exclude_pinned: filters.protect_pinned,
    date_range: {
      preset,
      after_unix_ms: afterUnixMs,
      before_unix_ms: beforeUnixMs,
    },
    author: {
      kind: authorKind,
      include_ids: [],
      exclude_ids: [],
    },
    attachments: {
      require_attachments:
        filters.attachments_only ||
        filters.media_type !== "all" ||
        filters.filename_filter.trim() !== "",
      media_chips: mediaChips,
      mime_prefixes: [],
      extensions: [],
      min_size_bytes: null,
      max_size_bytes: null,
      filename_regex: filters.filename_filter.trim() || null,
    },
    reactions: {
      min_total_reactions: null,
      max_total_reactions: filters.max_total_reactions,
      exclude_if_me_reacted: filters.exclude_if_me_reacted,
    },
    content_regex: filters.content_regex.trim() || null,
    keep_recent_n:
      filters.keep_recent_n !== null && filters.keep_recent_n > 0
        ? filters.keep_recent_n
        : 0,
  };
}

export function getMatchingAttachments(
  msg: MessagePreviewItem,
  filters?: Pick<WorkbenchFilters, "media_type" | "filename_filter">
): MessageAttachment[] {
  let atts = msg.attachments;
  if (msg.matched_attachment_ids && msg.matched_attachment_ids.length > 0) {
    const allowed = new Set(msg.matched_attachment_ids);
    atts = atts.filter((a) => allowed.has(a.id));
  }
  if (!filters) return atts;
  const filenameQuery = filters.filename_filter.trim().toLowerCase();
  return atts.filter((att) => {
    if (filters.media_type !== "all" && att.kind !== filters.media_type) {
      return false;
    }
    if (
      filenameQuery !== "" &&
      !att.filename.toLowerCase().includes(filenameQuery)
    ) {
      return false;
    }
    return true;
  });
}

export function isMessageOlderThan14Days(
  timestampIso: string,
  nowMs: number = Date.now()
): boolean {
  const ts = Date.parse(timestampIso);
  if (Number.isNaN(ts)) return false;
  return nowMs - ts > BULK_DELETE_WINDOW_DAYS * MS_PER_DAY;
}

export function messageAgeDays(
  timestampIso: string,
  nowMs: number = Date.now()
): number | null {
  const ts = Date.parse(timestampIso);
  if (Number.isNaN(ts)) return null;
  return Math.max(0, Math.floor((nowMs - ts) / MS_PER_DAY));
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 10 ? 0 : 1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 10 ? 0 : 1)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(1)} GB`;
}

export function formatTimestampLabel(timestampIso: string): string {
  const ts = Date.parse(timestampIso);
  if (Number.isNaN(ts)) return timestampIso;
  return new Date(ts).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function extractDistinctAuthors(
  messages: readonly MessagePreviewItem[]
): { username: string; is_bot: boolean }[] {
  const byName = new Map<string, boolean>();
  for (const msg of messages) {
    if (!byName.has(msg.author_username)) {
      byName.set(msg.author_username, msg.author_is_bot);
    }
  }
  return Array.from(byName.entries())
    .map(([username, is_bot]) => ({ username, is_bot }))
    .sort((a, b) => a.username.localeCompare(b.username));
}

export function isMessageSpared(
  message: MessagePreviewItem,
  sparedIds: ReadonlySet<string>,
  protectPinned: boolean
): boolean {
  if (protectPinned && message.pinned) return true;
  return sparedIds.has(message.id);
}

export function filterPreviewMessages(
  messages: readonly MessagePreviewItem[],
  filters: WorkbenchFilters,
  sparedIds: readonly string[],
  nowMs: number = Date.now()
): MessagePreviewItem[] {
  const sparedSet = new Set(sparedIds);
  const query = filters.query.trim().toLowerCase();
  const filenameQuery = filters.filename_filter.trim().toLowerCase();

  let compiledContentRegex: RegExp | null = null;
  if (filters.content_regex.trim() !== "") {
    try {
      compiledContentRegex = new RegExp(filters.content_regex.trim(), "i");
    } catch {
      compiledContentRegex = null;
    }
  }

  let presetFromMs: number | null = null;
  let presetBeforeMs: number | null = null;
  if (filters.date_preset === "7d") presetFromMs = nowMs - 7 * MS_PER_DAY;
  else if (filters.date_preset === "14d") presetFromMs = nowMs - 14 * MS_PER_DAY;
  else if (filters.date_preset === "30d") presetFromMs = nowMs - 30 * MS_PER_DAY;
  else if (filters.date_preset === "90d") presetFromMs = nowMs - 90 * MS_PER_DAY;
  else if (filters.date_preset === "older_14d")
    presetBeforeMs = nowMs - 14 * MS_PER_DAY;
  else if (filters.date_preset === "older_30d")
    presetBeforeMs = nowMs - 30 * MS_PER_DAY;
  else if (filters.date_preset === "older_1y")
    presetBeforeMs = nowMs - 365 * MS_PER_DAY;

  const customFromMs =
    filters.date_from.trim() !== ""
      ? Date.parse(`${filters.date_from.trim()}T00:00:00.000Z`)
      : null;
  const customToMs =
    filters.date_to.trim() !== ""
      ? Date.parse(`${filters.date_to.trim()}T23:59:59.999Z`)
      : null;

  // Enforce keep_recent_n: protect the N newest messages by numeric Snowflake ID.
  let keptRecentIds: Set<string> | null = null;
  if (filters.keep_recent_n !== null && filters.keep_recent_n > 0) {
    const sorted = [...messages].sort((a, b) => {
      try {
        const diff = BigInt(b.id) - BigInt(a.id);
        return diff > 0n ? 1 : diff < 0n ? -1 : 0;
      } catch {
        return b.id.localeCompare(a.id);
      }
    });
    keptRecentIds = new Set(
      sorted.slice(0, filters.keep_recent_n).map((m) => m.id)
    );
  }

  return messages.filter((msg) => {
    if (keptRecentIds && keptRecentIds.has(msg.id)) {
      return false;
    }
    const msgMs = Date.parse(msg.timestamp_iso);

    if (presetFromMs !== null && !Number.isNaN(msgMs) && msgMs < presetFromMs) {
      return false;
    }
    if (
      presetBeforeMs !== null &&
      !Number.isNaN(msgMs) &&
      msgMs > presetBeforeMs
    ) {
      return false;
    }
    if (
      filters.date_preset === "custom" &&
      customFromMs !== null &&
      !Number.isNaN(customFromMs) &&
      !Number.isNaN(msgMs) &&
      msgMs < customFromMs
    ) {
      return false;
    }
    if (
      filters.date_preset === "custom" &&
      customToMs !== null &&
      !Number.isNaN(customToMs) &&
      !Number.isNaN(msgMs) &&
      msgMs > customToMs
    ) {
      return false;
    }

    if (filters.media_type !== "all") {
      if (!msg.attachments.some((att) => att.kind === filters.media_type)) {
        return false;
      }
    }

    if (filters.author_kind === "bot" && !msg.author_is_bot) return false;
    if (filters.author_kind === "human" && msg.author_is_bot) return false;

    if (
      filters.author_username !== "" &&
      msg.author_username !== filters.author_username
    ) {
      return false;
    }

    if (filters.attachments_only && msg.attachments.length === 0) {
      return false;
    }

    if (
      filenameQuery !== "" &&
      !msg.attachments.some((att) =>
        att.filename.toLowerCase().includes(filenameQuery)
      )
    ) {
      return false;
    }

    if (query !== "") {
      const hay = `${msg.content} ${msg.author_username}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }

    if (compiledContentRegex && !compiledContentRegex.test(msg.content)) {
      return false;
    }

    if (filters.exclude_if_me_reacted && msg.reactions?.some((r) => r.me)) {
      return false;
    }

    if (
      filters.max_total_reactions !== null &&
      filters.max_total_reactions >= 0
    ) {
      const totalReactions = (msg.reactions ?? []).reduce(
        (sum, r) => sum + r.count,
        0
      );
      if (totalReactions > filters.max_total_reactions) {
        return false;
      }
    }

    if (filters.min_age_days !== null && filters.min_age_days > 0) {
      const age = messageAgeDays(msg.timestamp_iso, nowMs);
      if (age === null || age < filters.min_age_days) return false;
    }

    if (
      filters.hide_spared &&
      isMessageSpared(msg, sparedSet, filters.protect_pinned)
    ) {
      return false;
    }

    return true;
  });
}

export interface PreviewSummary {
  matched_count: number;
  targeted_count: number;
  spared_count: number;
  protected_pinned_count: number;
  older_than_14d_count: number;
  attachment_count: number;
  total_bytes: number;
}

export function summarizePreviewMessages(
  messages: readonly MessagePreviewItem[],
  sparedIds: readonly string[],
  protectPinned: boolean,
  nowMs: number = Date.now(),
  attachmentFilters?: Pick<WorkbenchFilters, "media_type" | "filename_filter">
): PreviewSummary {
  const sparedSet = new Set(sparedIds);
  let targeted_count = 0;
  let spared_count = 0;
  let protected_pinned_count = 0;
  let older_than_14d_count = 0;
  let attachment_count = 0;
  let total_bytes = 0;

  for (const msg of messages) {
    const pinnedProtected = protectPinned && msg.pinned;
    if (pinnedProtected) protected_pinned_count += 1;

    if (pinnedProtected || sparedSet.has(msg.id)) {
      spared_count += 1;
    } else {
      targeted_count += 1;
      if (isMessageOlderThan14Days(msg.timestamp_iso, nowMs)) {
        older_than_14d_count += 1;
      }
    }

    const matchedAtts = getMatchingAttachments(msg, attachmentFilters);
    attachment_count += matchedAtts.length;
    for (const att of matchedAtts) {
      total_bytes += att.size_bytes;
    }
  }

  return {
    matched_count: messages.length,
    targeted_count,
    spared_count,
    protected_pinned_count,
    older_than_14d_count,
    attachment_count,
    total_bytes,
  };
}
