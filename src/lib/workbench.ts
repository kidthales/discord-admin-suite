export type DatePreset = "all" | "7d" | "14d" | "30d" | "90d" | "custom";

export type MediaTypeFilter = "all" | "image" | "video" | "audio" | "file";

export type AuthorKindFilter = "all" | "human" | "bot";

export type AttachmentKind = "image" | "video" | "audio" | "file";

export interface MessageAttachment {
  id: string;
  filename: string;
  content_type: string | null;
  size_bytes: number;
  kind: AttachmentKind;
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
}

export const BULK_DELETE_WINDOW_DAYS = 14;
const MS_PER_DAY = 86_400_000;

export const DATE_PRESETS: readonly { value: DatePreset; label: string }[] = [
  { value: "all", label: "All Time" },
  { value: "7d", label: "7d" },
  { value: "14d", label: "14d" },
  { value: "30d", label: "30d" },
  { value: "90d", label: "90d" },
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
  };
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

  let presetFromMs: number | null = null;
  if (filters.date_preset === "7d") presetFromMs = nowMs - 7 * MS_PER_DAY;
  else if (filters.date_preset === "14d") presetFromMs = nowMs - 14 * MS_PER_DAY;
  else if (filters.date_preset === "30d") presetFromMs = nowMs - 30 * MS_PER_DAY;
  else if (filters.date_preset === "90d") presetFromMs = nowMs - 90 * MS_PER_DAY;

  const customFromMs =
    filters.date_from.trim() !== ""
      ? Date.parse(`${filters.date_from.trim()}T00:00:00.000Z`)
      : null;
  const customToMs =
    filters.date_to.trim() !== ""
      ? Date.parse(`${filters.date_to.trim()}T23:59:59.999Z`)
      : null;

  return messages.filter((msg) => {
    const msgMs = Date.parse(msg.timestamp_iso);

    if (presetFromMs !== null && !Number.isNaN(msgMs) && msgMs < presetFromMs) {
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
  nowMs: number = Date.now()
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

    attachment_count += msg.attachments.length;
    for (const att of msg.attachments) {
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
