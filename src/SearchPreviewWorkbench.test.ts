import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { mockIPC } from "@tauri-apps/api/mocks";
import { tick } from "svelte";
import { beforeEach, describe, expect, it } from "vitest";
import App from "./App.svelte";
import type {
  GuildChannelTree,
  LeaseSnapshot,
  ServerVault,
} from "./lib/ipc";
import { state as studio } from "./lib/state.svelte";
import {
  createDefaultWorkbenchFilters,
  filterPreviewMessages,
  formatBytes,
  summarizePreviewMessages,
  type MessagePreviewItem,
} from "./lib/workbench";

const NOW_ISO = new Date("2026-12-26T12:00:00.000Z");
const daysAgoIso = (days: number): string =>
  new Date(NOW_ISO.getTime() - days * 86_400_000).toISOString();

const ALPHA_VAULT: ServerVault = {
  context_id: "ctx-alpha",
  guild_id: "123456789012344821",
  guild_name: "Alpha Guild",
  bot_app_id: "111222333444555666",
  harvest_folder_name: "alpha-guild_123456789012344821",
  harvest_base_dir: "C:\\archives",
  audit_export_dir: "C:\\exports",
  credential_status: "present",
  enrolled_at_unix_ms: 1000,
  token_rotated_at_unix_ms: 1000,
};

const ALPHA_LEASE: LeaseSnapshot = {
  context_id: ALPHA_VAULT.context_id,
  guild_id: ALPHA_VAULT.guild_id,
  bot_app_id: ALPHA_VAULT.bot_app_id,
  lease_epoch: 1,
  active_operation: null,
  cancel_requested: false,
  bot_username: "AlphaVaultBot",
};

const ALPHA_TREE: GuildChannelTree = {
  guild_id: ALPHA_VAULT.guild_id,
  lease_epoch: 1,
  base_permissions: "17180992640",
  has_view_audit_log: true,
  categories: [
    {
      category_id: "200000000000000001",
      category_name: "Text Channels",
      position: 0,
      channels: [
        {
          channel: {
            id: "300000000000000001",
            guild_id: ALPHA_VAULT.guild_id,
            name: "general",
            channel_type: 0,
            parent_id: "200000000000000001",
            position: 0,
            permission_overwrites: [],
          },
          permissions: {
            channel_id: "300000000000000001",
            guild_id: ALPHA_VAULT.guild_id,
            effective_bits: "17180992640",
            is_administrator: false,
            can_view_channel: true,
            can_read_history: true,
            can_manage_messages: true,
            can_manage_threads: true,
            inherited_from_parent_id: null,
            missing_for_scan: [],
            missing_for_purge: [],
          },
          threads: [],
        },
      ],
    },
  ],
  orphan_threads: [],
};

const SAMPLE_MESSAGES: MessagePreviewItem[] = [
  {
    id: "m-pinned-img",
    channel_id: "300000000000000001",
    author_id: "u1",
    author_username: "alice",
    author_is_bot: false,
    content: "Pinned server rules graphic",
    timestamp_iso: daysAgoIso(2),
    pinned: true,
    is_reply: false,
    attachments: [
      {
        id: "a1",
        filename: "rules.png",
        content_type: "image/png",
        size_bytes: 2048,
        kind: "image",
      },
    ],
  },
  {
    id: "m-bot-vid",
    channel_id: "300000000000000001",
    author_id: "b1",
    author_username: "ClipBot",
    author_is_bot: true,
    content: "Weekly highlight clip",
    timestamp_iso: daysAgoIso(5),
    pinned: false,
    is_reply: false,
    attachments: [
      {
        id: "a2",
        filename: "highlight.mp4",
        content_type: "video/mp4",
        size_bytes: 1048576,
        kind: "video",
      },
    ],
  },
  {
    id: "m-old-file",
    channel_id: "300000000000000001",
    author_id: "u2",
    author_username: "bob",
    author_is_bot: false,
    content: "Legacy archive report from last month",
    timestamp_iso: daysAgoIso(25),
    pinned: false,
    is_reply: true,
    attachments: [
      {
        id: "a3",
        filename: "report-2026.pdf",
        content_type: "application/pdf",
        size_bytes: 512000,
        kind: "file",
      },
    ],
  },
  {
    id: "m-human-text",
    channel_id: "300000000000000001",
    author_id: "u1",
    author_username: "alice",
    author_is_bot: false,
    content: "Just chatting without attachments",
    timestamp_iso: daysAgoIso(1),
    pinned: false,
    is_reply: false,
    attachments: [],
  },
];

describe("workbench pure helpers", () => {
  it("filters by date preset, media type, author kind/username, filename, and query", () => {
    const base = createDefaultWorkbenchFilters();
    const nowMs = NOW_ISO.getTime();

    expect(
      filterPreviewMessages(
        SAMPLE_MESSAGES,
        { ...base, date_preset: "7d" },
        [],
        nowMs
      ).map((m) => m.id)
    ).toEqual(["m-pinned-img", "m-bot-vid", "m-human-text"]);

    expect(
      filterPreviewMessages(
        SAMPLE_MESSAGES,
        { ...base, media_type: "video" },
        [],
        nowMs
      ).map((m) => m.id)
    ).toEqual(["m-bot-vid"]);

    expect(
      filterPreviewMessages(
        SAMPLE_MESSAGES,
        { ...base, author_kind: "bot" },
        [],
        nowMs
      ).map((m) => m.id)
    ).toEqual(["m-bot-vid"]);

    expect(
      filterPreviewMessages(
        SAMPLE_MESSAGES,
        { ...base, author_username: "alice", attachments_only: true },
        [],
        nowMs
      ).map((m) => m.id)
    ).toEqual(["m-pinned-img"]);

    expect(
      filterPreviewMessages(
        SAMPLE_MESSAGES,
        { ...base, filename_filter: ".pdf" },
        [],
        nowMs
      ).map((m) => m.id)
    ).toEqual(["m-old-file"]);

    expect(
      filterPreviewMessages(
        SAMPLE_MESSAGES,
        { ...base, query: "highlight" },
        [],
        nowMs
      ).map((m) => m.id)
    ).toEqual(["m-bot-vid"]);

    expect(
      filterPreviewMessages(
        SAMPLE_MESSAGES,
        { ...base, min_age_days: 14 },
        [],
        nowMs
      ).map((m) => m.id)
    ).toEqual(["m-old-file"]);
  });

  it("summarizes targeted, spared, protected pinned, and >14d counts accurately", () => {
    const summary = summarizePreviewMessages(
      SAMPLE_MESSAGES,
      ["m-human-text"],
      true,
      NOW_ISO.getTime()
    );
    expect(summary.matched_count).toBe(4);
    expect(summary.protected_pinned_count).toBe(1);
    expect(summary.spared_count).toBe(2);
    expect(summary.targeted_count).toBe(2);
    expect(summary.older_than_14d_count).toBe(1);
    expect(summary.attachment_count).toBe(3);
    expect(formatBytes(summary.total_bytes)).toBe("1.5 MB");
  });
});

describe("Unified Search & Preview Workbench UI (MVP 3)", () => {
  beforeEach(() => {
    (
      window as unknown as {
        __TAURI_EVENT_PLUGIN_INTERNALS__?: {
          unregisterListener: () => void;
        };
      }
    ).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener: () => {},
    };
  });

  async function openGeneralWithMessages(): Promise<void> {
    mockIPC((cmd) => {
      if (cmd === "list_vaults") return [ALPHA_VAULT];
      if (cmd === "open_vault_lease") return ALPHA_LEASE;
      if (cmd === "fetch_guild_channel_tree") return ALPHA_TREE;
      if (cmd === "plugin:event|listen") return 1;
      if (cmd === "plugin:event|unlisten") return null;
      if (cmd === "close_vault_lease") {
        return {
          context_id: ALPHA_VAULT.context_id,
          guild_id: ALPHA_VAULT.guild_id,
          previous_epoch: 1,
          next_epoch: 2,
        };
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);
    await studio.loadVaults();
    await studio.openSafe(ALPHA_VAULT.context_id);
    await waitFor(() => {
      expect(
        screen.getByTestId("channel-btn-300000000000000001")
      ).toBeInTheDocument();
    });
    await fireEvent.click(screen.getByTestId("channel-btn-300000000000000001"));
    studio.setPreviewMessages(SAMPLE_MESSAGES);
    await tick();
  }

  it("keeps Protect Pinned locked ON by default and enforces pinned spare protection until unlocked", async () => {
    await openGeneralWithMessages();

    const pinnedCheckbox = screen.getByTestId("protect-pinned-checkbox");
    expect(pinnedCheckbox).toBeChecked();
    expect(pinnedCheckbox).toBeDisabled();
    expect(screen.getByTestId("protect-pinned-locked-badge")).toHaveTextContent(
      "Locked ON"
    );

    const pinnedCardSpare = screen.getByTestId("spare-checkbox-m-pinned-img");
    expect(pinnedCardSpare).toBeChecked();
    expect(pinnedCardSpare).toBeDisabled();

    // Direct store mutation attempt while locked must fail-closed to true.
    studio.updateWorkbenchFilters({ protect_pinned: false });
    expect(studio.workbenchFilters.protect_pinned).toBe(true);
    expect(pinnedCardSpare).toBeChecked();

    // Unlock override -> operator can now uncheck Protect Pinned.
    await fireEvent.click(screen.getByTestId("toggle-pinned-lock-btn"));
    await tick();
    expect(pinnedCheckbox).not.toBeDisabled();
    await fireEvent.click(pinnedCheckbox);
    await tick();

    expect(studio.workbenchFilters.protect_pinned).toBe(false);
    expect(pinnedCardSpare).not.toBeDisabled();
    expect(pinnedCardSpare).not.toBeChecked();

    // Re-lock ON immediately restores protection.
    await fireEvent.click(screen.getByTestId("toggle-pinned-lock-btn"));
    await tick();
    expect(studio.workbenchFilters.protect_pinned).toBe(true);
    expect(pinnedCardSpare).toBeChecked();
  });

  it("filters via primary bar chips, custom date picker, author selectors, collapsible Advanced drawer, and individual spare checkboxes", async () => {
    await openGeneralWithMessages();

    // Attachment badges and >14d indicator render.
    expect(screen.getByTestId("attachment-badge-a1")).toHaveTextContent("rules.png");
    expect(screen.getByTestId("attachment-badge-a2")).toHaveTextContent("highlight.mp4");
    expect(screen.getByTestId("older-14d-summary")).toHaveTextContent(
      "1 older than 14d"
    );

    // Media chip filter.
    await fireEvent.click(screen.getByTestId("media-chip-video"));
    await tick();
    expect(screen.getByTestId("preview-card-m-bot-vid")).toBeInTheDocument();
    expect(screen.queryByTestId("preview-card-m-pinned-img")).not.toBeInTheDocument();

    // Reset filters restores all cards.
    await fireEvent.click(screen.getByTestId("reset-filters-btn"));
    await tick();
    expect(screen.getByTestId("preview-card-m-old-file")).toBeInTheDocument();

    // Custom date picker shows when selected.
    expect(screen.queryByTestId("custom-date-picker")).not.toBeInTheDocument();
    await fireEvent.click(screen.getByTestId("date-preset-custom"));
    await tick();
    expect(screen.getByTestId("custom-date-picker")).toBeInTheDocument();
    await fireEvent.click(screen.getByTestId("date-preset-all"));
    await tick();

    // Author type & username selectors.
    await fireEvent.change(screen.getByTestId("author-kind-select"), {
      target: { value: "bot" },
    });
    await tick();
    expect(screen.getByTestId("preview-card-m-bot-vid")).toBeInTheDocument();
    expect(screen.queryByTestId("preview-card-m-human-text")).not.toBeInTheDocument();
    await fireEvent.change(screen.getByTestId("author-kind-select"), {
      target: { value: "all" },
    });
    await tick();

    // Collapsible Advanced drawer.
    expect(screen.queryByTestId("advanced-filter-drawer")).not.toBeInTheDocument();
    const drawerToggle = screen.getByTestId("advanced-drawer-toggle");
    expect(drawerToggle).toHaveAttribute("aria-expanded", "false");
    await fireEvent.click(drawerToggle);
    await tick();
    expect(drawerToggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByTestId("advanced-filter-drawer")).toBeInTheDocument();

    await fireEvent.input(screen.getByTestId("advanced-filename-input"), {
      target: { value: "report" },
    });
    await tick();
    expect(screen.getByTestId("preview-card-m-old-file")).toBeInTheDocument();
    expect(screen.queryByTestId("preview-card-m-bot-vid")).not.toBeInTheDocument();

    // Individual spare checkbox updates targeted/spared state, and Close Safe prompts before discarding preview.
    await fireEvent.click(screen.getByTestId("spare-checkbox-m-old-file"));
    await tick();
    expect(studio.sparedMessageIds).toContain("m-old-file");

    await fireEvent.click(screen.getByTestId("close-safe-btn"));
    await tick();
    expect(screen.getByTestId("close-safe-confirm-banner")).toBeInTheDocument();
    await fireEvent.click(screen.getByTestId("close-safe-confirm-btn"));
    await waitFor(() => {
      expect(studio.activeView).toBe("hallway");
    });
    expect(studio.previewMessages).toEqual([]);
    expect(studio.sparedMessageIds).toEqual([]);
    expect(studio.advancedDrawerOpen).toBe(false);
    expect(studio.protectPinnedUnlocked).toBe(false);
    expect(studio.workbenchFilters.protect_pinned).toBe(true);
  });
});
