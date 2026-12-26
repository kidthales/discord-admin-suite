import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { mockIPC } from "@tauri-apps/api/mocks";
import { tick } from "svelte";
import { beforeEach, describe, expect, it } from "vitest";
import App from "./App.svelte";
import {
  filterAuditEntries,
  flattenChannelTreeChannels,
  formatAuditDiffValue,
  formatAuditTimestamp,
} from "./lib/audit";
import type {
  AuditExportReceipt,
  DecodedAuditEntry,
  DecodedAuditLogPage,
  GuildChannelTree,
  LeaseSnapshot,
  ServerVault,
} from "./lib/ipc";
import { state as studio } from "./lib/state.svelte";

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
  bot_username: "AlphaVaultBot",
};

const ENTRY_MSG_DELETE: DecodedAuditEntry = {
  id: "1323819944404254720",
  guild_id: ALPHA_VAULT.guild_id,
  timestamp_ms: 1_735_689_600_000,
  action_type: 72,
  action_label: "Message Deleted",
  category: "messages_and_pins",
  actor: {
    id: "200000000000000001",
    kind: "user",
    display_name: "Alice",
    is_bot: false,
  },
  target: {
    id: "200000000000000002",
    kind: "user",
    display_name: "Bob",
    is_bot: false,
  },
  channel: {
    id: "300000000000000001",
    kind: "channel",
    display_name: "#general",
    is_bot: false,
  },
  summary: "Alice deleted 2 messages by Bob in #general",
  reason: "spam cleanup",
  message_id: "700000000000000001",
  count: 2,
  changes: [
    {
      key: "permissions",
      label: "Permissions",
      old_value: { kind: "permission_bitmask", raw: "1024" },
      new_value: { kind: "permission_bitmask", raw: "17180992640" },
      summary: "Permissions: mask:1024 -> mask:17180992640",
    },
  ],
};

const ENTRY_BAN: DecodedAuditEntry = {
  id: "1323819944404254710",
  guild_id: ALPHA_VAULT.guild_id,
  timestamp_ms: 1_735_689_540_000,
  action_type: 22,
  action_label: "Member Banned",
  category: "members_and_bans",
  actor: {
    id: "200000000000000003",
    kind: "user",
    display_name: "ModBot",
    is_bot: true,
  },
  target: {
    id: "200000000000000002",
    kind: "user",
    display_name: "Bob",
    is_bot: false,
  },
  channel: null,
  summary: "ModBot banned Bob",
  reason: null,
  message_id: null,
  count: null,
  changes: [],
};

const ENTRY_OLDER: DecodedAuditEntry = {
  id: "1323819944404254700",
  guild_id: ALPHA_VAULT.guild_id,
  timestamp_ms: 1_735_689_480_000,
  action_type: 51,
  action_label: "Webhook Updated",
  category: "bots_and_webhooks",
  actor: {
    id: "200000000000000004",
    kind: "user",
    display_name: "Carol",
    is_bot: false,
  },
  target: {
    id: "400000000000000001",
    kind: "webhook",
    display_name: "Deploy Hook",
    is_bot: true,
  },
  channel: null,
  summary: "Carol updated webhook Deploy Hook",
  reason: null,
  message_id: null,
  count: null,
  changes: [
    {
      key: "name",
      label: "Name",
      old_value: { kind: "text", value: "Old Hook" },
      new_value: { kind: "text", value: "Deploy Hook" },
      summary: "Name: Old Hook -> Deploy Hook",
    },
  ],
};

function resetStudioState(): void {
  studio.clearWorkspaceState();
  studio.activeView = "hallway";
  studio.activeLease = null;
  studio.vaults = [];
  studio.vaultsLoaded = false;
  studio.hallwayBusy = false;
  studio.hallwayError = null;
  studio.hallwayNotice = null;
}

describe("audit helpers", () => {
  it("filters entries by category and actor", () => {
    const entries = [ENTRY_MSG_DELETE, ENTRY_BAN, ENTRY_OLDER];
    expect(filterAuditEntries(entries, "all", "").map((e) => e.id)).toEqual([
      ENTRY_MSG_DELETE.id,
      ENTRY_BAN.id,
      ENTRY_OLDER.id,
    ]);
    expect(
      filterAuditEntries(entries, "members_and_bans", "").map((e) => e.id)
    ).toEqual([ENTRY_BAN.id]);
    expect(
      filterAuditEntries(entries, "all", "200000000000000001").map((e) => e.id)
    ).toEqual([ENTRY_MSG_DELETE.id]);
    expect(
      filterAuditEntries(entries, "members_and_bans", "200000000000000001")
    ).toEqual([]);
  });

  it("formats timestamps, diff values, and flattens channel trees", () => {
    expect(formatAuditTimestamp(0)).toBe("Unknown time");
    expect(formatAuditTimestamp(1_735_689_600_000)).toBe("2025-01-01 00:00:00 UTC");
    expect(formatAuditDiffValue({ kind: "none" })).toBe("—");
    expect(formatAuditDiffValue({ kind: "bool", value: true })).toBe("true");
    expect(formatAuditDiffValue({ kind: "permission_bitmask", raw: "1024" })).toBe(
      "bits(1024)"
    );
    expect(formatAuditDiffValue({ kind: "color_hex", value: "#FF0000" })).toBe(
      "#FF0000"
    );
    expect(
      formatAuditDiffValue({
        kind: "entity_ref",
        id: "300000000000000001",
        display_name: "#general",
        entity_kind: "channel",
      })
    ).toBe("#general (channel)");
    expect(
      formatAuditDiffValue({ kind: "list", items: ["@Mods", "@Admin"] })
    ).toBe("@Mods, @Admin");
    expect(flattenChannelTreeChannels(ALPHA_TREE)).toHaveLength(1);
    expect(flattenChannelTreeChannels(null)).toEqual([]);
  });
});

describe("AuditLogTab", () => {
  beforeEach(() => {
    resetStudioState();
  });

  it("loads lease-scoped entries, filters by category/actor, deduplicates pagination, exports provenance, and wipes on Close Safe", async () => {
    const fetchCalls: Array<Record<string, unknown>> = [];
    const exportCalls: Array<Record<string, unknown>> = [];

    const page1: DecodedAuditLogPage = {
      guild_id: ALPHA_VAULT.guild_id,
      entries: [ENTRY_MSG_DELETE, ENTRY_BAN],
      actors: [
        {
          id: "200000000000000001",
          display_name: "Alice",
          username: "alice",
          is_bot: false,
        },
        {
          id: "200000000000000003",
          display_name: "ModBot",
          username: "modbot",
          is_bot: true,
        },
      ],
      next_before: ENTRY_BAN.id,
      has_more: true,
    };

    const page2: DecodedAuditLogPage = {
      guild_id: ALPHA_VAULT.guild_id,
      entries: [ENTRY_BAN, ENTRY_OLDER], // ENTRY_BAN overlaps to verify deduplication
      actors: [
        {
          id: "200000000000000004",
          display_name: "Carol",
          username: "carol",
          is_bot: false,
        },
      ],
      next_before: ENTRY_OLDER.id,
      has_more: false,
    };

    mockIPC((cmd, args) => {
      switch (cmd) {
        case "get_app_info":
          return { name: "Discord Admin Suite", version: "0.1.0" };
        case "list_vaults":
          return [ALPHA_VAULT];
        case "open_vault_lease":
          return ALPHA_LEASE;
        case "fetch_guild_channel_tree":
          return ALPHA_TREE;
        case "fetch_audit_log": {
          const payload = (args as Record<string, unknown>) ?? {};
          fetchCalls.push(payload);
          const before = payload.before as string | null | undefined;
          if (before === ENTRY_BAN.id) {
            return page2;
          }
          const category = payload.category as string | null | undefined;
          if (category === "members_and_bans") {
            return {
              ...page1,
              entries: [ENTRY_BAN],
              has_more: false,
            };
          }
          return page1;
        }
        case "export_audit_log": {
          const payload = (args as Record<string, unknown>) ?? {};
          exportCalls.push(payload);
          const receipt: AuditExportReceipt = {
            path: `C:\\exports\\audit_alpha-guild_${ALPHA_VAULT.guild_id}_20250101_000000.${payload.format}`,
            format: payload.format as "json" | "csv",
            entry_count: (payload.entries as unknown[]).length,
            bytes_written: 512,
            guild_id: ALPHA_VAULT.guild_id,
            context_id: ALPHA_VAULT.context_id,
          };
          return receipt;
        }
        case "close_vault_lease":
          return null;
        case "plugin:event|listen":
          return 1;
        case "plugin:event|unlisten":
          return null;
        default:
          throw new Error(`Unexpected IPC command: ${cmd}`);
      }
    });

    render(App);
    const openBtn = await screen.findByRole("button", { name: /Open Safe/i });
    await fireEvent.click(openBtn);
    await screen.findByTestId("tab-audit-log");

    // Switch to Audit Log tab and verify initial fetch.
    await fireEvent.click(screen.getByTestId("tab-audit-log"));
    await screen.findByTestId(`audit-entry-${ENTRY_MSG_DELETE.id}`);
    expect(screen.getByTestId(`audit-entry-${ENTRY_BAN.id}`)).toBeTruthy();
    expect(screen.getByText("bits(1024)")).toBeTruthy();
    expect(screen.getByText("bits(17180992640)")).toBeTruthy();
    expect(fetchCalls[0]).toMatchObject({
      expectedEpoch: 1,
      userId: null,
      category: null,
      before: null,
    });
    expect(fetchCalls[0]?.guildChannels).toHaveLength(1);

    // Load More deduplicates overlapping ENTRY_BAN and merges Carol into actor dropdown.
    await fireEvent.click(screen.getByTestId("audit-load-more-btn"));
    await screen.findByTestId(`audit-entry-${ENTRY_OLDER.id}`);
    expect(studio.auditEntries.map((e) => e.id)).toEqual([
      ENTRY_MSG_DELETE.id,
      ENTRY_BAN.id,
      ENTRY_OLDER.id,
    ]);
    expect(studio.auditActors.map((a) => a.display_name)).toEqual([
      "Alice",
      "Carol",
      "ModBot",
    ]);

    // Category filter pill triggers a lease-scoped query.
    await fireEvent.click(screen.getByTestId("audit-cat-members_and_bans"));
    await waitFor(() => {
      expect(studio.auditSelectedCategory).toBe("members_and_bans");
      expect(screen.queryByTestId(`audit-entry-${ENTRY_MSG_DELETE.id}`)).toBeNull();
    });
    expect(screen.getByTestId(`audit-entry-${ENTRY_BAN.id}`)).toBeTruthy();

    // Export JSON and CSV send epoch, active filters, and visible entries.
    await fireEvent.click(screen.getByTestId("audit-export-json-btn"));
    const jsonReceipt = await screen.findByTestId("audit-export-receipt");
    expect(jsonReceipt.textContent).toContain("Exported JSON:");
    expect(jsonReceipt.textContent).toContain(ALPHA_VAULT.guild_id);
    expect(exportCalls[0]).toMatchObject({
      expectedEpoch: 1,
      format: "json",
      filters: {
        user_id: null,
        category: "members_and_bans",
        before: null,
      },
    });
    expect(exportCalls[0]?.entries).toHaveLength(1);

    await fireEvent.click(screen.getByTestId("audit-export-csv-btn"));
    await waitFor(() => {
      expect(exportCalls).toHaveLength(2);
      expect(exportCalls[1]?.format).toBe("csv");
    });

    // Close Safe wipes every piece of audit state.
    await fireEvent.click(screen.getByTestId("close-safe-btn"));
    await screen.findByRole("button", { name: /Open Safe/i });
    await tick();

    expect(studio.workspaceTab).toBe("channels");
    expect(studio.auditEntries).toEqual([]);
    expect(studio.auditActors).toEqual([]);
    expect(studio.auditSelectedCategory).toBe("all");
    expect(studio.auditSelectedActorId).toBe("");
    expect(studio.auditNextBefore).toBeNull();
    expect(studio.auditHasMore).toBe(false);
    expect(studio.auditLoaded).toBe(false);
    expect(studio.auditExportReceipt).toBeNull();
    expect(studio.auditExportError).toBeNull();
  });

  it("shows VIEW_AUDIT_LOG warning and discards foreign-guild or stale-epoch responses", async () => {
    const foreignPage: DecodedAuditLogPage = {
      guild_id: "999999999999999999",
      entries: [ENTRY_BAN],
      actors: [],
      next_before: null,
      has_more: false,
    };

    let exportMode: "foreign" | "normal" = "foreign";
    mockIPC((cmd) => {
      switch (cmd) {
        case "get_app_info":
          return { name: "Discord Admin Suite", version: "0.1.0" };
        case "list_vaults":
          return [ALPHA_VAULT];
        case "open_vault_lease":
          return ALPHA_LEASE;
        case "fetch_guild_channel_tree":
          return { ...ALPHA_TREE, has_view_audit_log: false };
        case "fetch_audit_log":
          return foreignPage;
        case "export_audit_log":
          return {
            path: "C:\\exports\\audit_foreign.json",
            format: "json",
            entry_count: 1,
            bytes_written: 128,
            guild_id:
              exportMode === "foreign"
                ? "999999999999999999"
                : ALPHA_VAULT.guild_id,
            context_id: ALPHA_VAULT.context_id,
          };
        case "plugin:event|listen":
          return 1;
        case "plugin:event|unlisten":
          return null;
        default:
          throw new Error(`Unexpected IPC command: ${cmd}`);
      }
    });

    render(App);
    await fireEvent.click(await screen.findByRole("button", { name: /Open Safe/i }));
    await screen.findByTestId("tab-audit-log");
    await fireEvent.click(screen.getByTestId("tab-audit-log"));

    await screen.findByTestId("audit-perm-warning");
    await waitFor(() => {
      expect(studio.staleEventCount).toBe(1);
    });
    expect(studio.auditEntries).toEqual([]);

    // Foreign-guild export receipt must also be rejected.
    studio.auditEntries = [ENTRY_MSG_DELETE];
    const rejectedReceipt = await studio.exportAuditLogAs("json");
    expect(rejectedReceipt).toBeNull();
    expect(studio.auditExportReceipt).toBeNull();
    expect(studio.staleEventCount).toBe(2);

    // Normal export succeeds when guild matches lease.
    exportMode = "normal";
    const okReceipt = await studio.exportAuditLogAs("json");
    expect(okReceipt?.guild_id).toBe(ALPHA_VAULT.guild_id);
  });
});
