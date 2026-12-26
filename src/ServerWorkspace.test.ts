import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { mockIPC } from "@tauri-apps/api/mocks";
import { tick } from "svelte";
import { beforeEach, describe, expect, it } from "vitest";
import App from "./App.svelte";
import { guildAccentColor } from "./lib/accent";
import type {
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

const BETA_VAULT: ServerVault = {
  ...ALPHA_VAULT,
  context_id: "ctx-beta",
  guild_id: "987654321098769999",
  guild_name: "Beta Guild",
  harvest_folder_name: "beta-guild_987654321098769999",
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
          threads: [
            {
              thread: {
                id: "400000000000000001",
                guild_id: ALPHA_VAULT.guild_id,
                name: "archive-thread",
                channel_type: 11,
                parent_id: "300000000000000001",
                position: 0,
                permission_overwrites: [],
              },
              permissions: {
                channel_id: "400000000000000001",
                guild_id: ALPHA_VAULT.guild_id,
                effective_bits: "66560",
                is_administrator: false,
                can_view_channel: true,
                can_read_history: true,
                can_manage_messages: false,
                can_manage_threads: false,
                inherited_from_parent_id: "300000000000000001",
                missing_for_scan: [],
                missing_for_purge: ["MANAGE_MESSAGES"],
              },
            },
          ],
        },
        {
          channel: {
            id: "300000000000000002",
            guild_id: ALPHA_VAULT.guild_id,
            name: "locked-mod-log",
            channel_type: 0,
            parent_id: "200000000000000001",
            position: 1,
            permission_overwrites: [],
          },
          permissions: {
            channel_id: "300000000000000002",
            guild_id: ALPHA_VAULT.guild_id,
            effective_bits: "0",
            is_administrator: false,
            can_view_channel: false,
            can_read_history: false,
            can_manage_messages: false,
            can_manage_threads: false,
            inherited_from_parent_id: null,
            missing_for_scan: ["VIEW_CHANNEL", "READ_MESSAGE_HISTORY"],
            missing_for_purge: [
              "VIEW_CHANNEL",
              "READ_MESSAGE_HISTORY",
              "MANAGE_MESSAGES",
            ],
          },
          threads: [],
        },
      ],
    },
  ],
  orphan_threads: [],
};

describe("Single-Safe Server Workspace (MVP 2)", () => {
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

  it("renders identity frame, deterministic Paul Tol accent, category tree, active thread, and permission lock badges with no fast-switch rail", async () => {
    mockIPC((cmd) => {
      if (cmd === "list_vaults") return [ALPHA_VAULT, BETA_VAULT];
      if (cmd === "open_vault_lease") return ALPHA_LEASE;
      if (cmd === "fetch_guild_channel_tree") return ALPHA_TREE;
      if (cmd === "plugin:event|listen") return 1;
      if (cmd === "plugin:event|unlisten") return null;
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);
    await studio.loadVaults();
    await tick();

    await fireEvent.click(
      screen.getAllByRole("button", { name: "Open Safe" })[0]
    );

    await waitFor(() => {
      expect(screen.getByTestId("server-workspace")).toBeInTheDocument();
    });
    await waitFor(() => {
      expect(
        screen.getByTestId("channel-btn-300000000000000001")
      ).toBeInTheDocument();
    });

    const workspace = screen.getByTestId("server-workspace");
    expect(workspace.style.getPropertyValue("--vault-accent")).toBe(
      guildAccentColor(ALPHA_VAULT.guild_id)
    );
    expect(screen.getByTestId("workspace-server-icon")).toHaveTextContent("A");
    expect(
      screen.getByRole("heading", { name: "Alpha Guild" })
    ).toBeInTheDocument();
    expect(screen.getByTestId("workspace-guild-last4")).toHaveTextContent(
      "•4821"
    );
    expect(screen.getByTestId("workspace-bot-handle")).toHaveTextContent(
      "@AlphaVaultBot"
    );

    // No fast-switch multi-server rail: Beta Guild must NOT appear inside the open workspace.
    expect(screen.queryByText("Beta Guild")).not.toBeInTheDocument();

    // Category, channel, nested thread, and permission lock badges render cleanly.
    expect(screen.getByText("Text Channels")).toBeInTheDocument();
    expect(screen.getByText("general")).toBeInTheDocument();
    expect(screen.getByText("archive-thread")).toBeInTheDocument();
    expect(screen.getByText("locked-mod-log")).toBeInTheDocument();
    expect(screen.getByText(/VIEW_CHANNEL/)).toBeInTheDocument();
    expect(screen.getByText(/READ_MESSAGE_HISTORY/)).toBeInTheDocument();
    expect(screen.getAllByText(/MANAGE_MESSAGES/).length).toBeGreaterThanOrEqual(
      2
    );

    // Selecting the locked thread surfaces its pre-flight warning in main pane.
    await fireEvent.click(
      screen.getByTestId("thread-btn-400000000000000001")
    );
    await waitFor(() => {
      expect(
        screen.getByText(/Pre-flight permission warning: missing MANAGE_MESSAGES/i)
      ).toBeInTheDocument();
    });
  });

  it("hard-disables Close Safe during active jobs and wipes all workspace state on clean close", async () => {
    const closeCalls: number[] = [];
    mockIPC((cmd, args) => {
      if (cmd === "list_vaults") return [ALPHA_VAULT];
      if (cmd === "open_vault_lease") return ALPHA_LEASE;
      if (cmd === "fetch_guild_channel_tree") return ALPHA_TREE;
      if (cmd === "plugin:event|listen") return 1;
      if (cmd === "plugin:event|unlisten") return null;
      if (cmd === "close_vault_lease") {
        closeCalls.push((args as { expectedEpoch: number }).expectedEpoch);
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

    // Seed workspace slices to confirm Close Safe wipes them all.
    studio.selectChannel("300000000000000001");
    studio.updateWorkbenchFilters({ media_type: "image" });

    // Activate a job -> Close Safe hard-disabled.
    studio.activeLease = {
      ...ALPHA_LEASE,
      active_operation: "purging_messages",
      cancel_requested: false,
    };
    await tick();

    const closeBtn = screen.getByTestId("close-safe-btn");
    expect(closeBtn).toBeDisabled();
    expect(await studio.closeSafe()).toBe(false);
    expect(closeCalls).toEqual([]);

    // Complete job -> Close Safe unlocks and wipes workspace state on exit.
    studio.activeLease = {
      ...ALPHA_LEASE,
      active_operation: null,
      cancel_requested: false,
    };
    await tick();

    expect(closeBtn).not.toBeDisabled();
    await fireEvent.click(closeBtn);
    await waitFor(() => {
      expect(studio.activeView).toBe("hallway");
    });

    expect(closeCalls).toEqual([1]);
    expect(studio.activeLease).toBeNull();
    expect(studio.channelTree).toBeNull();
    expect(studio.selectedChannelId).toBeNull();
    expect(studio.selectedThreadId).toBeNull();
    expect(studio.botUsername).toBeNull();
    expect(studio.previewMessages).toEqual([]);
    expect(studio.sparedMessageIds).toEqual([]);
  });

  it("rejects stale-epoch, foreign-guild, and foreign-channel progress events and stale channel tree fetches", async () => {
    let resolveTree!: (tree: GuildChannelTree) => void;
    mockIPC((cmd) => {
      if (cmd === "list_vaults") return [ALPHA_VAULT];
      if (cmd === "open_vault_lease") return ALPHA_LEASE;
      if (cmd === "fetch_guild_channel_tree") {
        return new Promise<GuildChannelTree>((resolve) => {
          resolveTree = resolve;
        });
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    await studio.loadVaults();
    await studio.openSafe(ALPHA_VAULT.context_id);
    studio.executionJob = {
      mode: "download_only",
      phase: "downloading",
      previous_phase: "downloading",
      target_channel_id: "300000000000000001",
      target_channel_name: "general",
      guild_id: ALPHA_VAULT.guild_id,
      guild_name: ALPHA_VAULT.guild_name,
      guild_last4: "4821",
      lease_epoch: 1,
      audit_log_reason: "",
      total_messages: 1,
      downloaded_messages: 0,
      purged_messages: 0,
      failed_messages: 0,
      total_attachments: 1,
      downloaded_attachments: 0,
      paused: false,
      cancel_requested: false,
      status_message: null,
    };

    // Reject stale epoch event.
    expect(
      studio.handleHarvestProgress({
        lease_epoch: 99,
        guild_id: ALPHA_VAULT.guild_id,
        channel_id: "300000000000000001",
        completed_count: 1,
        skipped_count: 0,
        failed_count: 0,
        total_attachments: 1,
        bytes_written: 128,
        current_attachment_id: "1",
      })
    ).toBe(false);

    // Reject foreign guild event.
    expect(
      studio.handleHarvestProgress({
        lease_epoch: 1,
        guild_id: BETA_VAULT.guild_id,
        channel_id: "300000000000000001",
        completed_count: 1,
        skipped_count: 0,
        failed_count: 0,
        total_attachments: 1,
        bytes_written: 128,
        current_attachment_id: "1",
      })
    ).toBe(false);

    // Reject foreign channel event.
    expect(
      studio.handleHarvestProgress({
        lease_epoch: 1,
        guild_id: ALPHA_VAULT.guild_id,
        channel_id: "999999999999999999",
        completed_count: 1,
        skipped_count: 0,
        failed_count: 0,
        total_attachments: 1,
        bytes_written: 128,
        current_attachment_id: "1",
      })
    ).toBe(false);

    expect(studio.staleEventCount).toBe(3);

    // Resolve the in-flight channel tree with a mismatched guild/epoch -> discarded.
    resolveTree({ ...ALPHA_TREE, guild_id: BETA_VAULT.guild_id });
    await waitFor(() => {
      expect(studio.staleEventCount).toBe(4);
    });
    expect(studio.channelTree).toBeNull();
  });
});
