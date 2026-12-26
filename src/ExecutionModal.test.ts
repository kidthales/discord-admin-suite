import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { mockIPC } from "@tauri-apps/api/mocks";
import { tick } from "svelte";
import { beforeEach, describe, expect, it } from "vitest";
import App from "./App.svelte";
import {
  estimateExecutionEta,
  expectedUnlockPhrase,
  formatDuration,
  isUnlockPhraseValid,
} from "./lib/execution";
import type {
  GuildChannelTree,
  LeaseSnapshot,
  ServerVault,
} from "./lib/ipc";
import { state as studio } from "./lib/state.svelte";
import type { MessagePreviewItem } from "./lib/workbench";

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
  lease_epoch: 3,
  active_operation: null,
  cancel_requested: false,
  bot_username: "AlphaVaultBot",
};

const ALPHA_TREE: GuildChannelTree = {
  guild_id: ALPHA_VAULT.guild_id,
  lease_epoch: 3,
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
                name: "readonly-thread",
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
      ],
    },
  ],
  orphan_threads: [],
};

const SAMPLE_MESSAGES: MessagePreviewItem[] = [
  {
    id: "m-recent",
    channel_id: "300000000000000001",
    author_id: "u1",
    author_username: "alice",
    author_is_bot: false,
    content: "Recent photo",
    timestamp_iso: daysAgoIso(3),
    pinned: false,
    is_reply: false,
    attachments: [
      {
        id: "a1",
        filename: "pic.png",
        content_type: "image/png",
        size_bytes: 1024,
        kind: "image",
      },
    ],
  },
  {
    id: "m-old",
    channel_id: "300000000000000001",
    author_id: "u2",
    author_username: "bob",
    author_is_bot: false,
    content: "Old message beyond 14 days",
    timestamp_iso: daysAgoIso(30),
    pinned: false,
    is_reply: false,
    attachments: [
      {
        id: "a2",
        filename: "legacy.pdf",
        content_type: "application/pdf",
        size_bytes: 2048,
        kind: "file",
      },
    ],
  },
  {
    id: "m-pinned",
    channel_id: "300000000000000001",
    author_id: "u1",
    author_username: "alice",
    author_is_bot: false,
    content: "Pinned notice",
    timestamp_iso: daysAgoIso(40),
    pinned: true,
    is_reply: false,
    attachments: [],
  },
];

describe("execution pure helpers", () => {
  it("builds strict <guild_id_last4>/#<channel-name> unlock phrase and rejects #channel alone", () => {
    expect(expectedUnlockPhrase("123456789012344821", "general")).toBe(
      "4821/#general"
    );
    expect(expectedUnlockPhrase("123456789012344821", "#general")).toBe(
      "4821/#general"
    );
    expect(isUnlockPhraseValid("4821/#general", "123456789012344821", "general")).toBe(
      true
    );
    expect(isUnlockPhraseValid("  4821/#general  ", "123456789012344821", "general")).toBe(
      true
    );
    expect(isUnlockPhraseValid("#general", "123456789012344821", "general")).toBe(
      false
    );
    expect(isUnlockPhraseValid("9999/#general", "123456789012344821", "general")).toBe(
      false
    );
    expect(isUnlockPhraseValid("4821/#other", "123456789012344821", "general")).toBe(
      false
    );
  });

  it("computes honest >14d ETA breakdown excluding spared and protected pinned messages", () => {
    const twoPhase = estimateExecutionEta(
      "download_then_purge",
      SAMPLE_MESSAGES,
      [],
      true,
      NOW_ISO.getTime()
    );
    expect(twoPhase.total_targeted).toBe(2);
    expect(twoPhase.recent_count).toBe(1);
    expect(twoPhase.older_than_14d_count).toBe(1);
    expect(twoPhase.attachment_count).toBe(2);
    expect(twoPhase.uses_slow_delete).toBe(true);
    expect(twoPhase.eta_label).toContain(">14d 1-by-1 rate limit");

    const downloadOnly = estimateExecutionEta(
      "download_only",
      SAMPLE_MESSAGES,
      [],
      true,
      NOW_ISO.getTime()
    );
    expect(downloadOnly.estimated_purge_seconds).toBe(0);
    expect(downloadOnly.uses_slow_delete).toBe(false);
    expect(formatDuration(125)).toBe("~2m 5s");
  });
});

describe("Execution & Confirmation Modal UI + Firewall (MVP 4)", () => {
  let cancelEpochs: number[] = [];
  let pauseEpochs: number[] = [];
  let resumeEpochs: number[] = [];
  let resolvePurge: ((outcome: unknown) => void) | null = null;

  beforeEach(() => {
    cancelEpochs = [];
    pauseEpochs = [];
    resumeEpochs = [];
    resolvePurge = null;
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

  async function openTargetAndModal(targetTestId = "channel-btn-300000000000000001") {
    mockIPC((cmd, args) => {
      if (cmd === "list_vaults") return [ALPHA_VAULT];
      if (cmd === "open_vault_lease") return ALPHA_LEASE;
      if (cmd === "fetch_guild_channel_tree") return ALPHA_TREE;
      if (cmd === "plugin:event|listen") return 1;
      if (cmd === "plugin:event|unlisten") return null;
      if (cmd === "verify_harvest_directory_writable") return "C:\\archives\\alpha-guild_123456789012344821";
      if (cmd === "execute_channel_purge") {
        return new Promise((resolve) => {
          resolvePurge = resolve;
        });
      }
      if (cmd === "pause_active_purge") {
        pauseEpochs.push(
          Number((args as { expectedEpoch?: number })?.expectedEpoch ?? -1)
        );
        return true;
      }
      if (cmd === "resume_active_purge") {
        resumeEpochs.push(
          Number((args as { expectedEpoch?: number })?.expectedEpoch ?? -1)
        );
        return true;
      }
      if (cmd === "request_lease_cancel") {
        cancelEpochs.push(
          Number((args as { expectedEpoch?: number })?.expectedEpoch ?? -1)
        );
        return true;
      }
      if (cmd === "close_vault_lease") {
        return {
          context_id: ALPHA_VAULT.context_id,
          guild_id: ALPHA_VAULT.guild_id,
          previous_epoch: 3,
          next_epoch: 4,
        };
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);
    await studio.loadVaults();
    await studio.openSafe(ALPHA_VAULT.context_id);
    await waitFor(() => {
      expect(screen.getByTestId(targetTestId)).toBeInTheDocument();
    });
    await fireEvent.click(screen.getByTestId(targetTestId));
    studio.setPreviewMessages(SAMPLE_MESSAGES);
    await tick();
    await fireEvent.click(screen.getByTestId("open-execution-modal-btn"));
    await tick();
  }

  it("enforces <guild_id_last4>/#<channel-name> disambiguation, honest >14d ETA, and optional Audit Log reason", async () => {
    await openTargetAndModal();

    expect(screen.getByTestId("execution-guild-last4")).toHaveTextContent("•4821");
    expect(screen.getByTestId("execution-required-phrase")).toHaveTextContent(
      "4821/#general"
    );
    expect(screen.getByTestId("execution-old-eta-warning")).toHaveTextContent(
      "1 message will be deleted 1-by-1"
    );

    const startBtn = screen.getByTestId("execution-start-btn");
    const confirmInput = screen.getByTestId("execution-confirm-input");
    expect(startBtn).toBeDisabled();

    // Typing `#general` alone must be rejected.
    await fireEvent.input(confirmInput, { target: { value: "#general" } });
    await tick();
    expect(startBtn).toBeDisabled();
    expect(screen.getByTestId("execution-unlock-error")).toBeInTheDocument();

    // Wrong server suffix must be rejected.
    await fireEvent.input(confirmInput, { target: { value: "9999/#general" } });
    await tick();
    expect(startBtn).toBeDisabled();

    // Safe mode (Download Media Only) does not require type-to-unlock.
    await fireEvent.click(screen.getByTestId("mode-radio-download_only"));
    await tick();
    expect(screen.queryByTestId("execution-unlock-box")).not.toBeInTheDocument();
    expect(startBtn).not.toBeDisabled();

    // Switch back to Two-Phase and unlock strictly with 4821/#general + Audit Log reason.
    await fireEvent.click(screen.getByTestId("mode-radio-download_then_purge"));
    await tick();
    await fireEvent.input(confirmInput, { target: { value: "4821/#general" } });
    await fireEvent.input(screen.getByTestId("execution-audit-reason-input"), {
      target: { value: "Quarterly archive cleanup" },
    });
    await tick();
    expect(startBtn).not.toBeDisabled();

    await fireEvent.click(startBtn);
    await waitFor(() => {
      expect(screen.getByTestId("execution-progress-view")).toBeInTheDocument();
    });
    expect(screen.getByTestId("execution-phase-pill")).toHaveTextContent(
      "DOWNLOADING"
    );
    expect(studio.executionJob?.audit_log_reason).toBe(
      "Quarterly archive cleanup"
    );
    // Close Safe must be hard-disabled while job is active.
    expect(screen.getByTestId("close-safe-btn")).toBeDisabled();
  });

  it("blocks purge modes when MANAGE_MESSAGES is missing on a target thread", async () => {
    await openTargetAndModal("thread-btn-400000000000000001");

    expect(screen.getByTestId("execution-perm-blocked")).toHaveTextContent(
      "MANAGE_MESSAGES"
    );
    expect(screen.getByTestId("execution-start-btn")).toBeDisabled();

    await fireEvent.click(screen.getByTestId("mode-radio-download_only"));
    await tick();
    expect(screen.queryByTestId("execution-perm-blocked")).not.toBeInTheDocument();
    expect(screen.getByTestId("execution-start-btn")).not.toBeDisabled();
  });

  it("supports Pause, Resume, Cancel & Drain IPC, and drops stale-epoch/foreign-channel purge_progress events", async () => {
    await openTargetAndModal();

    await fireEvent.input(screen.getByTestId("execution-confirm-input"), {
      target: { value: "4821/#general" },
    });
    await tick();
    await fireEvent.click(screen.getByTestId("execution-start-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("execution-progress-view")).toBeInTheDocument();
    });

    // Valid event matching (epoch 3, guild_id, channel_id) updates Phase 1 progress.
    const accepted = studio.handlePurgeProgress({
      lease_epoch: 3,
      guild_id: ALPHA_VAULT.guild_id,
      channel_id: "300000000000000001",
      phase: "archiving_media",
      archived_count: 1,
      archived_skipped: 0,
      deleted_count: 0,
      failed_count: 0,
      total_messages: 2,
      bulk_eligible_count: 1,
      single_eligible_count: 1,
      paused: false,
    });
    await tick();
    expect(accepted).toBe(true);
    expect(screen.getByTestId("phase-download-counts")).toHaveTextContent(
      "1 / 2 attachments"
    );

    // Stale-epoch event must be rejected without mutating UI progress.
    const staleEpoch = studio.handlePurgeProgress({
      lease_epoch: 2,
      guild_id: ALPHA_VAULT.guild_id,
      channel_id: "300000000000000001",
      phase: "deleting_bulk",
      archived_count: 2,
      archived_skipped: 0,
      deleted_count: 2,
      failed_count: 0,
      total_messages: 2,
      bulk_eligible_count: 1,
      single_eligible_count: 1,
      paused: false,
    });
    expect(staleEpoch).toBe(false);
    expect(studio.staleEventCount).toBe(1);
    expect(studio.executionJob?.phase).toBe("downloading");
    expect(studio.executionJob?.purged_messages).toBe(0);

    // Mismatched guild_id event must also be rejected.
    const wrongGuild = studio.handlePurgeProgress({
      lease_epoch: 3,
      guild_id: "987654321098769999",
      channel_id: "300000000000000001",
      phase: "completed",
      archived_count: 2,
      archived_skipped: 0,
      deleted_count: 2,
      failed_count: 0,
      total_messages: 2,
      bulk_eligible_count: 1,
      single_eligible_count: 1,
      paused: false,
    });
    expect(wrongGuild).toBe(false);
    expect(studio.staleEventCount).toBe(2);

    // Mismatched channel_id event must also be rejected.
    const wrongChannel = studio.handlePurgeProgress({
      lease_epoch: 3,
      guild_id: ALPHA_VAULT.guild_id,
      channel_id: "999999999999999999",
      phase: "completed",
      archived_count: 2,
      archived_skipped: 0,
      deleted_count: 2,
      failed_count: 0,
      total_messages: 2,
      bulk_eligible_count: 1,
      single_eligible_count: 1,
      paused: false,
    });
    expect(wrongChannel).toBe(false);
    expect(studio.staleEventCount).toBe(3);
    expect(studio.executionJob?.phase).toBe("downloading");

    // Pause -> Resume -> Cancel & Drain invoke real backend IPC commands.
    await fireEvent.click(screen.getByTestId("execution-pause-btn"));
    await waitFor(() => {
      expect(pauseEpochs).toEqual([3]);
    });
    expect(screen.getByTestId("execution-phase-pill")).toHaveTextContent("PAUSED");

    await fireEvent.click(screen.getByTestId("execution-resume-btn"));
    await waitFor(() => {
      expect(resumeEpochs).toEqual([3]);
    });
    expect(screen.getByTestId("execution-phase-pill")).toHaveTextContent(
      "DOWNLOADING"
    );

    await fireEvent.click(screen.getByTestId("execution-cancel-drain-btn"));
    await waitFor(() => {
      expect(cancelEpochs).toEqual([3]);
    });
    await tick();
    expect(screen.getByTestId("execution-phase-pill")).toHaveTextContent(
      "DRAINING"
    );
    expect(screen.getByTestId("close-safe-btn")).toBeDisabled();

    // Backend confirms cancelled/drained -> Close Safe unlocks.
    resolvePurge?.({
      lease_epoch: 3,
      guild_id: ALPHA_VAULT.guild_id,
      channel_id: "300000000000000001",
      dry_run: false,
      phase1_completed: false,
      phase1_aborted: true,
      archived_count: 1,
      archived_skipped: 0,
      deleted_count: 0,
      bulk_deleted_count: 0,
      single_deleted_count: 0,
      failed_count: 0,
      total_messages: 2,
      bulk_eligible_count: 1,
      single_eligible_count: 1,
      failures: [],
      cancelled: true,
    });
    await waitFor(() => {
      expect(screen.getByTestId("execution-phase-pill")).toHaveTextContent(
        "CANCELLED"
      );
    });
    expect(screen.getByTestId("close-safe-btn")).not.toBeDisabled();
    await fireEvent.click(screen.getByTestId("execution-done-btn"));
    await tick();
    expect(screen.queryByTestId("execution-modal")).not.toBeInTheDocument();
  });
});
