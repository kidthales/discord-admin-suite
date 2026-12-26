import { expect, test } from "@playwright/test";

test("renders Discord Admin Suite shell", async ({ page }) => {
  await page.goto("/");

  await expect(
    page.getByRole("heading", { name: "Discord Admin Suite" })
  ).toBeVisible();
  await expect(page.getByText("v0.1.0")).toBeVisible();
  await expect(page.getByText("Vault Hallway ready.")).toBeVisible();
});

test("navigates Vault Hallway to Single-Safe Workspace with •<last4> badge and guards Execute Action when preview is empty", async ({
  page,
}) => {
  await page.addInitScript(() => {
    const vault = {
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
    const lease = {
      context_id: vault.context_id,
      guild_id: vault.guild_id,
      bot_app_id: vault.bot_app_id,
      lease_epoch: 1,
      active_operation: null,
      cancel_requested: false,
      bot_username: "AlphaVaultBot",
    };
    const tree = {
      guild_id: vault.guild_id,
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
                guild_id: vault.guild_id,
                name: "general",
                channel_type: 0,
                parent_id: "200000000000000001",
                position: 0,
                permission_overwrites: [],
              },
              permissions: {
                channel_id: "300000000000000001",
                guild_id: vault.guild_id,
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

    const callbacks = new Map<number, (event: unknown) => void>();
    let nextCb = 1;

    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {
      metadata: {
        currentWindow: { label: "main" },
        currentWebview: { label: "main" },
      },
      transformCallback(fn: (event: unknown) => void) {
        const id = nextCb++;
        callbacks.set(id, fn);
        return id;
      },
      unregisterCallback(id: number) {
        callbacks.delete(id);
      },
      convertFileSrc: (p: string) => p,
      invoke: async (cmd: string) => {
        if (cmd === "get_app_info") {
          return { name: "Discord Admin Suite", version: "0.1.0" };
        }
        if (cmd === "list_vaults") return [vault];
        if (cmd === "open_vault_lease") return lease;
        if (cmd === "fetch_guild_channel_tree") return tree;
        if (cmd === "plugin:event|listen") return 1;
        if (cmd === "plugin:event|unlisten") return null;
        if (cmd === "request_lease_cancel") return true;
        if (cmd === "close_vault_lease") {
          return {
            context_id: vault.context_id,
            guild_id: vault.guild_id,
            previous_epoch: 1,
            next_epoch: 2,
          };
        }
        return null;
      },
    };
    (
      window as unknown as Record<string, unknown>
    ).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener: () => {},
    };
  });

  await page.goto("/");
  await expect(page.getByText("Alpha Guild")).toBeVisible();
  await page.getByRole("button", { name: /Open Safe/i }).click();
  await expect(page.getByTestId("workspace-guild-last4")).toHaveText("•4821");
  await page.getByTestId("channel-btn-300000000000000001").click();
  await expect(page.getByTestId("search-preview-workbench")).toBeVisible();
  // With 0 loaded preview messages, Execute Action button is safely disabled.
  await expect(page.getByTestId("open-execution-modal-btn")).toBeDisabled();
});
