import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { invoke } from "@tauri-apps/api/core";
import { mockIPC } from "@tauri-apps/api/mocks";
import { tick } from "svelte";
import { describe, expect, it } from "vitest";
import App from "./App.svelte";
import { state as studio } from "./lib/state.svelte";
import type { EnrollmentCandidateSnapshot, ServerVault } from "./lib/ipc";

const SAMPLE_VAULT: ServerVault = {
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

function makeCandidate(
  overrides: Partial<EnrollmentCandidateSnapshot> = {}
): EnrollmentCandidateSnapshot {
  return {
    bot_user_id: "333444555666777888",
    bot_username: "VaultBot",
    bot_app_id: "111222333444555666",
    application_name: "VaultApp",
    application_flags: 1 << 19,
    intent_status: "limited",
    invite_url:
      "https://discord.com/oauth2/authorize?client_id=111222333444555666&permissions=17180992640&integration_type=0&scope=bot",
    gate: {
      state: "ready_single_guild",
      guild: {
        guild_id: "987654321098769999",
        name: "Beta Guild",
        icon: null,
        permissions: "17180992640",
      },
    },
    ...overrides,
  };
}

describe("Vault Hallway & App shell", () => {
  it("renders default Vault Hallway state without touching keyring on cold boot", async () => {
    const calls: string[] = [];
    mockIPC((cmd) => {
      calls.push(cmd);
      if (cmd === "list_vaults") return [];
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);
    await waitFor(() => {
      expect(studio.vaultsLoaded).toBe(true);
    });
    await tick();

    expect(
      screen.getByRole("heading", { name: "Discord Admin Suite" })
    ).toBeInTheDocument();
    expect(screen.getByText("v0.1.0")).toBeInTheDocument();
    expect(screen.getByText(/Vault Hallway ready\./)).toBeInTheDocument();
    expect(calls).toEqual(["list_vaults"]);
    expect(calls).not.toContain("probe_keyring");
  });

  it("updates rendered DOM reactively from mocked Tauri IPC calls", async () => {
    render(App);

    mockIPC((cmd) => {
      if (cmd === "get_app_info") {
        return { name: "Custom Audit Workbench", version: "2.4.0-rc.1" };
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    const info = await invoke<{ name: string; version: string }>("get_app_info");
    studio.setAppInfo(info);
    await tick();

    expect(info).toEqual({
      name: "Custom Audit Workbench",
      version: "2.4.0-rc.1",
    });
    expect(
      screen.getByRole("heading", { name: "Custom Audit Workbench" })
    ).toBeInTheDocument();
    expect(screen.getByText("v2.4.0-rc.1")).toBeInTheDocument();
  });

  it("surfaces fail-closed keyring unavailable diagnostic and recovers via Re-test Keyring", async () => {
    let available = false;
    mockIPC((cmd) => {
      if (cmd === "probe_keyring") {
        if (!available) {
          throw {
            code: "keyring_unavailable",
            message: "Credential manager locked",
          };
        }
        return null;
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);

    const [retestBtn] = screen.getAllByRole("button", {
      name: "Re-test Keyring",
    });
    await fireEvent.click(retestBtn);
    await waitFor(() => {
      expect(
        screen.getByTestId("keyring-unavailable-banner")
      ).toBeInTheDocument();
    });
    expect(screen.getByText(/Credential manager locked/)).toBeInTheDocument();

    available = true;
    await fireEvent.click(
      screen.getAllByRole("button", { name: "Re-test Keyring" })[0]
    );
    await waitFor(() => {
      expect(
        screen.queryByTestId("keyring-unavailable-banner")
      ).not.toBeInTheDocument();
    });
    expect(
      screen.getByText("OS credential store is available.")
    ).toBeInTheDocument();
  });

  it("completes Door A (Create Your Own Bot) with missing intent re-check and 0->1 guild enrollment", async () => {
    const enrolledVault: ServerVault = {
      ...SAMPLE_VAULT,
      context_id: "ctx-beta",
      guild_id: "987654321098769999",
      guild_name: "Beta Guild",
      harvest_folder_name: "beta-guild_987654321098769999",
    };

    mockIPC((cmd) => {
      if (cmd === "validate_token_shape") return null;
      if (cmd === "verify_enrollment_candidate") {
        return makeCandidate({
          intent_status: "missing",
          application_flags: 0,
          gate: {
            state: "no_guilds",
            invite_url: "https://discord.com/oauth2/authorize?client_id=111222333444555666&permissions=17180992640&integration_type=0&scope=bot",
          },
        });
      }
      if (cmd === "recheck_enrollment_intent") {
        return makeCandidate({
          intent_status: "limited",
          gate: {
            state: "no_guilds",
            invite_url: "https://discord.com/oauth2/authorize?client_id=111222333444555666&permissions=17180992640&integration_type=0&scope=bot",
          },
        });
      }
      if (cmd === "refresh_enrollment_guilds") {
        return makeCandidate();
      }
      if (cmd === "confirm_enrollment_guild") {
        return enrolledVault;
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);

    await fireEvent.click(screen.getAllByRole("button", { name: "+ Add Server" })[0]);
    await fireEvent.click(
      screen.getByRole("button", { name: /Create Your Own Bot/i })
    );
    await fireEvent.click(
      screen.getByRole("button", { name: "I Have a Bot Token" })
    );

    const tokenField = screen.getByLabelText("Bot Token");
    await fireEvent.input(tokenField, {
      target: { value: "aaa.bbb.ccc" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Verify Token" }));

    await waitFor(() => {
      expect(screen.getByText("Intent Missing")).toBeInTheDocument();
    });
    expect(
      screen.getByText(/Bot is not invited to any server yet/i)
    ).toBeInTheDocument();

    await fireEvent.click(
      screen.getByRole("button", { name: "Re-check Intent" })
    );
    await waitFor(() => {
      expect(screen.getByText("Intent Limited")).toBeInTheDocument();
    });

    await fireEvent.click(
      screen.getByRole("button", { name: "Refresh Servers" })
    );
    await waitFor(() => {
      expect(screen.getByText("Beta Guild")).toBeInTheDocument();
    });

    await fireEvent.input(
      screen.getByLabelText("Harvest Base Directory (absolute path)"),
      { target: { value: "C:\\archives" } }
    );
    await fireEvent.input(
      screen.getByLabelText("Audit Export Directory (absolute path)"),
      { target: { value: "C:\\exports" } }
    );
    await fireEvent.click(
      screen.getByRole("button", { name: "Enroll Server" })
    );

    await waitFor(() => {
      expect(screen.getByTestId("vault-card-ctx-beta")).toBeInTheDocument();
    });
    expect(screen.getByText("•9999")).toBeInTheDocument();
  });

  it("steers Door B duplicate guild directly into In-Place Rotate Token", async () => {
    const cleared: string[] = [];
    mockIPC((cmd) => {
      if (cmd === "list_vaults") return [SAMPLE_VAULT];
      if (cmd === "validate_token_shape") return null;
      if (cmd === "verify_enrollment_candidate") {
        return makeCandidate({
          gate: {
            state: "duplicate_guild",
            guild: {
              guild_id: SAMPLE_VAULT.guild_id,
              name: SAMPLE_VAULT.guild_name,
              icon: null,
              permissions: null,
            },
            existing_context_id: SAMPLE_VAULT.context_id,
            existing_guild_name: SAMPLE_VAULT.guild_name,
          },
        });
      }
      if (cmd === "clear_enrollment_candidate") {
        cleared.push(cmd);
        return null;
      }
      if (cmd === "rotate_vault_token") {
        return { ...SAMPLE_VAULT, token_rotated_at_unix_ms: 2000 };
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);
    await studio.loadVaults();
    await tick();

    await fireEvent.click(screen.getByRole("button", { name: "+ Add Server" }));
    await fireEvent.click(
      screen.getByRole("button", { name: /Paste Existing Token/i })
    );
    await fireEvent.input(screen.getByLabelText("Bot Token"), {
      target: { value: "aaa.bbb.ccc" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Verify Token" }));

    await waitFor(() => {
      expect(screen.getByText("Server already enrolled")).toBeInTheDocument();
    });

    await fireEvent.click(
      screen.getByRole("button", { name: "Rotate Token Instead" })
    );
    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: /Rotate Token — Alpha Guild/i })
      ).toBeInTheDocument();
    });
    expect(cleared).toEqual(["clear_enrollment_candidate"]);

    await fireEvent.input(screen.getByLabelText("New Bot Token"), {
      target: { value: "ddd.eee.fff" },
    });
    const rotateButtons = screen.getAllByRole("button", { name: "Rotate Token" });
    await fireEvent.click(rotateButtons[rotateButtons.length - 1]);
    await waitFor(() => {
      expect(
        screen.getByText(/Rotated token for "Alpha Guild"/i)
      ).toBeInTheDocument();
    });
  });

  it("supports Configure Folders, Forget Server (preserving disk files), and AccessLost / CredentialMissing recovery", async () => {
    const missingVault: ServerVault = {
      ...SAMPLE_VAULT,
      context_id: "ctx-missing",
      guild_id: "123456789012340001",
      guild_name: "Missing Keyring Guild",
      credential_status: "credential_missing",
    };

    mockIPC((cmd, args) => {
      if (cmd === "list_vaults") return [SAMPLE_VAULT, missingVault];
      if (cmd === "open_vault_lease") {
        throw { code: "access_lost", message: "HTTP 403" };
      }
      if (cmd === "update_vault_folders") {
        const a = args as {
          contextId: string;
          harvestBaseDir: string;
          auditExportDir: string;
        };
        return {
          ...SAMPLE_VAULT,
          harvest_base_dir: a.harvestBaseDir,
          audit_export_dir: a.auditExportDir,
        };
      }
      if (cmd === "forget_vault") {
        return SAMPLE_VAULT;
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    render(App);
    await studio.loadVaults();
    await tick();

    // Missing credential card disables Open Safe and displays CredentialMissing badge.
    expect(screen.getByText("CredentialMissing")).toBeInTheDocument();

    // AccessLost recovery surfaces on Open Safe HTTP 403.
    await fireEvent.click(
      screen.getAllByRole("button", { name: "Open Safe" })[0]
    );
    await waitFor(() => {
      expect(screen.getByText("AccessLost")).toBeInTheDocument();
    });
    expect(
      screen.getAllByRole("button", { name: "Retry Open" })[0]
    ).toBeInTheDocument();

    // Configure Folders updates paths while keeping locked folder read-only.
    await fireEvent.click(
      screen.getAllByRole("button", { name: "Configure Folders" })[0]
    );
    await fireEvent.input(screen.getByLabelText("Harvest Base Directory"), {
      target: { value: "D:\\new-archives" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Save Folders" }));
    await waitFor(() => {
      expect(screen.getByText("D:\\new-archives")).toBeInTheDocument();
    });

    // Forget Server states files are preserved and removes card.
    await fireEvent.click(
      screen.getAllByRole("button", { name: "Forget Server" })[0]
    );
    expect(
      screen.getByText(/Existing archive and export files on disk/i)
    ).toBeInTheDocument();
    await fireEvent.click(
      screen.getByRole("button", { name: "Confirm Forget Server" })
    );
    await waitFor(() => {
      expect(
        screen.queryByTestId("vault-card-ctx-alpha")
      ).not.toBeInTheDocument();
    });
    expect(
      screen.getByText(/archive and export files on disk were preserved/i)
    ).toBeInTheDocument();
  });
});
