<script lang="ts">
  import { guildLast4 } from "../lib/accent";
  import { state as studio } from "../lib/state.svelte";

  let newToken = $state("");
  let harvestBaseDir = $state("");
  let auditExportDir = $state("");

  $effect(() => {
    if (studio.maintenance.kind === "folders") {
      harvestBaseDir = studio.maintenance.harvestBaseDir;
      auditExportDir = studio.maintenance.auditExportDir;
    } else if (studio.maintenance.kind === "none") {
      newToken = "";
      harvestBaseDir = "";
      auditExportDir = "";
    }
  });

  function closeModal(): void {
    newToken = "";
    studio.closeMaintenanceModal();
  }

  async function handleRotate(event: Event): Promise<void> {
    event.preventDefault();
    if (studio.maintenance.kind !== "rotate") return;
    const token = newToken.trim();
    try {
      await studio.submitRotateToken(studio.maintenance.contextId, token);
    } finally {
      newToken = "";
    }
  }

  async function handleSaveFolders(event: Event): Promise<void> {
    event.preventDefault();
    if (studio.maintenance.kind !== "folders") return;
    await studio.submitUpdateFolders(
      studio.maintenance.contextId,
      harvestBaseDir,
      auditExportDir
    );
  }

  async function handleForget(): Promise<void> {
    if (studio.maintenance.kind !== "forget") return;
    await studio.submitForgetVault(studio.maintenance.contextId);
  }
</script>

{#if studio.maintenance.kind !== "none"}
  <div class="modal-backdrop" role="presentation">
    <div
      class="modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="maintenance-modal-title"
    >
      {#if studio.maintenance.kind === "rotate"}
        <header class="modal-header">
          <h2 id="maintenance-modal-title">
            Rotate Token — {studio.maintenance.guildName}
            <span class="id-badge">•{guildLast4(studio.maintenance.guildId)}</span>
          </h2>
          <button
            type="button"
            class="btn btn-secondary btn-compact"
            onclick={closeModal}
          >
            Close
          </button>
        </header>

        {#if studio.maintenanceError}
          <div class="banner banner-error" role="alert">
            <p>
              <strong>{studio.maintenanceError.code}:</strong>
              {studio.maintenanceError.message}
            </p>
          </div>
        {/if}

        <form onsubmit={handleRotate}>
          <p class="modal-intro">
            Verifies the new token belongs to this exact server before updating the OS Keyring slot in place. Locked archive folders remain unchanged.
          </p>
          <label class="field">
            <span>New Bot Token</span>
            <input
              type="password"
              bind:value={newToken}
              autocomplete="off"
              spellcheck="false"
              placeholder="Paste new 3-segment Discord bot token"
              required
            />
          </label>
          <div class="modal-footer">
            <button
              type="button"
              class="btn btn-secondary"
              onclick={closeModal}
              disabled={studio.maintenanceBusy}
            >
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              disabled={studio.maintenanceBusy || newToken.trim().length === 0}
            >
              {studio.maintenanceBusy ? "Rotating…" : "Rotate Token"}
            </button>
          </div>
        </form>
      {:else if studio.maintenance.kind === "folders"}
        <header class="modal-header">
          <h2 id="maintenance-modal-title">
            Configure Folders — {studio.maintenance.guildName}
            <span class="id-badge">•{guildLast4(studio.maintenance.guildId)}</span>
          </h2>
          <button
            type="button"
            class="btn btn-secondary btn-compact"
            onclick={closeModal}
          >
            Close
          </button>
        </header>

        {#if studio.maintenanceError}
          <div class="banner banner-error" role="alert">
            <p>
              <strong>{studio.maintenanceError.code}:</strong>
              {studio.maintenanceError.message}
            </p>
          </div>
        {/if}

        <form onsubmit={handleSaveFolders}>
          <p class="modal-intro">
            Locked archive folder name:
            <code class="mono">{studio.maintenance.harvestFolderName}</code>
          </p>
          <div class="folder-fields">
            <label class="field">
              <span>Harvest Base Directory</span>
              <input type="text" bind:value={harvestBaseDir} required />
            </label>
            <label class="field">
              <span>Audit Export Directory</span>
              <input type="text" bind:value={auditExportDir} required />
            </label>
          </div>
          <div class="modal-footer">
            <button
              type="button"
              class="btn btn-secondary"
              onclick={closeModal}
              disabled={studio.maintenanceBusy}
            >
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              disabled={
                studio.maintenanceBusy ||
                harvestBaseDir.trim().length === 0 ||
                auditExportDir.trim().length === 0
              }
            >
              {studio.maintenanceBusy ? "Saving…" : "Save Folders"}
            </button>
          </div>
        </form>
      {:else if studio.maintenance.kind === "forget"}
        <header class="modal-header">
          <h2 id="maintenance-modal-title">
            Forget Server — {studio.maintenance.guildName}
            <span class="id-badge">•{guildLast4(studio.maintenance.guildId)}</span>
          </h2>
          <button
            type="button"
            class="btn btn-secondary btn-compact"
            onclick={closeModal}
          >
            Close
          </button>
        </header>

        {#if studio.maintenanceError}
          <div class="banner banner-error" role="alert">
            <p>
              <strong>{studio.maintenanceError.code}:</strong>
              {studio.maintenanceError.message}
            </p>
          </div>
        {/if}

        <p class="modal-intro">
          This removes the bot token from your OS Keyring and deletes the vault entry from <code>vaults.json</code>.
          <strong>
            Existing archive and export files on disk (including
            <code class="mono">{studio.maintenance.harvestFolderName}</code>) are preserved.
          </strong>
        </p>

        <div class="modal-footer">
          <button
            type="button"
            class="btn btn-secondary"
            onclick={closeModal}
            disabled={studio.maintenanceBusy}
          >
            Cancel
          </button>
          <button
            type="button"
            class="btn btn-danger"
            onclick={() => void handleForget()}
            disabled={studio.maintenanceBusy}
          >
            {studio.maintenanceBusy ? "Forgetting…" : "Confirm Forget Server"}
          </button>
        </div>
      {/if}
    </div>
  </div>
{/if}
