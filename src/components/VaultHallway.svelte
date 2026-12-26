<script lang="ts">
  import { guildAccentColor, guildLast4 } from "../lib/accent";
  import { state as studio } from "../lib/state.svelte";
</script>

<section class="hallway" aria-label="Vault Hallway">
  <div class="hallway-toolbar">
    <div>
      <h2 class="hallway-title">Server Safes</h2>
      <p class="hallway-subtitle">
        Vault Hallway ready. Zero OS Keyring reads occur until you open or enroll a server safe.
      </p>
    </div>
    <div class="hallway-actions">
      <button
        type="button"
        class="btn btn-secondary"
        onclick={() => void studio.retestKeyring()}
        disabled={studio.keyringTesting}
      >
        {studio.keyringTesting ? "Testing…" : "Re-test Keyring"}
      </button>
      <button
        type="button"
        class="btn btn-primary"
        onclick={() => studio.openAddServerWizard()}
        disabled={studio.hasUnavailableKeyring}
      >
        + Add Server
      </button>
    </div>
  </div>

  {#if studio.hasUnavailableKeyring}
    <div class="banner banner-error" role="alert" data-testid="keyring-unavailable-banner">
      <div class="banner-body">
        <strong>OS credential store unavailable (fail-closed)</strong>
        <p>
          Discord Admin Suite refused to fall back to plaintext or file-based token storage.
          Unlock or restore your OS Keyring service and retry.
          {#if studio.keyringError}
            <span class="banner-detail">{studio.keyringError}</span>
          {/if}
        </p>
      </div>
      <button
        type="button"
        class="btn btn-secondary"
        onclick={() => void studio.retestKeyring()}
        disabled={studio.keyringTesting}
      >
        {studio.keyringTesting ? "Testing…" : "Re-test Keyring"}
      </button>
    </div>
  {/if}

  {#if studio.hallwayNotice}
    <div class="banner banner-success" role="status">
      <p>{studio.hallwayNotice}</p>
    </div>
  {/if}

  {#if studio.hallwayError && studio.hallwayError.code !== "keyring_unavailable"}
    <div class="banner banner-warning" role="alert">
      <p>
        <strong>{studio.hallwayError.code}:</strong>
        {studio.hallwayError.message}
      </p>
    </div>
  {/if}

  {#if studio.vaults.length === 0}
    <div class="empty-card">
      <h3>No server safes enrolled yet</h3>
      <p>
        Add your first Discord server using a dedicated bot token stored solely in your OS Keyring.
      </p>
      <button
        type="button"
        class="btn btn-primary"
        onclick={() => studio.openAddServerWizard()}
        disabled={studio.hasUnavailableKeyring}
      >
        + Add Server
      </button>
    </div>
  {:else}
    <div class="vault-grid" role="list">
      {#each studio.vaults as vault (vault.context_id)}
        {@const accent = guildAccentColor(vault.guild_id)}
        {@const last4 = guildLast4(vault.guild_id)}
        {@const isMissingCred = vault.credential_status === "credential_missing"}
        {@const accessLostReason = studio.accessLostIds[vault.context_id]}
        <article
          class="vault-card"
          role="listitem"
          style="--vault-accent: {accent}"
          data-testid={`vault-card-${vault.context_id}`}
        >
          <div class="vault-card-header">
            <span class="vault-avatar" aria-hidden="true">
              {vault.guild_name.slice(0, 1).toUpperCase()}
            </span>
            <div class="vault-identity">
              <h3 class="vault-name">{vault.guild_name}</h3>
              <span class="id-badge" title={`Guild ID: ${vault.guild_id}`}>
                •{last4}
              </span>
            </div>
            {#if isMissingCred}
              <span class="status-pill status-danger">CredentialMissing</span>
            {:else if accessLostReason}
              <span class="status-pill status-warning">AccessLost</span>
            {:else}
              <span class="status-pill status-ok">Ready</span>
            {/if}
          </div>

          <dl class="vault-meta">
            <div>
              <dt>Archive folder</dt>
              <dd class="mono">{vault.harvest_folder_name}</dd>
            </div>
            <div>
              <dt>Harvest base</dt>
              <dd class="mono path-clip" title={vault.harvest_base_dir}>
                {vault.harvest_base_dir}
              </dd>
            </div>
          </dl>

          {#if isMissingCred}
            <p class="vault-recovery-note">
              OS Keyring entry is missing. Rotate/re-enter the bot token to recover this safe, or forget the server entry (disk files are preserved).
            </p>
          {:else if accessLostReason}
            <p class="vault-recovery-note">
              Bot lost access to this server ({accessLostReason}). Verify the bot is still invited, rotate the token, or forget the server.
            </p>
          {/if}

          <div class="vault-card-actions">
            <button
              type="button"
              class="btn btn-primary"
              onclick={() => void studio.openSafe(vault.context_id)}
              disabled={studio.hallwayBusy || isMissingCred || studio.hasUnavailableKeyring}
            >
              {accessLostReason ? "Retry Open" : "Open Safe"}
            </button>
            <button
              type="button"
              class="btn btn-secondary"
              onclick={() => studio.openRotateModal(vault)}
              disabled={studio.hasUnavailableKeyring}
            >
              Rotate Token
            </button>
            <button
              type="button"
              class="btn btn-secondary"
              onclick={() => studio.openFoldersModal(vault)}
            >
              Configure Folders
            </button>
            <button
              type="button"
              class="btn btn-danger-outline"
              onclick={() => studio.openForgetModal(vault)}
            >
              Forget Server
            </button>
          </div>
        </article>
      {/each}
    </div>
  {/if}
</section>
