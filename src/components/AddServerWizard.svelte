<script lang="ts">
  import { guildLast4 } from "../lib/accent";
  import { openExternalUrl } from "../lib/ipc";
  import { state as studio } from "../lib/state.svelte";

  const DEV_PORTAL_URL = "https://discord.com/developers/applications";

  let tokenInput = $state("");
  let harvestBaseDir = $state("");
  let auditExportDir = $state("");

  async function handleOpenExternalUrl(
    event: MouseEvent,
    url: string
  ): Promise<void> {
    event.preventDefault();
    try {
      await openExternalUrl(url);
    } catch {
      // Fallback for non-Tauri browser preview environments.
      window.open(url, "_blank", "noopener,noreferrer");
    }
  }

  function resetLocalInputs(): void {
    tokenInput = "";
    harvestBaseDir = "";
    auditExportDir = "";
  }

  async function handleClose(): Promise<void> {
    resetLocalInputs();
    await studio.closeAddServerWizard();
  }

  async function handleVerifyToken(event: Event): Promise<void> {
    event.preventDefault();
    const submitted = tokenInput.trim();
    try {
      await studio.verifyToken(submitted);
    } finally {
      // Always clear raw token from JS component state immediately, even on failure.
      tokenInput = "";
    }
  }

  async function handleConfirmEnrollment(event: Event): Promise<void> {
    event.preventDefault();
    if (!studio.selectedGuildId) return;
    const ok = await studio.confirmEnrollment(
      studio.selectedGuildId,
      harvestBaseDir,
      auditExportDir
    );
    if (ok) {
      resetLocalInputs();
    }
  }
</script>

{#if studio.wizardOpen}
  <div class="modal-backdrop" role="presentation">
    <div
      class="modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="add-server-title"
    >
      <header class="modal-header">
        <h2 id="add-server-title">Add Server</h2>
        <button
          type="button"
          class="btn btn-secondary btn-compact"
          onclick={() => void handleClose()}
          aria-label="Close Add Server wizard"
        >
          Close
        </button>
      </header>

      {#if studio.wizardError}
        <div class="banner banner-error" role="alert">
          <p>
            <strong>{studio.wizardError.code}:</strong>
            {studio.wizardError.message}
          </p>
        </div>
      {/if}

      {#if studio.wizardDoor === "choose"}
        <p class="modal-intro">
          Choose how to connect a Discord bot for this server safe. Tokens stay strictly in your OS Keyring and are never written to JSON or logs.
        </p>
        <div class="door-grid">
          <button
            type="button"
            class="door-card"
            onclick={() => studio.selectWizardDoor("create_bot")}
          >
            <strong>Create Your Own Bot</strong>
            <span>Guided 3-step ephemeral setup via the Discord Developer Portal.</span>
          </button>
          <button
            type="button"
            class="door-card"
            onclick={() => studio.selectWizardDoor("paste_token")}
          >
            <strong>Paste Existing Token</strong>
            <span>Shortcut if you already created a bot and enabled Message Content Intent.</span>
          </button>
        </div>
      {:else if studio.wizardDoor === "create_bot" && studio.wizardStep === "guide"}
        <div class="wizard-step">
          <p class="step-label">Step 1 of 3 — Create Bot &amp; Enable Intent</p>
          <ol class="guide-list">
            <li>
              Open the
              <a
                href={DEV_PORTAL_URL}
                rel="noreferrer"
                onclick={(e) => void handleOpenExternalUrl(e, DEV_PORTAL_URL)}
              >
                Discord Developer Portal
              </a>
              and click <strong>New Application</strong>.
            </li>
            <li>
              In the <strong>Bot</strong> tab, enable <strong>Message Content Intent</strong>.
            </li>
            <li>
              Click <strong>Reset Token</strong> and copy the 3-segment bot token (never your Client Secret).
            </li>
          </ol>
          <div class="modal-footer">
            <button
              type="button"
              class="btn btn-secondary"
              onclick={() => {
                resetLocalInputs();
                studio.backToDoorChoice();
              }}
            >
              Back
            </button>
            <button
              type="button"
              class="btn btn-primary"
              onclick={() => studio.advanceToTokenStep()}
            >
              I Have a Bot Token
            </button>
          </div>
        </div>
      {:else if studio.wizardStep === "token"}
        <form class="wizard-step" onsubmit={handleVerifyToken}>
          <p class="step-label">
            {studio.wizardDoor === "create_bot"
              ? "Step 2 of 3 — Verify Bot Token (Ephemeral RAM)"
              : "Verify Existing Bot Token (Ephemeral RAM)"}
          </p>
          <label class="field">
            <span>Bot Token</span>
            <input
              type="password"
              bind:value={tokenInput}
              autocomplete="off"
              spellcheck="false"
              placeholder="Paste 3-segment Discord bot token"
              required
            />
          </label>
          <p class="field-hint">
            Validated offline before contacting Discord. Zero disk or OS Keyring writes occur until you confirm a server.
          </p>
          <div class="modal-footer">
            <button
              type="button"
              class="btn btn-secondary"
              onclick={() => {
                resetLocalInputs();
                studio.backToDoorChoice();
              }}
              disabled={studio.wizardBusy}
            >
              Back
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              disabled={studio.wizardBusy || tokenInput.trim().length === 0}
            >
              {studio.wizardBusy ? "Verifying…" : "Verify Token"}
            </button>
          </div>
        </form>
      {:else if studio.wizardStep === "confirm" && studio.candidate}
        <div class="wizard-step">
          <p class="step-label">
            {studio.wizardDoor === "create_bot"
              ? "Step 3 of 3 — Intent & Server Gate"
              : "Intent & Server Gate"}
          </p>

          <div class="candidate-summary">
            <div>
              <strong>@{studio.candidate.bot_username}</strong>
              <span class="mono muted"> (App ID {studio.candidate.bot_app_id})</span>
            </div>
            {#if studio.candidate.intent_status === "missing"}
              <span class="status-pill status-danger">Intent Missing</span>
            {:else if studio.candidate.intent_status === "limited"}
              <span class="status-pill status-ok">Intent Limited</span>
            {:else}
              <span class="status-pill status-ok">Intent Verified</span>
            {/if}
          </div>

          {#if studio.candidate.intent_status === "missing"}
            <div class="banner banner-warning" role="alert">
              <div class="banner-body">
                <strong>Message Content Intent is disabled</strong>
                <p>
                  Enable it in the Discord Developer Portal under Bot → Privileged Gateway Intents, then click Re-check Intent.
                </p>
              </div>
              <button
                type="button"
                class="btn btn-secondary"
                onclick={() => void studio.recheckIntent()}
                disabled={studio.wizardBusy}
              >
                {studio.wizardBusy ? "Checking…" : "Re-check Intent"}
              </button>
            </div>
          {/if}

          {#if studio.candidate.gate.state === "no_guilds"}
            <div class="gate-box">
              <h3>Bot is not invited to any server yet (0 guilds)</h3>
              <p>Authorize the bot in your target server using the combined least-privilege invite URL, then refresh.</p>
              <a
                class="invite-link mono"
                href={studio.candidate.gate.invite_url}
                rel="noreferrer"
                onclick={(e) => {
                  if (studio.candidate?.gate.state === "no_guilds") {
                    void handleOpenExternalUrl(e, studio.candidate.gate.invite_url);
                  }
                }}
              >
                {studio.candidate.gate.invite_url}
              </a>
              <div class="modal-footer">
                <button
                  type="button"
                  class="btn btn-secondary"
                  onclick={() => void handleClose()}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  class="btn btn-primary"
                  onclick={() => void studio.refreshGuilds()}
                  disabled={studio.wizardBusy}
                >
                  {studio.wizardBusy ? "Refreshing…" : "Refresh Servers"}
                </button>
              </div>
            </div>
          {:else if studio.candidate.gate.state === "duplicate_guild"}
            <div class="gate-box">
              <h3>Server already enrolled</h3>
              <p>
                <strong>{studio.candidate.gate.existing_guild_name}</strong>
                <span class="id-badge">•{guildLast4(studio.candidate.gate.guild.guild_id)}</span>
                is already registered in your Vault Hallway. Use in-place token rotation instead of creating a duplicate safe.
              </p>
              <div class="modal-footer">
                <button
                  type="button"
                  class="btn btn-secondary"
                  onclick={() => void handleClose()}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  class="btn btn-primary"
                  onclick={() => {
                    if (studio.candidate?.gate.state === "duplicate_guild") {
                      void studio.steerDuplicateToRotate(studio.candidate.gate.existing_context_id);
                    }
                  }}
                >
                  Rotate Token Instead
                </button>
              </div>
            </div>
          {:else}
            <form onsubmit={handleConfirmEnrollment}>
              {#if studio.candidate.gate.state === "ready_single_guild"}
                <div class="gate-box">
                  <p>
                    Ready to enroll <strong>{studio.candidate.gate.guild.name}</strong>
                    <span class="id-badge">•{guildLast4(studio.candidate.gate.guild.guild_id)}</span>
                  </p>
                </div>
              {:else if studio.candidate.gate.state === "select_guild"}
                <fieldset class="guild-fieldset">
                  <legend>Select exactly one server to enroll</legend>
                  {#each studio.candidate.gate.choices as choice (choice.guild.guild_id)}
                    <label
                      class={choice.existing_context_id !== null
                        ? "guild-choice is-disabled"
                        : "guild-choice"}
                    >
                      <input
                        type="radio"
                        name="selected-guild"
                        value={choice.guild.guild_id}
                        bind:group={studio.selectedGuildId}
                        disabled={choice.existing_context_id !== null}
                      />
                      <span>
                        <strong>{choice.guild.name}</strong>
                        <span class="id-badge">•{guildLast4(choice.guild.guild_id)}</span>
                        {#if choice.existing_context_id !== null}
                          <span class="muted"> — Already enrolled (use Rotate Token)</span>
                        {/if}
                      </span>
                    </label>
                  {/each}
                </fieldset>
              {/if}

              <div class="folder-fields">
                <label class="field">
                  <span>Harvest Base Directory (absolute path)</span>
                  <input
                    type="text"
                    bind:value={harvestBaseDir}
                    placeholder="C:\Users\you\DiscordArchives"
                    required
                  />
                </label>
                <label class="field">
                  <span>Audit Export Directory (absolute path)</span>
                  <input
                    type="text"
                    bind:value={auditExportDir}
                    placeholder="C:\Users\you\DiscordExports"
                    required
                  />
                </label>
              </div>

              <div class="modal-footer">
                <button
                  type="button"
                  class="btn btn-secondary"
                  onclick={() => void handleClose()}
                  disabled={studio.wizardBusy}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  class="btn btn-primary"
                  disabled={
                    studio.wizardBusy ||
                    studio.candidate.intent_status === "missing" ||
                    !studio.selectedGuildId ||
                    harvestBaseDir.trim().length === 0 ||
                    auditExportDir.trim().length === 0
                  }
                >
                  {studio.wizardBusy ? "Enrolling…" : "Enroll Server"}
                </button>
              </div>
            </form>
          {/if}
        </div>
      {/if}
    </div>
  </div>
{/if}
