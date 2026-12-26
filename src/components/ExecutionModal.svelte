<script lang="ts">
  import { guildAccentColor, guildLast4 } from "../lib/accent";
  import {
    EXECUTION_MODE_OPTIONS,
    MAX_AUDIT_LOG_REASON_LENGTH,
    estimateExecutionEta,
    expectedUnlockPhrase,
    formatDuration,
    getExecutionModeOption,
    isUnlockPhraseValid,
    type ExecutionMode,
  } from "../lib/execution";
  import { state as studio } from "../lib/state.svelte";
  import type { MessagePreviewItem } from "../lib/workbench";

  interface TargetInfo {
    kind: "channel" | "thread";
    name: string;
    id: string;
    parentName: string | null;
    missingPermissions: string[];
  }

  let {
    target,
    messages,
  }: {
    target: TargetInfo;
    messages: readonly MessagePreviewItem[];
  } = $props();

  let confirmInput = $state("");
  let auditLogReason = $state("");

  const lease = $derived(studio.activeLease);
  const vault = $derived(studio.activeVault);
  const guildId = $derived(lease?.guild_id ?? "");
  const guildName = $derived(
    vault?.guild_name ?? (guildId ? `Guild •${guildLast4(guildId)}` : "Server")
  );
  const last4 = $derived(guildId ? guildLast4(guildId) : "----");
  const accent = $derived(guildId ? guildAccentColor(guildId) : "#3366AA");

  const mode = $derived(studio.executionMode);
  const modeOption = $derived(getExecutionModeOption(mode));
  const job = $derived(studio.executionJob);

  const missingManageMessages = $derived(
    target.missingPermissions.includes("MANAGE_MESSAGES")
  );
  const missingReadPerms = $derived(
    target.missingPermissions.filter(
      (p) =>
        p === "VIEW_CHANNEL" || p === "READ_MESSAGE_HISTORY" || p === "CONNECT"
    )
  );
  const purgePermissionBlocked = $derived(
    (modeOption.purges_messages && missingManageMessages) ||
      missingReadPerms.length > 0
  );

  const eta = $derived(
    estimateExecutionEta(
      mode,
      messages,
      studio.sparedMessageIds,
      studio.workbenchFilters.protect_pinned
    )
  );

  const requiredPhrase = $derived(
    guildId ? expectedUnlockPhrase(guildId, target.name) : `/#${target.name}`
  );
  const unlockValid = $derived(
    !modeOption.destructive ||
      (guildId !== "" && isUnlockPhraseValid(confirmInput, guildId, target.name))
  );

  const canStart = $derived(
    lease !== null &&
      !purgePermissionBlocked &&
      eta.total_targeted > 0 &&
      unlockValid &&
      !studio.executionBusy
  );

  const isJobRunning = $derived(
    job !== null &&
      (job.phase === "downloading" ||
        job.phase === "purging" ||
        job.phase === "paused" ||
        job.phase === "draining")
  );

  const isJobFinished = $derived(
    job !== null && (job.phase === "completed" || job.phase === "cancelled")
  );

  const downloadPct = $derived(
    job && job.total_messages > 0
      ? Math.min(100, Math.round((job.downloaded_messages / job.total_messages) * 100))
      : 0
  );
  const purgePct = $derived(
    job && job.total_messages > 0
      ? Math.min(100, Math.round((job.purged_messages / job.total_messages) * 100))
      : 0
  );

  const jobModeOption = $derived(
    job ? getExecutionModeOption(job.mode) : modeOption
  );

  $effect(() => {
    if (!studio.executionModalOpen) {
      confirmInput = "";
      auditLogReason = "";
    }
  });

  function handleSelectMode(nextMode: ExecutionMode): void {
    studio.setExecutionMode(nextMode);
  }

  function handleClose(): void {
    if (isJobRunning) return;
    confirmInput = "";
    auditLogReason = "";
    studio.closeExecutionModal();
  }

  async function handleStart(event: Event): Promise<void> {
    event.preventDefault();
    if (!canStart) return;
    const ok = await studio.startExecution({
      mode,
      channelId: target.id,
      channelName: target.name,
      confirmText: confirmInput,
      auditLogReason,
      messages,
      sparedIds: studio.sparedMessageIds,
      protectPinned: studio.workbenchFilters.protect_pinned,
    });
    if (ok) {
      confirmInput = "";
    }
  }
</script>

{#if studio.executionModalOpen}
  <div class="modal-backdrop" role="presentation" data-testid="execution-modal-backdrop">
    <div
      class="modal execution-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="execution-modal-title"
      data-testid="execution-modal"
      style="--vault-accent: {accent}"
    >
      <header class="modal-header execution-modal-header">
        <div class="execution-identity">
          <span
            class="vault-avatar execution-avatar"
            aria-hidden="true"
          >
            {guildName.slice(0, 1).toUpperCase()}
          </span>
          <div>
            <h2 id="execution-modal-title" class="execution-title">
              {guildName}
              <span
                class="id-badge execution-last4-badge"
                data-testid="execution-guild-last4"
              >
                •{last4}
              </span>
            </h2>
            <p class="mono muted execution-target-sub">
              Target: #{target.name.replace(/^#/, "")}
              {#if lease}
                · epoch {lease.lease_epoch}
              {/if}
            </p>
          </div>
        </div>

        <button
          type="button"
          class="btn btn-secondary btn-compact"
          onclick={handleClose}
          disabled={isJobRunning}
          data-testid="execution-close-btn"
        >
          {isJobRunning ? "Running…" : "Close"}
        </button>
      </header>

      {#if job}
        <!-- Live Two-Phase Execution Progress -->
        <section class="execution-progress" data-testid="execution-progress-view">
          <div class="execution-status-row">
            <span
              class={job.phase === "completed"
                ? "status-pill status-ok"
                : job.phase === "cancelled" || job.phase === "draining"
                  ? "status-pill status-warning"
                  : "status-pill"}
              data-testid="execution-phase-pill"
            >
              {job.phase.toUpperCase()}
            </span>
            <span class="mono muted">{jobModeOption.label}</span>
          </div>

          {#if job.status_message}
            <p class="execution-status-message" role="status" data-testid="execution-status-message">
              {job.status_message}
            </p>
          {/if}

          {#if job.audit_log_reason}
            <p class="field-hint">
              Audit Log Reason: <span class="mono">{job.audit_log_reason}</span>
            </p>
          {/if}

          {#if jobModeOption.downloads_media}
            <div class="phase-card" data-testid="phase-download-card">
              <div class="phase-card-header">
                <strong>Phase 1 — Download Media</strong>
                <span class="mono" data-testid="phase-download-counts">
                  {job.downloaded_messages} / {job.total_messages} msgs ·
                  {job.downloaded_attachments} / {job.total_attachments} attachments
                </span>
              </div>
              <progress
                class="phase-progress"
                max="100"
                value={downloadPct}
                aria-label="Download media progress"
              ></progress>
            </div>
          {/if}

          {#if jobModeOption.purges_messages}
            <div class="phase-card" data-testid="phase-purge-card">
              <div class="phase-card-header">
                <strong>
                  {jobModeOption.downloads_media
                    ? "Phase 2 — Purge Messages"
                    : "Purge Messages"}
                </strong>
                <span class="mono" data-testid="phase-purge-counts">
                  {job.purged_messages} / {job.total_messages} purged
                  {#if job.failed_messages > 0}
                    · {job.failed_messages} failed
                  {/if}
                </span>
              </div>
              <progress
                class="phase-progress phase-progress-purge"
                max="100"
                value={purgePct}
                aria-label="Purge messages progress"
              ></progress>
            </div>
          {/if}

          <footer class="modal-footer execution-controls">
            {#if !isJobFinished}
              {#if job.mode !== "download_only"}
                {#if job.phase === "paused"}
                  <button
                    type="button"
                    class="btn btn-primary"
                    onclick={() => void studio.resumeExecution()}
                    disabled={job.cancel_requested || studio.executionBusy}
                    data-testid="execution-resume-btn"
                  >
                    Resume
                  </button>
                {:else}
                  <button
                    type="button"
                    class="btn btn-secondary"
                    onclick={() => void studio.pauseExecution()}
                    disabled={job.phase === "draining" || studio.executionBusy}
                    data-testid="execution-pause-btn"
                  >
                    Pause
                  </button>
                {/if}
              {/if}

              <button
                type="button"
                class="btn btn-danger-outline"
                onclick={() => void studio.cancelAndDrainExecution()}
                disabled={job.phase === "draining" || studio.executionBusy}
                data-testid="execution-cancel-drain-btn"
              >
                {job.phase === "draining" ? "Draining…" : "Cancel & Drain"}
              </button>
            {:else}
              <button
                type="button"
                class="btn btn-primary"
                onclick={handleClose}
                data-testid="execution-done-btn"
              >
                Done
              </button>
            {/if}
          </footer>
        </section>
      {:else}
        <!-- Confirmation & Mode Selection Form -->
        <form class="execution-form" onsubmit={handleStart}>
          <fieldset class="mode-fieldset">
            <legend class="filter-label">Execution Mode</legend>
            <div class="mode-grid">
              {#each EXECUTION_MODE_OPTIONS as opt (opt.value)}
                <label
                  class={mode === opt.value
                    ? opt.destructive
                      ? "mode-option is-selected is-destructive"
                      : "mode-option is-selected"
                    : "mode-option"}
                  data-testid={`mode-option-${opt.value}`}
                >
                  <input
                    type="radio"
                    name="execution-mode"
                    value={opt.value}
                    checked={mode === opt.value}
                    onchange={() => handleSelectMode(opt.value)}
                    data-testid={`mode-radio-${opt.value}`}
                  />
                  <span class="mode-option-body">
                    <span class="mode-option-title">
                      <strong>{opt.label}</strong>
                      {#if opt.destructive}
                        <span class="meta-badge meta-badge-old">DESTRUCTIVE</span>
                      {:else}
                        <span class="meta-badge meta-badge-pinned">SAFE</span>
                      {/if}
                    </span>
                    <span class="mode-option-desc">{opt.description}</span>
                  </span>
                </label>
              {/each}
            </div>
          </fieldset>

          {#if purgePermissionBlocked}
            <div class="banner banner-error" role="alert" data-testid="execution-perm-blocked">
              <p>
                {#if missingReadPerms.length > 0}
                  <strong>Missing {missingReadPerms.join(", ")}:</strong> this bot cannot access
                  messages in #{target.name.replace(/^#/, "")}. Grant channel read permissions in Discord.
                {:else}
                  <strong>Missing MANAGE_MESSAGES:</strong> this bot cannot purge
                  messages in #{target.name.replace(/^#/, "")}. Switch to
                  <strong>Download Media Only</strong> or grant permission in Discord.
                {/if}
              </p>
            </div>
          {/if}

          <section
            class="eta-panel"
            aria-label="Estimated duration and rate limits"
            data-testid="execution-eta-panel"
          >
            <div class="eta-row">
              <span>Targeted Messages</span>
              <strong class="mono">{eta.total_targeted}</strong>
            </div>
            <div class="eta-row">
              <span>Attachments</span>
              <strong class="mono">{eta.attachment_count}</strong>
            </div>
            {#if modeOption.purges_messages}
              <div class="eta-row">
                <span>Recent (&le;14d, bulk delete)</span>
                <strong class="mono">{eta.recent_count}</strong>
              </div>
              <div class="eta-row">
                <span>Older (&gt;14d, 1-by-1 slow delete)</span>
                <strong class="mono">{eta.older_than_14d_count}</strong>
              </div>
            {/if}
            {#if modeOption.downloads_media && modeOption.purges_messages}
              <div class="eta-row">
                <span>Phase breakdown</span>
                <span class="mono muted">
                  P1 {formatDuration(eta.estimated_download_seconds)} ·
                  P2 {formatDuration(eta.estimated_purge_seconds)}
                </span>
              </div>
            {/if}
            <div class="eta-row eta-total">
              <span>Estimated Total Time</span>
              <strong class="mono" data-testid="execution-eta-label">
                {eta.eta_label}
              </strong>
            </div>

            {#if eta.uses_slow_delete}
              <p class="eta-warning" data-testid="execution-old-eta-warning">
                Discord prohibits bulk-deleting messages older than 14 days.
                {eta.older_than_14d_count} message{eta.older_than_14d_count === 1 ? "" : "s"}
                will be deleted 1-by-1 under per-channel rate limits.
              </p>
            {/if}
          </section>

          <label class="field">
            <span>Audit Log Reason <span class="muted">(optional, max {MAX_AUDIT_LOG_REASON_LENGTH} chars)</span></span>
            <input
              type="text"
              maxlength={MAX_AUDIT_LOG_REASON_LENGTH}
              placeholder="e.g. Monthly archive & channel cleanup"
              bind:value={auditLogReason}
              data-testid="execution-audit-reason-input"
            />
          </label>

          {#if modeOption.destructive}
            <div class="unlock-box" data-testid="execution-unlock-box">
              <label class="field">
                <span>
                  Type <code class="mono" data-testid="execution-required-phrase">{requiredPhrase}</code>
                  to unlock permanent deletion
                </span>
                <input
                  type="text"
                  autocomplete="off"
                  spellcheck="false"
                  placeholder={requiredPhrase}
                  bind:value={confirmInput}
                  data-testid="execution-confirm-input"
                />
              </label>
              <p class="field-hint">
                Disambiguation guard: typing <code class="mono">#{target.name.replace(/^#/, "")}</code>
                alone is rejected. Include the server suffix <code class="mono">{last4}/</code>
                to confirm you are targeting <strong>{guildName}</strong>.
              </p>
              {#if confirmInput.trim() !== "" && !unlockValid}
                <p class="unlock-error" role="alert" data-testid="execution-unlock-error">
                  Phrase does not match <code class="mono">{requiredPhrase}</code>.
                </p>
              {/if}
            </div>
          {/if}

          <footer class="modal-footer">
            <button
              type="button"
              class="btn btn-secondary"
              onclick={handleClose}
            >
              Cancel
            </button>
            <button
              type="submit"
              class={modeOption.destructive ? "btn btn-danger" : "btn btn-primary"}
              disabled={!canStart}
              data-testid="execution-start-btn"
            >
              {modeOption.label}
            </button>
          </footer>
        </form>
      {/if}
    </div>
  </div>
{/if}
