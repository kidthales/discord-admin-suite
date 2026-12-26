<script lang="ts">
  import { state as studio } from "../lib/state.svelte";
  import ExecutionModal from "./ExecutionModal.svelte";
  import {
    AUTHOR_KIND_OPTIONS,
    DATE_PRESETS,
    MEDIA_TYPE_CHIPS,
    extractDistinctAuthors,
    filterPreviewMessages,
    formatBytes,
    formatTimestampLabel,
    isMessageOlderThan14Days,
    isMessageSpared,
    summarizePreviewMessages,
    type AuthorKindFilter,
    type DatePreset,
  } from "../lib/workbench";

  interface TargetInfo {
    kind: "channel" | "thread";
    name: string;
    id: string;
    parentName: string | null;
    missingPermissions: string[];
  }

  let { target }: { target: TargetInfo } = $props();

  const filters = $derived(studio.workbenchFilters);
  const sparedSet = $derived(new Set(studio.sparedMessageIds));
  const distinctAuthors = $derived(extractDistinctAuthors(studio.previewMessages));

  const filteredMessages = $derived(
    filterPreviewMessages(
      studio.previewMessages,
      filters,
      studio.sparedMessageIds
    )
  );

  const previewRows = $derived(
    filteredMessages.map((msg) => ({
      msg,
      spared: isMessageSpared(msg, sparedSet, filters.protect_pinned),
      pinnedLocked: msg.pinned && filters.protect_pinned,
      older14d: isMessageOlderThan14Days(msg.timestamp_iso),
    }))
  );

  const summary = $derived(
    summarizePreviewMessages(
      filteredMessages,
      studio.sparedMessageIds,
      filters.protect_pinned,
      Date.now(),
      filters
    )
  );

  const missingScanPermissions = $derived(
    target.missingPermissions.filter(
      (p) => p === "VIEW_CHANNEL" || p === "READ_MESSAGE_HISTORY" || p === "CONNECT"
    )
  );

  function attachmentBadgeLabel(kind: string): string {
    if (kind === "image") return "IMG";
    if (kind === "video") return "VID";
    if (kind === "audio") return "AUD";
    return "FILE";
  }

  function handleDatePreset(preset: DatePreset): void {
    if (preset === "custom") {
      studio.updateWorkbenchFilters({ date_preset: preset });
    } else {
      studio.updateWorkbenchFilters({
        date_preset: preset,
        date_from: "",
        date_to: "",
      });
    }
  }

  function handleMinAgeChange(rawValue: string): void {
    const trimmed = rawValue.trim();
    if (trimmed === "") {
      studio.updateWorkbenchFilters({ min_age_days: null });
      return;
    }
    const parsed = Number.parseInt(trimmed, 10);
    if (Number.isNaN(parsed) || parsed < 0) {
      studio.updateWorkbenchFilters({ min_age_days: null });
      return;
    }
    studio.updateWorkbenchFilters({ min_age_days: parsed });
  }
</script>

<div class="workbench-panel" data-testid="search-preview-workbench">
  <header class="workbench-target-header">
    <div>
      <h3 class="workbench-target-title">
        {target.kind === "thread" ? "Thread" : "Channel"}: {target.name}
      </h3>
      <p class="mono muted workbench-target-meta">
        ID: {target.id}
        {#if target.parentName}
          · {target.parentName}
        {/if}
      </p>
    </div>
    <div class="workbench-header-actions">
      <button
        type="button"
        class="btn btn-compact btn-primary"
        onclick={() => void studio.scanChannel({ channelId: target.id })}
        disabled={studio.scanLoading || studio.scanLoadingMore || missingScanPermissions.length > 0 || studio.isJobActive}
        data-testid="scan-channel-btn"
      >
        {studio.scanLoading ? "Scanning…" : "Scan Channel"}
      </button>
      <button
        type="button"
        class="btn btn-compact btn-secondary"
        onclick={() => studio.resetWorkbenchFilters()}
        data-testid="reset-filters-btn"
      >
        Reset Filters
      </button>
    </div>
  </header>

  {#if studio.scanError}
    <div class="banner banner-error" role="alert" data-testid="scan-error-banner">
      <p>
        <strong>{studio.scanError.code}:</strong>
        {studio.scanError.message}
      </p>
    </div>
  {/if}

  {#if target.missingPermissions.length > 0}
    <p class="vault-recovery-note" role="status">
      Pre-flight permission warning: missing {target.missingPermissions.join(", ")}.
    </p>
  {:else}
    <p class="muted workbench-perm-ok">
      All required scan and purge permissions are granted for this target.
    </p>
  {/if}

  <section class="filter-bar" aria-label="Search and preview filters">
    <div class="filter-row">
      <div class="filter-group" role="group" aria-label="Date range presets">
        <span class="filter-label">Date</span>
        <div class="chip-row">
          {#each DATE_PRESETS as preset (preset.value)}
            <button
              type="button"
              class={filters.date_preset === preset.value
                ? "chip-btn is-active"
                : "chip-btn"}
              aria-pressed={filters.date_preset === preset.value}
              onclick={() => handleDatePreset(preset.value)}
              data-testid={`date-preset-${preset.value}`}
            >
              {preset.label}
            </button>
          {/each}
        </div>
      </div>

      {#if filters.date_preset === "custom"}
        <div class="filter-date-inputs" data-testid="custom-date-picker">
          <label class="inline-field">
            <span>From</span>
            <input
              type="date"
              value={filters.date_from}
              oninput={(e) =>
                studio.updateWorkbenchFilters({
                  date_from: (e.currentTarget as HTMLInputElement).value,
                })}
              data-testid="date-from-input"
            />
          </label>
          <label class="inline-field">
            <span>To</span>
            <input
              type="date"
              value={filters.date_to}
              oninput={(e) =>
                studio.updateWorkbenchFilters({
                  date_to: (e.currentTarget as HTMLInputElement).value,
                })}
              data-testid="date-to-input"
            />
          </label>
        </div>
      {/if}
    </div>

    <div class="filter-row">
      <div class="filter-group" role="group" aria-label="Media type filter">
        <span class="filter-label">Media</span>
        <div class="chip-row">
          {#each MEDIA_TYPE_CHIPS as chip (chip.value)}
            <button
              type="button"
              class={filters.media_type === chip.value
                ? "chip-btn is-active"
                : "chip-btn"}
              aria-pressed={filters.media_type === chip.value}
              onclick={() =>
                studio.updateWorkbenchFilters({ media_type: chip.value })}
              data-testid={`media-chip-${chip.value}`}
            >
              {chip.label}
            </button>
          {/each}
        </div>
      </div>

      <div class="filter-group filter-group-authors">
        <label class="inline-field">
          <span class="filter-label">Author Type</span>
          <select
            value={filters.author_kind}
            onchange={(e) =>
              studio.updateWorkbenchFilters({
                author_kind: (e.currentTarget as HTMLSelectElement)
                  .value as AuthorKindFilter,
              })}
            data-testid="author-kind-select"
          >
            {#each AUTHOR_KIND_OPTIONS as opt (opt.value)}
              <option value={opt.value}>{opt.label}</option>
            {/each}
          </select>
        </label>

        <label class="inline-field">
          <span class="filter-label">Author</span>
          <select
            value={filters.author_username}
            onchange={(e) =>
              studio.updateWorkbenchFilters({
                author_username: (e.currentTarget as HTMLSelectElement).value,
              })}
            data-testid="author-username-select"
          >
            <option value="">Any author</option>
            {#each distinctAuthors as author (author.username)}
              <option value={author.username}>
                {author.username}{author.is_bot ? " [BOT]" : ""}
              </option>
            {/each}
          </select>
        </label>
      </div>
    </div>

    <div class="filter-row filter-row-guards">
      <div class="pinned-guard" data-testid="protect-pinned-guard">
        <label class="checkbox-label">
          <input
            type="checkbox"
            checked={filters.protect_pinned}
            disabled={!studio.protectPinnedUnlocked}
            onchange={(e) =>
              studio.updateWorkbenchFilters({
                protect_pinned: (e.currentTarget as HTMLInputElement).checked,
              })}
            data-testid="protect-pinned-checkbox"
          />
          <span>
            <strong>Protect Pinned</strong>
            {#if !studio.protectPinnedUnlocked}
              <span class="pin-lock-tag" data-testid="protect-pinned-locked-badge">
                🔒 Locked ON
              </span>
            {/if}
          </span>
        </label>
        <button
          type="button"
          class="btn btn-compact btn-secondary"
          onclick={() =>
            studio.setProtectPinnedUnlocked(!studio.protectPinnedUnlocked)}
          data-testid="toggle-pinned-lock-btn"
        >
          {studio.protectPinnedUnlocked ? "Re-lock ON" : "Unlock Override"}
        </button>
      </div>

      <button
        type="button"
        class="btn btn-compact btn-secondary"
        aria-expanded={studio.advancedDrawerOpen}
        aria-controls="advanced-filter-drawer"
        onclick={() => studio.setAdvancedDrawerOpen(!studio.advancedDrawerOpen)}
        data-testid="advanced-drawer-toggle"
      >
        {studio.advancedDrawerOpen ? "Hide Advanced" : "Advanced"}
      </button>
    </div>

    {#if studio.advancedDrawerOpen}
      <div
        id="advanced-filter-drawer"
        class="advanced-drawer"
        data-testid="advanced-filter-drawer"
      >
        <label class="field">
          <span>Message text contains</span>
          <input
            type="text"
            placeholder="Filter preview text or username…"
            value={filters.query}
            oninput={(e) =>
              studio.updateWorkbenchFilters({
                query: (e.currentTarget as HTMLInputElement).value,
              })}
            data-testid="advanced-query-input"
          />
        </label>

        <label class="field">
          <span>Attachment filename / extension</span>
          <input
            type="text"
            placeholder="e.g. .png, screenshot, report.pdf"
            value={filters.filename_filter}
            oninput={(e) =>
              studio.updateWorkbenchFilters({
                filename_filter: (e.currentTarget as HTMLInputElement).value,
              })}
            data-testid="advanced-filename-input"
          />
        </label>

        <label class="field">
          <span>Minimum age (days)</span>
          <input
            type="number"
            min="0"
            step="1"
            placeholder="0"
            value={filters.min_age_days ?? ""}
            oninput={(e) =>
              handleMinAgeChange((e.currentTarget as HTMLInputElement).value)}
            data-testid="advanced-min-age-input"
          />
        </label>

        <label class="field">
          <span>Keep newest N messages</span>
          <input
            type="number"
            min="0"
            step="1"
            placeholder="0"
            value={filters.keep_recent_n ?? ""}
            oninput={(e) => {
              const raw = (e.currentTarget as HTMLInputElement).value.trim();
              const parsed = raw === "" ? null : Number.parseInt(raw, 10);
              studio.updateWorkbenchFilters({
                keep_recent_n: parsed !== null && !Number.isNaN(parsed) && parsed >= 0 ? parsed : null,
              });
            }}
            data-testid="advanced-keep-recent-input"
          />
        </label>

        <label class="field">
          <span>Max total reactions</span>
          <input
            type="number"
            min="0"
            step="1"
            placeholder="Any"
            value={filters.max_total_reactions ?? ""}
            oninput={(e) => {
              const raw = (e.currentTarget as HTMLInputElement).value.trim();
              const parsed = raw === "" ? null : Number.parseInt(raw, 10);
              studio.updateWorkbenchFilters({
                max_total_reactions: parsed !== null && !Number.isNaN(parsed) && parsed >= 0 ? parsed : null,
              });
            }}
            data-testid="advanced-max-reactions-input"
          />
        </label>

        <label class="field">
          <span>Content regex</span>
          <input
            type="text"
            placeholder="e.g. ^!bot|invoice-[0-9]+"
            value={filters.content_regex}
            oninput={(e) =>
              studio.updateWorkbenchFilters({
                content_regex: (e.currentTarget as HTMLInputElement).value,
              })}
            data-testid="advanced-content-regex-input"
          />
        </label>

        <div class="advanced-checkboxes">
          <label class="checkbox-label">
            <input
              type="checkbox"
              checked={filters.attachments_only}
              onchange={(e) =>
                studio.updateWorkbenchFilters({
                  attachments_only: (e.currentTarget as HTMLInputElement).checked,
                })}
              data-testid="advanced-attachments-only"
            />
            <span>Attachments only</span>
          </label>

          <label class="checkbox-label">
            <input
              type="checkbox"
              checked={filters.exclude_if_me_reacted}
              onchange={(e) =>
                studio.updateWorkbenchFilters({
                  exclude_if_me_reacted: (e.currentTarget as HTMLInputElement).checked,
                })}
              data-testid="advanced-exclude-me-reacted"
            />
            <span>Spare if bot reacted</span>
          </label>

          <label class="checkbox-label">
            <input
              type="checkbox"
              checked={filters.hide_spared}
              onchange={(e) =>
                studio.updateWorkbenchFilters({
                  hide_spared: (e.currentTarget as HTMLInputElement).checked,
                })}
              data-testid="advanced-hide-spared"
            />
            <span>Hide spared messages</span>
          </label>
        </div>
      </div>
    {/if}
  </section>

  <section class="preview-toolbar" aria-label="Preview summary">
    <div class="preview-stats" data-testid="preview-summary">
      <span><strong>{summary.matched_count}</strong> matched</span>
      <span><strong>{summary.targeted_count}</strong> targeted</span>
      <span><strong>{summary.spared_count}</strong> spared</span>
      {#if summary.protected_pinned_count > 0}
        <span class="muted">
          ({summary.protected_pinned_count} pinned protected)
        </span>
      {/if}
      <span class="muted">
        {summary.attachment_count} attachment{summary.attachment_count === 1 ? "" : "s"}
        · {formatBytes(summary.total_bytes)}
      </span>
      {#if summary.older_than_14d_count > 0}
        <span class="status-pill status-warning" data-testid="older-14d-summary">
          {summary.older_than_14d_count} older than 14d
        </span>
      {/if}
    </div>

    <div class="preview-bulk-actions">
      <button
        type="button"
        class="btn btn-compact btn-secondary"
        onclick={() => studio.spareAllShown()}
        disabled={filteredMessages.length === 0}
        data-testid="spare-all-btn"
      >
        Spare All Shown
      </button>
      <button
        type="button"
        class="btn btn-compact btn-secondary"
        onclick={() => studio.includeAllShown()}
        disabled={filteredMessages.length === 0}
        data-testid="include-all-btn"
      >
        Include All Shown
      </button>
      <button
        type="button"
        class="btn btn-compact btn-primary"
        onclick={() => studio.openExecutionModal()}
        disabled={summary.targeted_count === 0}
        data-testid="open-execution-modal-btn"
      >
        Execute Action…
      </button>
    </div>
  </section>

  {#if studio.previewMessages.length === 0}
    <div class="empty-card" data-testid="preview-empty-state">
      <h3>No preview messages loaded</h3>
      <p>
        Configure your filters above. Message previews for this target will appear
        here with attachment badges and individual spare checkboxes once scanned.
      </p>
    </div>
  {:else if filteredMessages.length === 0}
    <div class="empty-card" data-testid="preview-no-matches">
      <h3>No messages match the current filters</h3>
      <p>Adjust your date range, media type, author, or Advanced filters.</p>
    </div>
  {:else}
    <ul class="preview-list" aria-label="Message preview cards" data-testid="preview-list">
      {#each previewRows as { msg, spared, pinnedLocked, older14d } (msg.id)}
        <li
          class={spared ? "preview-card is-spared" : "preview-card"}
          data-testid={`preview-card-${msg.id}`}
        >
          <div class="preview-card-header">
            <div class="preview-author">
              <span class="preview-avatar" aria-hidden="true">
                {msg.author_username.slice(0, 1).toUpperCase()}
              </span>
              <span class="preview-author-name">{msg.author_username}</span>
              {#if msg.author_is_bot}
                <span class="meta-badge meta-badge-bot">BOT</span>
              {/if}
              {#if msg.pinned}
                <span class="meta-badge meta-badge-pinned">PINNED</span>
              {/if}
              {#if older14d}
                <span
                  class="meta-badge meta-badge-old"
                  title="Older than 14 days (outside Discord bulk-delete window)"
                >
                  &gt;14d
                </span>
              {/if}
            </div>

            <div class="preview-card-controls">
              <time class="mono muted" datetime={msg.timestamp_iso}>
                {formatTimestampLabel(msg.timestamp_iso)}
              </time>
              <label
                class="spare-control"
                title={pinnedLocked
                  ? "Pinned messages are spared while Protect Pinned is ON"
                  : "Spare this message from action"}
              >
                <input
                  type="checkbox"
                  checked={spared}
                  disabled={pinnedLocked}
                  onchange={() => studio.toggleSpareMessage(msg.id)}
                  data-testid={`spare-checkbox-${msg.id}`}
                />
                <span>{pinnedLocked ? "Spared (Pinned)" : "Spare"}</span>
              </label>
            </div>
          </div>

          {#if msg.content.trim() !== ""}
            <p class="preview-content">{msg.content}</p>
          {/if}

          {#if msg.attachments.length > 0}
            <ul class="attachment-list" aria-label={`Attachments for message ${msg.id}`}>
              {#each msg.attachments as att (att.id)}
                <li class="attachment-badge" data-testid={`attachment-badge-${att.id}`}>
                  <span class="attachment-kind mono">
                    {attachmentBadgeLabel(att.kind)}
                  </span>
                  <span class="attachment-name">{att.filename}</span>
                  <span class="mono muted">{formatBytes(att.size_bytes)}</span>
                </li>
              {/each}
            </ul>
          {/if}
        </li>
      {/each}
    </ul>

    {#if !studio.scanExhausted && studio.scanNextBefore}
      <div class="audit-pagination">
        <button
          type="button"
          class="btn btn-secondary"
          onclick={() => void studio.loadMoreScanMessages(target.id)}
          disabled={studio.scanLoadingMore || studio.scanLoading || studio.isJobActive}
          data-testid="scan-load-more-btn"
        >
          {studio.scanLoadingMore ? "Loading older messages…" : "Load More"}
        </button>
      </div>
    {/if}
  {/if}

  <ExecutionModal {target} messages={filteredMessages} />
</div>
