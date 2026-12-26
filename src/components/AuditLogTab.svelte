<script lang="ts">
  import { guildLast4 } from "../lib/accent";
  import {
    AUDIT_CATEGORY_PILLS,
    auditCategoryLabel,
    filterAuditEntries,
    formatAuditDiffValue,
    formatAuditTimestamp,
  } from "../lib/audit";
  import { state as studio } from "../lib/state.svelte";

  const lease = $derived(studio.activeLease);
  const vault = $derived(studio.activeVault);
  const guildId = $derived(lease?.guild_id ?? "");
  const guildLabel = $derived(
    vault?.guild_name ?? (guildId ? `Guild •${guildLast4(guildId)}` : "Server")
  );
  const missingViewAuditLog = $derived(
    studio.channelTree !== null && !studio.channelTree.has_view_audit_log
  );

  const visibleEntries = $derived(
    filterAuditEntries(
      studio.auditEntries,
      studio.auditSelectedCategory,
      studio.auditSelectedActorId
    )
  );

  function handleActorChange(event: Event): void {
    const target = event.currentTarget as HTMLSelectElement;
    void studio.setAuditActor(target.value);
  }
</script>

<section
  class="audit-panel"
  aria-label="Audit Log Timeline"
  data-testid="audit-log-panel"
>
  <header class="audit-header">
    <div class="audit-header-text">
      <h3 class="audit-title">Audit Log</h3>
      <p class="muted audit-subtitle">
        Scoped to <strong>{guildLabel}</strong>
        {#if guildId}
          <span class="mono">•{guildLast4(guildId)}</span>
        {/if}
        — {visibleEntries.length}
        {visibleEntries.length === 1 ? "entry" : "entries"} shown
      </p>
    </div>

    <div class="audit-header-actions">
      <button
        type="button"
        class="btn btn-secondary btn-compact"
        onclick={() => void studio.loadAuditLog()}
        disabled={studio.auditLoading || studio.auditLoadingMore || !lease}
        data-testid="audit-refresh-btn"
      >
        {studio.auditLoading ? "Loading…" : "Refresh"}
      </button>
      <button
        type="button"
        class="btn btn-secondary btn-compact"
        onclick={() => void studio.exportAuditLogAs("json")}
        disabled={studio.auditExporting || visibleEntries.length === 0 || !lease}
        data-testid="audit-export-json-btn"
      >
        {studio.auditExporting ? "Exporting…" : "Export JSON"}
      </button>
      <button
        type="button"
        class="btn btn-secondary btn-compact"
        onclick={() => void studio.exportAuditLogAs("csv")}
        disabled={studio.auditExporting || visibleEntries.length === 0 || !lease}
        data-testid="audit-export-csv-btn"
      >
        {studio.auditExporting ? "Exporting…" : "Export CSV"}
      </button>
    </div>
  </header>

  {#if missingViewAuditLog}
    <div class="banner banner-warning" role="alert" data-testid="audit-perm-warning">
      <p>
        <strong>VIEW_AUDIT_LOG missing:</strong> This bot may not be able to
        read Discord audit logs for {guildLabel}.
      </p>
    </div>
  {/if}

  {#if studio.auditExportReceipt}
    <div class="banner banner-success" role="status" data-testid="audit-export-receipt">
      <div>
        <p>
          <strong>Exported {studio.auditExportReceipt.format.toUpperCase()}:</strong>
          {studio.auditExportReceipt.entry_count}
          {studio.auditExportReceipt.entry_count === 1 ? "entry" : "entries"}
          ({studio.auditExportReceipt.bytes_written} bytes)
        </p>
        <span class="banner-detail">{studio.auditExportReceipt.path}</span>
      </div>
    </div>
  {/if}

  {#if studio.auditExportError}
    <div class="banner banner-error" role="alert" data-testid="audit-export-error">
      <p>
        <strong>{studio.auditExportError.code}:</strong>
        {studio.auditExportError.message}
      </p>
    </div>
  {/if}

  <div class="filter-bar audit-filters">
    <div class="filter-row">
      <div class="filter-group">
        <span class="filter-label">Action Category</span>
        <div
          class="chip-row"
          role="group"
          aria-label="Action category filters"
          data-testid="audit-category-pills"
        >
          {#each AUDIT_CATEGORY_PILLS as pill (pill.value)}
            <button
              type="button"
              class={studio.auditSelectedCategory === pill.value
                ? "chip-btn is-active"
                : "chip-btn"}
              aria-pressed={studio.auditSelectedCategory === pill.value}
              onclick={() => void studio.setAuditCategory(pill.value)}
              data-testid={`audit-cat-${pill.value}`}
            >
              {pill.label}
            </button>
          {/each}
        </div>
      </div>

      <label class="inline-field audit-actor-field">
        <span class="filter-label">Actor</span>
        <select
          value={studio.auditSelectedActorId}
          onchange={handleActorChange}
          disabled={studio.auditLoading}
          data-testid="audit-actor-select"
        >
          <option value="">All actors</option>
          {#each studio.auditActors as actor (actor.id)}
            <option value={actor.id}>
              {actor.display_name}{actor.is_bot ? " [BOT]" : ""}
            </option>
          {/each}
        </select>
      </label>
    </div>
  </div>

  {#if studio.auditError}
    <div class="banner banner-error" role="alert" data-testid="audit-error">
      <p>
        <strong>{studio.auditError.code}:</strong>
        {studio.auditError.message}
      </p>
    </div>
  {/if}

  {#if studio.auditLoading && studio.auditEntries.length === 0}
    <div class="empty-card" data-testid="audit-loading">
      <p>Loading lease-scoped audit log entries…</p>
    </div>
  {:else if visibleEntries.length === 0}
    <div class="empty-card" data-testid="audit-empty">
      <h3>No audit log entries found</h3>
      <p>
        Try switching to <strong>All</strong> categories or selecting
        <strong>All actors</strong>, then refresh.
      </p>
    </div>
  {:else}
    <ol class="audit-list" data-testid="audit-entry-list">
      {#each visibleEntries as entry (entry.id)}
        <li class="audit-card" data-testid={`audit-entry-${entry.id}`}>
          <div class="audit-card-header">
            <div class="audit-card-title-row">
              <span class="audit-action-label">{entry.action_label}</span>
              <span class="meta-badge audit-cat-badge">
                {auditCategoryLabel(entry.category)}
              </span>
              {#if entry.actor}
                <span class="audit-actor-badge">
                  {entry.actor.display_name}
                  {#if entry.actor.is_bot}
                    <span class="meta-badge meta-badge-bot">BOT</span>
                  {/if}
                </span>
              {/if}
              {#if entry.channel}
                <span class="id-badge">#{entry.channel.display_name}</span>
              {/if}
              {#if entry.target}
                <span class="id-badge">Target: {entry.target.display_name}</span>
              {/if}
            </div>

            <time
              class="mono muted audit-timestamp"
              datetime={Number.isFinite(entry.timestamp_ms)
                ? new Date(entry.timestamp_ms).toISOString()
                : undefined}
            >
              {formatAuditTimestamp(entry.timestamp_ms)}
            </time>
          </div>

          <p class="audit-summary">{entry.summary}</p>

          {#if entry.reason || entry.count !== null || entry.message_id}
            <div class="audit-meta-row">
              {#if entry.reason}
                <span class="audit-meta-chip">
                  <strong>Reason:</strong> {entry.reason}
                </span>
              {/if}
              {#if entry.count !== null}
                <span class="audit-meta-chip mono">count: {entry.count}</span>
              {/if}
              {#if entry.message_id}
                <span class="audit-meta-chip mono">msg: {entry.message_id}</span>
              {/if}
            </div>
          {/if}

          {#if entry.changes.length > 0}
            <div class="audit-diff-grid" data-testid={`audit-diffs-${entry.id}`}>
              {#each entry.changes as diff (`${entry.id}-${diff.key}`)}
                <div class="audit-diff-card">
                  <div class="audit-diff-label">{diff.label}</div>
                  <div class="audit-diff-values">
                    <span class="audit-diff-before" title="Before">
                      <span class="audit-diff-tag">Before</span>
                      <span class="mono">{formatAuditDiffValue(diff.old_value)}</span>
                    </span>
                    <span class="audit-diff-arrow" aria-hidden="true">→</span>
                    <span class="audit-diff-after" title="After">
                      <span class="audit-diff-tag">After</span>
                      <span class="mono">{formatAuditDiffValue(diff.new_value)}</span>
                    </span>
                  </div>
                  {#if diff.summary}
                    <div class="audit-diff-summary muted">{diff.summary}</div>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        </li>
      {/each}
    </ol>

    {#if studio.auditHasMore && studio.auditNextBefore}
      <div class="audit-pagination">
        <button
          type="button"
          class="btn btn-secondary"
          onclick={() => void studio.loadMoreAuditLog()}
          disabled={studio.auditLoadingMore || studio.auditLoading}
          data-testid="audit-load-more-btn"
        >
          {studio.auditLoadingMore ? "Loading more…" : "Load More"}
        </button>
      </div>
    {/if}
  {/if}
</section>
