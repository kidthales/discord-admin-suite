<script lang="ts">
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { onMount } from "svelte";
  import { guildAccentColor, guildLast4 } from "../lib/accent";
  import {
    EVENT_HARVEST_PROGRESS,
    EVENT_PURGE_PROGRESS,
    type ChannelPermissionReport,
    type HarvestProgress,
    type PurgeProgress,
  } from "../lib/ipc";
  import { state as studio } from "../lib/state.svelte";
  import AuditLogTab from "./AuditLogTab.svelte";
  import SearchPreviewWorkbench from "./SearchPreviewWorkbench.svelte";

  const lease = $derived(studio.activeLease);
  const vault = $derived(studio.activeVault);
  const guildId = $derived(lease?.guild_id ?? "");
  const guildName = $derived(vault?.guild_name ?? `Guild •${guildLast4(guildId)}`);
  const accent = $derived(guildId ? guildAccentColor(guildId) : "#3366AA");
  const last4 = $derived(guildId ? guildLast4(guildId) : "----");
  const botHandle = $derived(
    studio.botUsername
      ? `@${studio.botUsername}`
      : lease?.bot_app_id
        ? `@app-${guildLast4(lease.bot_app_id)}`
        : "@bot"
  );

  function missingPermissionBadges(report: ChannelPermissionReport): string[] {
    const badges: string[] = [];
    if (!report.can_view_channel) badges.push("VIEW_CHANNEL");
    if (!report.can_read_history) badges.push("READ_MESSAGE_HISTORY");
    if (!report.can_manage_messages) badges.push("MANAGE_MESSAGES");
    return badges;
  }

  function channelPrefix(channelType: number): string {
    if (channelType === 2 || channelType === 13) return "VC";
    if (channelType === 10 || channelType === 11 || channelType === 12) {
      return "↳";
    }
    return "#";
  }

  const selectedEntry = $derived.by(() => {
    const tree = studio.channelTree;
    if (!tree) return null;
    if (studio.selectedThreadId) {
      for (const cat of tree.categories) {
        for (const ch of cat.channels) {
          const found = ch.threads.find(
            (t) => t.thread.id === studio.selectedThreadId
          );
          if (found) {
            return {
              kind: "thread" as const,
              name: found.thread.name,
              id: found.thread.id,
              permissions: found.permissions,
              parentName: ch.channel.name,
            };
          }
        }
      }
      const orphan = tree.orphan_threads.find(
        (t) => t.thread.id === studio.selectedThreadId
      );
      if (orphan) {
        return {
          kind: "thread" as const,
          name: orphan.thread.name,
          id: orphan.thread.id,
          permissions: orphan.permissions,
          parentName: null,
        };
      }
    }
    if (studio.selectedChannelId) {
      for (const cat of tree.categories) {
        const found = cat.channels.find(
          (c) => c.channel.id === studio.selectedChannelId
        );
        if (found) {
          return {
            kind: "channel" as const,
            name: found.channel.name,
            id: found.channel.id,
            permissions: found.permissions,
            parentName: cat.category_name,
          };
        }
      }
    }
    return null;
  });

  onMount(() => {
    const hasTauri =
      typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
    if (!hasTauri) return;

    let active = true;
    const unlisteners: UnlistenFn[] = [];

    const register = <T>(
      eventName: string,
      handler: (payload: T) => void
    ): void => {
      void listen<T>(eventName, (event) => {
        handler(event.payload);
      })
        .then((fn) => {
          if (active) {
            unlisteners.push(fn);
          } else {
            fn();
          }
        })
        .catch(() => {
          // Best-effort subscription if the Tauri event bridge is unavailable.
        });
    };

    register<HarvestProgress>(EVENT_HARVEST_PROGRESS, (payload) => {
      studio.handleHarvestProgress(payload);
    });
    register<PurgeProgress>(EVENT_PURGE_PROGRESS, (payload) => {
      studio.handlePurgeProgress(payload);
    });

    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        void Promise.resolve(unlisten()).catch(() => {
          // Best-effort cleanup if the Tauri event bridge is already torn down.
        });
      }
    };
  });
</script>

<section
  class="workspace"
  aria-label="Single-Safe Server Workspace"
  data-testid="server-workspace"
  style="--vault-accent: {accent}"
>
  <header class="workspace-header">
    <div class="workspace-identity">
      <span
        class="vault-avatar"
        aria-label={`${guildName} icon`}
        data-testid="workspace-server-icon"
      >
        {guildName.slice(0, 1).toUpperCase()}
      </span>

      <div class="workspace-identity-text">
        <div class="workspace-title-row">
          <h2 class="workspace-guild-name">{guildName}</h2>
          <span
            class="id-badge"
            title={`Guild ID: ${guildId}`}
            data-testid="workspace-guild-last4"
          >
            •{last4}
          </span>
        </div>
        <div class="workspace-sub-row">
          <span class="mono workspace-bot-handle" data-testid="workspace-bot-handle">
            {botHandle}
          </span>
          {#if lease}
            <span class="mono muted" data-testid="workspace-epoch">
              epoch {lease.lease_epoch}
            </span>
          {/if}
          {#if studio.isJobActive && lease?.active_operation}
            <span class="status-pill status-warning" data-testid="workspace-job-pill">
              Active: {lease.active_operation}
            </span>
          {/if}
        </div>
      </div>
    </div>

    <div class="workspace-actions">
      <button
        type="button"
        class="btn btn-secondary"
        onclick={() => void studio.loadChannelTree()}
        disabled={studio.channelsLoading || !lease}
      >
        {studio.channelsLoading ? "Loading…" : "Refresh Channels"}
      </button>
      <button
        type="button"
        class="btn btn-danger-outline"
        onclick={() => void studio.closeSafe()}
        disabled={!studio.canCloseSafe}
        title={studio.isJobActive
          ? "Close Safe is locked while an operation is active"
          : "Close this safe and wipe all workspace state"}
        data-testid="close-safe-btn"
      >
        {studio.workspaceClosing ? "Closing…" : "Close Safe"}
      </button>
    </div>
  </header>

  {#if studio.closeSafeConfirmPending}
    <div class="banner banner-warning" role="alert" data-testid="close-safe-confirm-banner">
      <p>
        <strong>Discard loaded preview?</strong>
        You have {studio.previewMessages.length} preview message{studio.previewMessages.length === 1 ? "" : "s"} loaded.
        Closing this safe will wipe all workspace state and zeroize the active session.
      </p>
      <div class="workspace-actions">
        <button
          type="button"
          class="btn btn-compact btn-secondary"
          onclick={() => studio.cancelCloseSafeConfirm()}
          data-testid="close-safe-cancel-btn"
        >
          Keep Open
        </button>
        <button
          type="button"
          class="btn btn-compact btn-danger"
          onclick={() => void studio.closeSafe(true)}
          data-testid="close-safe-confirm-btn"
        >
          Discard &amp; Close Safe
        </button>
      </div>
    </div>
  {/if}

  {#if studio.workspaceError}
    <div class="banner banner-error" role="alert">
      <p>
        <strong>{studio.workspaceError.code}:</strong>
        {studio.workspaceError.message}
      </p>
    </div>
  {/if}

  <div class="workspace-tabs" role="tablist" aria-label="Workspace sections">
    <button
      type="button"
      role="tab"
      class={studio.workspaceTab === "channels"
        ? "workspace-tab is-active"
        : "workspace-tab"}
      aria-selected={studio.workspaceTab === "channels"}
      onclick={() => studio.setWorkspaceTab("channels")}
      data-testid="tab-channels"
    >
      Channels &amp; Workbench
    </button>
    <button
      type="button"
      role="tab"
      class={studio.workspaceTab === "audit_log"
        ? "workspace-tab is-active"
        : "workspace-tab"}
      aria-selected={studio.workspaceTab === "audit_log"}
      onclick={() => studio.setWorkspaceTab("audit_log")}
      data-testid="tab-audit-log"
    >
      Audit Log
    </button>
  </div>

  {#if studio.workspaceTab === "audit_log"}
    <AuditLogTab />
  {:else}
  <div class="workspace-body">
    <aside
      class="channel-sidebar"
      aria-label="Channel and thread tree"
      data-testid="channel-sidebar"
    >
      <div class="sidebar-heading-row">
        <h3 class="sidebar-heading">Channels</h3>
        <span class="mono muted">
          {studio.channelTree ? studio.channelTree.categories.length : 0} groups
        </span>
      </div>

      {#if studio.channelsError}
        <div class="banner banner-warning" role="alert">
          <p>
            <strong>{studio.channelsError.code}:</strong>
            {studio.channelsError.message}
          </p>
        </div>
      {/if}

      {#if studio.channelsLoading && !studio.channelTree}
        <p class="muted sidebar-empty">Fetching guild channels and permissions…</p>
      {:else if !studio.channelTree}
        <p class="muted sidebar-empty">No channel tree loaded yet.</p>
      {:else if studio.channelTree.categories.length === 0 && studio.channelTree.orphan_threads.length === 0}
        <p class="muted sidebar-empty">No message-bearing channels found in this server.</p>
      {:else}
        <nav class="category-list" aria-label="Guild categories">
          {#each studio.channelTree.categories as category (category.category_id ?? "uncategorized")}
            <section class="category-group">
              <h4 class="category-title">{category.category_name}</h4>
              <ul class="channel-list">
                {#each category.channels as entry (entry.channel.id)}
                  <li class="channel-item">
                    <button
                      type="button"
                      class={studio.selectedChannelId === entry.channel.id &&
                      !studio.selectedThreadId
                        ? "channel-btn is-selected"
                        : "channel-btn"}
                      aria-current={studio.selectedChannelId === entry.channel.id &&
                      !studio.selectedThreadId
                        ? "true"
                        : undefined}
                      onclick={() => studio.selectChannel(entry.channel.id)}
                      data-testid={`channel-btn-${entry.channel.id}`}
                    >
                      <span class="channel-prefix mono" aria-hidden="true">
                        {channelPrefix(entry.channel.channel_type)}
                      </span>
                      <span class="channel-name">{entry.channel.name}</span>
                      {#if missingPermissionBadges(entry.permissions).length > 0}
                        <span
                          class="perm-lock-group"
                          aria-label={`Missing permissions: ${missingPermissionBadges(entry.permissions).join(", ")}`}
                        >
                          {#each missingPermissionBadges(entry.permissions) as perm (perm)}
                            <span
                              class={perm === "MANAGE_MESSAGES"
                                ? "perm-badge perm-badge-purge"
                                : "perm-badge perm-badge-scan"}
                              title={`Missing ${perm}`}
                            >
                              🔒 {perm}
                            </span>
                          {/each}
                        </span>
                      {/if}
                    </button>

                    {#if entry.threads.length > 0}
                      <ul class="thread-list" aria-label={`Active threads in ${entry.channel.name}`}>
                        {#each entry.threads as tEntry (tEntry.thread.id)}
                          <li class="thread-item">
                            <button
                              type="button"
                              class={studio.selectedThreadId === tEntry.thread.id
                                ? "channel-btn thread-btn is-selected"
                                : "channel-btn thread-btn"}
                              aria-current={studio.selectedThreadId === tEntry.thread.id
                                ? "true"
                                : undefined}
                              onclick={() =>
                                studio.selectThread(entry.channel.id, tEntry.thread.id)}
                              data-testid={`thread-btn-${tEntry.thread.id}`}
                            >
                              <span class="channel-prefix mono" aria-hidden="true">
                                {channelPrefix(tEntry.thread.channel_type)}
                              </span>
                              <span class="channel-name">{tEntry.thread.name}</span>
                              {#if missingPermissionBadges(tEntry.permissions).length > 0}
                                <span
                                  class="perm-lock-group"
                                  aria-label={`Missing permissions: ${missingPermissionBadges(tEntry.permissions).join(", ")}`}
                                >
                                  {#each missingPermissionBadges(tEntry.permissions) as perm (perm)}
                                    <span
                                      class={perm === "MANAGE_MESSAGES"
                                        ? "perm-badge perm-badge-purge"
                                        : "perm-badge perm-badge-scan"}
                                      title={`Missing ${perm}`}
                                    >
                                      🔒 {perm}
                                    </span>
                                  {/each}
                                </span>
                              {/if}
                            </button>
                          </li>
                        {/each}
                      </ul>
                    {/if}
                  </li>
                {/each}
              </ul>
            </section>
          {/each}

          {#if studio.channelTree.orphan_threads.length > 0}
            <section class="category-group">
              <h4 class="category-title">Active Threads (Other)</h4>
              <ul class="channel-list">
                {#each studio.channelTree.orphan_threads as tEntry (tEntry.thread.id)}
                  <li class="channel-item">
                    <button
                      type="button"
                      class={studio.selectedThreadId === tEntry.thread.id
                        ? "channel-btn thread-btn is-selected"
                        : "channel-btn thread-btn"}
                      aria-current={studio.selectedThreadId === tEntry.thread.id
                        ? "true"
                        : undefined}
                      onclick={() => studio.selectThread(null, tEntry.thread.id)}
                      data-testid={`thread-btn-${tEntry.thread.id}`}
                    >
                      <span class="channel-prefix mono" aria-hidden="true">
                        {channelPrefix(tEntry.thread.channel_type)}
                      </span>
                      <span class="channel-name">{tEntry.thread.name}</span>
                      {#if missingPermissionBadges(tEntry.permissions).length > 0}
                        <span
                          class="perm-lock-group"
                          aria-label={`Missing permissions: ${missingPermissionBadges(tEntry.permissions).join(", ")}`}
                        >
                          {#each missingPermissionBadges(tEntry.permissions) as perm (perm)}
                            <span
                              class={perm === "MANAGE_MESSAGES"
                                ? "perm-badge perm-badge-purge"
                                : "perm-badge perm-badge-scan"}
                              title={`Missing ${perm}`}
                            >
                              🔒 {perm}
                            </span>
                          {/each}
                        </span>
                      {/if}
                    </button>
                  </li>
                {/each}
              </ul>
            </section>
          {/if}
        </nav>
      {/if}
    </aside>

    <div class="workspace-main" data-testid="workspace-main">
      {#if selectedEntry}
        <SearchPreviewWorkbench
          target={{
            kind: selectedEntry.kind,
            name: selectedEntry.name,
            id: selectedEntry.id,
            parentName: selectedEntry.parentName,
            missingPermissions: missingPermissionBadges(selectedEntry.permissions),
          }}
        />
      {:else}
        <div class="empty-card">
          <h3>Select a channel or active thread</h3>
          <p>
            Choose a target from the left sidebar to inspect its pre-flight
            permissions and open the Search &amp; Preview Workbench.
          </p>
        </div>
      {/if}
    </div>
  </div>
  {/if}
</section>
