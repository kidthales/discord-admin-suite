<script lang="ts">
  import { onMount } from "svelte";
  import AddServerWizard from "./components/AddServerWizard.svelte";
  import VaultHallway from "./components/VaultHallway.svelte";
  import VaultMaintenanceModals from "./components/VaultMaintenanceModals.svelte";
  import { state as studio } from "./lib/state.svelte";

  onMount(() => {
    const hasTauri =
      typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
    if (hasTauri && !studio.vaultsLoaded) {
      void studio.loadVaults();
    }
  });
</script>

<main class="app-shell">
  <header class="shell-header">
    <div class="shell-brand">
      <h1>{studio.appName}</h1>
      <span class="shell-version">v{studio.appVersion}</span>
    </div>
    <span class="shell-view-label">{studio.statusLabel}</span>
  </header>

  {#if studio.activeView === "hallway"}
    <VaultHallway />
  {:else}
    <section aria-label="Workspace status">
      <p>{studio.statusLabel} ready.</p>
    </section>
  {/if}

  <AddServerWizard />
  <VaultMaintenanceModals />
</main>
