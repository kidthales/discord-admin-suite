<script lang="ts">
  import { state as studio } from "./lib/state.svelte";
</script>

<main class="app-shell">
  <header class="shell-header">
    <h1>{studio.appName}</h1>
    <span class="shell-version">v{studio.appVersion}</span>
  </header>
  <section aria-label="Workspace status">
    <p>{studio.statusLabel} ready.</p>
  </section>
</main>
