export interface AppInfo {
  name: string;
  version: string;
}

class StudioState {
  appName = $state("Discord Admin Suite");
  appVersion = $state("0.1.0");
  activeView = $state<"hallway" | "workbench">("hallway");

  statusLabel = $derived(
    this.activeView === "hallway" ? "Vault Hallway" : "Workbench"
  );

  setAppInfo(info: AppInfo): void {
    this.appName = info.name;
    this.appVersion = info.version;
  }
}

export const state = new StudioState();
