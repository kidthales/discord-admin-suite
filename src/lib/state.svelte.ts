export interface AppInfo {
  name: string;
  version: string;
}

const DEFAULT_APP_NAME = "Discord Admin Suite";
const DEFAULT_APP_VERSION = "0.1.0";

class StudioState {
  appName = $state(DEFAULT_APP_NAME);
  appVersion = $state(DEFAULT_APP_VERSION);
  activeView = $state<"hallway" | "workbench">("hallway");

  statusLabel = $derived(
    this.activeView === "hallway" ? "Vault Hallway" : "Workbench"
  );

  setAppInfo(info: AppInfo): void {
    this.appName = info.name;
    this.appVersion = info.version;
  }

  reset(): void {
    this.appName = DEFAULT_APP_NAME;
    this.appVersion = DEFAULT_APP_VERSION;
    this.activeView = "hallway";
  }
}

export const state = new StudioState();
