import { render, screen } from "@testing-library/svelte";
import { invoke } from "@tauri-apps/api/core";
import { mockIPC } from "@tauri-apps/api/mocks";
import { tick } from "svelte";
import { describe, expect, it } from "vitest";
import App from "./App.svelte";
import { state as studio } from "./lib/state.svelte";

describe("App shell", () => {
  it("renders default Vault Hallway state", () => {
    render(App);

    expect(
      screen.getByRole("heading", { name: "Discord Admin Suite" })
    ).toBeInTheDocument();
    expect(screen.getByText("v0.1.0")).toBeInTheDocument();
    expect(screen.getByText("Vault Hallway ready.")).toBeInTheDocument();
  });

  it("updates rendered DOM reactively from mocked Tauri IPC calls", async () => {
    render(App);

    mockIPC((cmd) => {
      if (cmd === "get_app_info") {
        return { name: "Custom Audit Workbench", version: "2.4.0-rc.1" };
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    const info = await invoke<{ name: string; version: string }>("get_app_info");
    studio.setAppInfo(info);
    await tick();

    expect(info).toEqual({
      name: "Custom Audit Workbench",
      version: "2.4.0-rc.1",
    });
    expect(studio.appName).toBe("Custom Audit Workbench");
    expect(studio.appVersion).toBe("2.4.0-rc.1");
    expect(
      screen.getByRole("heading", { name: "Custom Audit Workbench" })
    ).toBeInTheDocument();
    expect(screen.getByText("v2.4.0-rc.1")).toBeInTheDocument();
  });
});
