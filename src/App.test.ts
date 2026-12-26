import { render, screen } from "@testing-library/svelte";
import { invoke } from "@tauri-apps/api/core";
import { mockIPC } from "@tauri-apps/api/mocks";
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

  it("supports mocked Tauri IPC calls via @tauri-apps/api/mocks", async () => {
    mockIPC((cmd) => {
      if (cmd === "get_app_info") {
        return { name: "Discord Admin Suite", version: "0.1.0" };
      }
      throw new Error(`Unexpected command: ${cmd}`);
    });

    const info = await invoke<{ name: string; version: string }>("get_app_info");
    studio.setAppInfo(info);

    expect(info).toEqual({ name: "Discord Admin Suite", version: "0.1.0" });
    expect(studio.appName).toBe("Discord Admin Suite");
    expect(studio.appVersion).toBe("0.1.0");
  });
});
