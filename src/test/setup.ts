import "@testing-library/jest-dom/vitest";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach } from "vitest";
import { state as studio } from "../lib/state.svelte";

afterEach(() => {
  clearMocks();
  studio.reset();
});
