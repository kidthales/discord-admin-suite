import { expect, test } from "@playwright/test";

test("renders Discord Admin Suite shell", async ({ page }) => {
  await page.goto("/");

  await expect(
    page.getByRole("heading", { name: "Discord Admin Suite" })
  ).toBeVisible();
  await expect(page.getByText("v0.1.0")).toBeVisible();
  await expect(page.getByText("Vault Hallway ready.")).toBeVisible();
});
