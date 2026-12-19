import { expect, type Page, test } from "@playwright/test";

function attachStrictErrorCollectors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (err) => {
    errors.push(`pageerror: ${err.message}`);
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      errors.push(`console.error: ${msg.text()}`);
    }
  });
  page.on("response", (resp) => {
    if (resp.status() >= 400) {
      errors.push(`http_${resp.status()}: ${resp.url()}`);
    }
  });
  return errors;
}

test.describe("OMNI-VOICE Hot-Plug Audio Policy & Auto-Updater Console E2E", () => {
  test("Hot-plug toggle persists and updater status renders without CSP/overflow errors", async ({
    page,
  }, testInfo) => {
    const errors = attachStrictErrorCollectors(page);
    const onboardingPromise = page.waitForResponse((r) =>
      r.url().includes("/api/onboarding/status"),
    );
    await page.goto("/");
    await onboardingPromise;

    const wizard = page.getByRole("dialog", { name: "Setup & Diagnostics Wizard" });
    await wizard
      .waitFor({ state: "visible", timeout: 1500 })
      .then(async () => {
        await wizard.getByRole("button", { name: "Close" }).click();
        await expect(wizard).toBeHidden();
      })
      .catch(() => {
        // Wizard remains closed when onboarding is not required.
      });

    await expect(page.getByText("Connected", { exact: true }).first()).toBeVisible();

    const policySelect = page.locator("#audio-auto-switch-select");
    await expect(policySelect).toBeVisible();
    await expect(policySelect).toHaveValue("auto");

    const savePromise = page.waitForResponse(
      (r) => r.url().includes("/api/settings/audio-routing") && r.request().method() === "PUT",
    );
    await policySelect.selectOption("ask");
    const saveResp = await savePromise;
    expect(saveResp.status()).toBe(200);
    await expect(policySelect).toHaveValue("ask");

    // Reset back to default auto cleanly
    const resetPromise = page.waitForResponse(
      (r) => r.url().includes("/api/settings/audio-routing") && r.request().method() === "PUT",
    );
    await policySelect.selectOption("auto");
    const resetResp = await resetPromise;
    expect(resetResp.status()).toBe(200);
    await expect(policySelect).toHaveValue("auto");

    // Check Update Status section inside Setup & Diagnostics -> Step 4
    await page.locator("#onboarding-open-btn").click();
    await expect(wizard).toBeVisible();
    await page.locator("#ob-step-btn-4").click();
    await expect(page.locator("#ob-updater-status")).toContainText("Installed:");
    await expect(page.locator("#ob-check-updates-btn")).toBeVisible();

    const isMobile = testInfo.project.name.includes("mobile");
    const metrics = await page.evaluate(() => {
      const btn = document.getElementById("ob-check-updates-btn");
      return {
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
        btnHeight: btn ? btn.getBoundingClientRect().height : 0,
      };
    });
    expect(metrics.scrollWidth).toBeLessThanOrEqual(Math.ceil(metrics.innerWidth) + 1);
    if (isMobile) {
      expect(metrics.btnHeight).toBeGreaterThanOrEqual(44);
    }

    await wizard.getByRole("button", { name: "Close" }).click();
    expect(errors).toEqual([]);
  });
});
