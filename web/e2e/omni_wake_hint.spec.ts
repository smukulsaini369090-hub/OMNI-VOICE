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

async function openReadyConsole(page: Page): Promise<string> {
  const onboardingPromise = page.waitForResponse((r) => r.url().includes("/api/onboarding/status"));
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
  const healthResp = await page.request.get("/health");
  expect(healthResp.status()).toBe(200);
  const healthJson = (await healthResp.json()) as { wakePhrase?: string; listeningMode?: string };
  expect(healthJson.wakePhrase).toBeTruthy();
  return String(healthJson.wakePhrase);
}

test.describe("OMNI-VOICE Dynamic Wake Standby Hint E2E", () => {
  test("Displays honest live wake phrase, hides on Direct Talk/Dismiss, and updates /hud", async ({
    page,
  }, testInfo) => {
    const errors = attachStrictErrorCollectors(page);
    const livePhrase = await openReadyConsole(page);

    // Ensure clean wake_word mode before asserting visibility
    await page.locator("#listening-mode-select").selectOption("wake_word");

    const hint = page.locator("#wake-standby-hint");
    await expect(hint).toBeVisible();
    await expect(page.locator("#wake-hint-title")).toHaveText("Wake Standby Active");
    await expect(page.locator("#wake-hint-body")).toHaveText(`Say "${livePhrase}" to activate`);

    const isMobile = testInfo.project.name.includes("mobile");
    const metrics = await page.evaluate(() => {
      const h = document.getElementById("wake-standby-hint");
      const cmd = document.getElementById("quick-command-input");
      const dBtn = document.getElementById("wake-hint-direct-btn");
      const xBtn = document.getElementById("wake-hint-dismiss-btn");
      if (!h || !cmd || !dBtn || !xBtn) return null;
      const hr = h.getBoundingClientRect();
      const cr = cmd.getBoundingClientRect();
      const overlapsCmd = !(
        hr.right <= cr.left ||
        hr.left >= cr.right ||
        hr.bottom <= cr.top ||
        hr.top >= cr.bottom
      );
      return {
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
        overlapsCmd,
        minBtnH: Math.min(dBtn.getBoundingClientRect().height, xBtn.getBoundingClientRect().height),
      };
    });
    expect(metrics).not.toBeNull();
    if (metrics) {
      expect(metrics.scrollWidth).toBeLessThanOrEqual(Math.ceil(metrics.innerWidth) + 1);
      expect(metrics.overlapsCmd).toBe(false);
      if (isMobile) {
        expect(metrics.minBtnH).toBeGreaterThanOrEqual(44);
      }
    }

    // Switching via popup button hides hint immediately
    await page.locator("#wake-hint-direct-btn").click();
    await expect(hint).toBeHidden();
    await expect(page.locator("#listening-mode-select")).toHaveValue("direct_talk");

    // Switching back to wake_word restores hint
    await page.locator("#listening-mode-select").selectOption("wake_word");
    await expect(hint).toBeVisible();

    // Dismiss persists across reload within the same session
    await page.locator("#wake-hint-dismiss-btn").click();
    await expect(hint).toBeHidden();
    await page.reload();
    const wizardAfter = page.getByRole("dialog", { name: "Setup & Diagnostics Wizard" });
    await wizardAfter
      .waitFor({ state: "visible", timeout: 1000 })
      .then(async () => {
        await wizardAfter.getByRole("button", { name: "Close" }).click();
      })
      .catch(() => {});
    await expect(page.getByText("Connected", { exact: true }).first()).toBeVisible();
    await expect(hint).toBeHidden();

    // Explicit switch back to wake_word re-enables hint
    await page.locator("#listening-mode-select").selectOption("wake_word");
    await expect(hint).toBeVisible();

    // Opening Setup Wizard suppresses Wake Standby hint so modals never collide
    await page.locator("#onboarding-open-btn").click();
    await expect(wizardAfter).toBeVisible();
    await expect(hint).toBeHidden();
    await wizardAfter.getByRole("button", { name: "Close" }).click();
    await expect(hint).toBeVisible();

    // Web Floating HUD (/hud) reflects the exact same live wake phrase
    await page.goto("/hud");
    await expect(page.locator("#hud-model-label")).toHaveText(`Say "${livePhrase}" to activate`);

    expect(errors).toEqual([]);
  });
});
