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

async function resetTourStateViaApi(page: Page): Promise<void> {
  await page.goto("/");
  const uiToken = await page.locator('meta[name="omni-ui-token"]').getAttribute("content");
  expect(uiToken).toBeTruthy();
  const resp = await page.request.put("/api/onboarding/tour", {
    headers: { "X-Omni-UI-Token": String(uiToken) },
    data: { reset: true, language: "en" },
  });
  expect(resp.status()).toBe(200);
}

test.describe("OMNI-VOICE Live 10-Step Guided Tour E2E", () => {
  test("Auto-launches on fresh DB without double-modal, walks all 10 steps, persists, and relaunches", async ({
    page,
  }, testInfo) => {
    const errors = attachStrictErrorCollectors(page);
    await resetTourStateViaApi(page);

    await page.goto("/");

    const tourDialog = page.locator("#tour-popover");
    const setupWizard = page.getByRole("dialog", { name: "Setup & Diagnostics Wizard" });

    // Guided Tour auto-launches and Setup Wizard stays suppressed (zero stacked modals)
    await expect(tourDialog).toBeVisible();
    await expect(setupWizard).toBeHidden();
    await expect(page.locator("#tour-step-badge")).toHaveText("Step 1 of 10");

    // Verify EN <-> Hinglish language toggle works cleanly
    await page.locator("#tour-lang-hi").click();
    await expect(page.locator("#tour-step-badge")).toHaveText("Step 1 / 10");
    await expect(page.locator("#tour-title")).toContainText("Swagat");
    await page.locator("#tour-lang-en").click();
    await expect(page.locator("#tour-title")).toContainText("Welcome");

    const isMobile = testInfo.project.name.includes("mobile");

    // Walk forward through all 10 steps, checking clipping, overflow, and mobile button targets
    for (let stepIdx = 0; stepIdx < 10; stepIdx++) {
      await expect(page.locator("#tour-step-badge")).toHaveText(`Step ${stepIdx + 1} of 10`);

      if (stepIdx === 1) {
        const extLink = page.locator("#tour-ext-link");
        await expect(extLink).toBeVisible();
        await expect(extLink).toHaveAttribute("rel", /noopener/);
      }

      const layout = await page.evaluate(() => {
        const pop = document.getElementById("tour-popover");
        if (!pop) return null;
        const r = pop.getBoundingClientRect();
        const nextBtn = document.getElementById("tour-next-btn");
        const backBtn = document.getElementById("tour-back-btn");
        const skipBtn = document.getElementById("tour-skip-btn");
        const minBtnHeight = Math.min(
          nextBtn?.getBoundingClientRect().height || 0,
          backBtn?.getBoundingClientRect().height || 0,
          skipBtn?.getBoundingClientRect().height || 0,
        );
        return {
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
          innerHeight: window.innerHeight,
          left: r.left,
          top: r.top,
          right: r.right,
          bottom: r.bottom,
          minBtnHeight,
        };
      });

      expect(layout).not.toBeNull();
      if (layout) {
        expect(layout.scrollWidth).toBeLessThanOrEqual(Math.ceil(layout.innerWidth) + 1);
        expect(layout.left).toBeGreaterThanOrEqual(-1);
        expect(layout.top).toBeGreaterThanOrEqual(-1);
        expect(layout.right).toBeLessThanOrEqual(layout.innerWidth + 1);
        expect(layout.bottom).toBeLessThanOrEqual(layout.innerHeight + 1);
        if (isMobile) {
          expect(layout.minBtnHeight).toBeGreaterThanOrEqual(44);
        }
      }

      if (stepIdx === 2) {
        // Test Back button
        await page.locator("#tour-back-btn").click();
        await expect(page.locator("#tour-step-badge")).toHaveText("Step 2 of 10");
        await page.locator("#tour-next-btn").click();
        await expect(page.locator("#tour-step-badge")).toHaveText("Step 3 of 10");
      }

      await page.locator("#tour-next-btn").click();
    }

    // Completed tour closes cleanly
    await expect(tourDialog).toBeHidden();

    // Reload: completed state persists across F5
    const tourStatusPromise = page.waitForResponse(
      (r) => r.url().includes("/api/onboarding/tour") && r.request().method() === "GET",
    );
    const onboardingStatusPromise = page.waitForResponse(
      (r) => r.url().includes("/api/onboarding/status") && r.request().method() === "GET",
    );
    await page.reload();
    const tourStatusResp = await tourStatusPromise;
    await onboardingStatusPromise;
    expect(tourStatusResp.status()).toBe(200);
    const reloadedJson = (await tourStatusResp.json()) as {
      shouldAutoLaunch: boolean;
      state: { completed: boolean };
    };
    expect(reloadedJson.state.completed).toBe(true);
    expect(reloadedJson.shouldAutoLaunch).toBe(false);
    await expect(tourDialog).toBeHidden();

    // Dismiss Setup Wizard if it opened now that tour is completed
    await setupWizard
      .waitFor({ state: "visible", timeout: 1500 })
      .then(async () => {
        await setupWizard.getByRole("button", { name: "Close" }).click();
        await expect(setupWizard).toBeHidden();
      })
      .catch(() => {
        // Wizard stays closed when onboarding is not needed.
      });

    // Relaunch via ? Guide top-bar button
    await page.locator("#console-tour-launch-btn").click();
    await expect(tourDialog).toBeVisible();
    await expect(page.locator("#tour-step-badge")).toHaveText("Step 1 of 10");
    await page.keyboard.press("Escape");
    await expect(tourDialog).toBeHidden();

    // Relaunch via /?tour=1 deep-link (strips ?tour=1 via history.replaceState)
    await page.goto("/?tour=1");
    await expect(tourDialog).toBeVisible();
    await expect(setupWizard).toBeHidden();
    await expect(page.url()).not.toContain("tour=1");

    expect(errors).toEqual([]);
  });
});
