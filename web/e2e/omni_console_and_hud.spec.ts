import { expect, type Page, test } from "@playwright/test";

function attachErrorCollectors(page: Page): string[] {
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
    if (resp.status() >= 500) {
      errors.push(`http_${resp.status()}: ${resp.url()}`);
    }
  });
  return errors;
}

async function openConsoleAndDismissSetup(page: Page): Promise<void> {
  const onboardingRespPromise = page.waitForResponse((r) =>
    r.url().includes("/api/onboarding/status"),
  );
  await page.goto("/");
  await onboardingRespPromise;

  const wizardDialog = page.getByRole("dialog", { name: "Setup & Diagnostics Wizard" });
  try {
    await wizardDialog.waitFor({ state: "visible", timeout: 2500 });
    await wizardDialog.getByRole("button", { name: "Close" }).click();
    await expect(wizardDialog).toBeHidden();
  } catch {
    // Wizard remains closed when keys or offline mode were previously configured.
  }

  await expect(page.getByText("Connected", { exact: true }).first()).toBeVisible();
}

async function expectNoHorizontalOverflow(page: Page): Promise<void> {
  const dims = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(dims.scrollWidth).toBeLessThanOrEqual(Math.ceil(dims.innerWidth) + 1);
}

test.describe("OMNI-VOICE Console & HUD Wave 1 E2E", () => {
  test("Console hydrates live WS, shows seeded state, and preserves responsive layout", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    await openConsoleAndDismissSetup(page);

    const remindersRegion = page.getByRole("region", { name: /Alarms, Timers & Reminders/i });
    const knowledgeRegion = page.getByRole("region", { name: /Local Knowledge Folders/i });
    await expect(remindersRegion).toBeVisible();
    await expect(knowledgeRegion).toBeVisible();
    await expect(remindersRegion.getByText("Playwright Tea Timer")).toBeVisible();
    // Reminders due string must render human-readable local time rather than raw ISO +00:00
    await expect(remindersRegion.getByText(/T\d{2}:\d{2}:\d{2}.*\+00:00/)).toHaveCount(0);
    await expect(knowledgeRegion.getByText(/2 docs/i)).toBeVisible();

    // Reload page cleanly after dismissing Setup Wizard: wizard must stay dismissed in session
    const reloadOnboardPromise = page.waitForResponse((r) =>
      r.url().includes("/api/onboarding/status"),
    );
    await page.reload();
    await reloadOnboardPromise;
    await expect(page.getByText("Connected", { exact: true }).first()).toBeVisible();
    await expect(page.getByRole("dialog", { name: "Setup & Diagnostics Wizard" })).toBeHidden();

    // Opening Setup & Diagnostics manually still works and Tab 3 uses live configured Ollama model
    await page.getByRole("button", { name: "Setup & Diagnostics" }).click();
    const wizard = page.getByRole("dialog", { name: "Setup & Diagnostics Wizard" });
    await expect(wizard).toBeVisible();
    await wizard.getByRole("tab", { name: /3\. Local AI/i }).click();
    await expect(
      wizard.getByText(/ollama pull llama3\.2|Offline AI \(Ollama\): Ready \(/i),
    ).toBeVisible();
    await wizard.getByRole("button", { name: "Close" }).click();
    await expect(wizard).toBeHidden();

    await expectNoHorizontalOverflow(page);
    expect(errors).toEqual([]);
  });

  test("Alarms & Reminders panel creates, pauses, resumes, and deletes a schedule", async ({
    page,
  }, testInfo) => {
    const errors = attachErrorCollectors(page);
    await openConsoleAndDismissSetup(page);

    const title = `PW Standup ${testInfo.project.name}`;
    const remindersRegion = page.getByRole("region", { name: /Alarms, Timers & Reminders/i });
    await remindersRegion.getByLabel("Schedule kind").selectOption("alarm");
    await remindersRegion.getByLabel("Reminder title").fill(title);
    await remindersRegion.getByLabel("When to trigger").fill("in 8 minutes");

    const createPromise = page.waitForResponse(
      (r) => r.url().endsWith("/api/reminders") && r.request().method() === "POST",
    );
    await remindersRegion.getByRole("button", { name: "Add Schedule" }).click();
    const createResp = await createPromise;
    expect(createResp.status()).toBe(200);

    const itemCard = remindersRegion.locator(".routine-card").filter({ hasText: title });
    await expect(itemCard).toBeVisible();
    await expect(itemCard.getByText("SCHEDULED", { exact: true })).toBeVisible();

    const pausePromise = page.waitForResponse(
      (r) => r.url().includes("/toggle") && r.request().method() === "POST",
    );
    await itemCard.getByRole("button", { name: "Pause" }).click();
    expect((await pausePromise).status()).toBe(200);
    await expect(itemCard.getByText("PAUSED", { exact: true })).toBeVisible();

    const resumePromise = page.waitForResponse(
      (r) => r.url().includes("/toggle") && r.request().method() === "POST",
    );
    await itemCard.getByRole("button", { name: "Resume" }).click();
    expect((await resumePromise).status()).toBe(200);
    await expect(itemCard.getByText("SCHEDULED", { exact: true })).toBeVisible();

    const deletePromise = page.waitForResponse(
      (r) => r.url().includes("/api/reminders/") && r.request().method() === "DELETE",
    );
    await itemCard.getByRole("button", { name: "Delete" }).click();
    expect((await deletePromise).status()).toBe(200);
    await expect(itemCard).toHaveCount(0);

    expect(errors).toEqual([]);
  });

  test("Local Knowledge panel searches indexed notes and blocks path traversal", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    await openConsoleAndDismissSetup(page);

    const knowledgeRegion = page.getByRole("region", { name: /Local Knowledge Folders/i });
    await knowledgeRegion.getByLabel("Search local docs").fill("Architecture");

    const queryPromise = page.waitForResponse(
      (r) => r.url().endsWith("/api/knowledge/query") && r.request().method() === "POST",
    );
    await knowledgeRegion.getByRole("button", { name: "Search Docs" }).click();
    const queryResp = await queryPromise;
    expect(queryResp.status()).toBe(200);

    await expect(knowledgeRegion.getByText(/omni_notes\.md \(score/i)).toBeVisible();
    await expect(knowledgeRegion.getByText(/SQLite WAL/i)).toBeVisible();
    await expect(knowledgeRegion.getByText(/<untrusted_os_data/i)).toHaveCount(0);
    expect(errors).toEqual([]);

    // Path traversal subfolder must be rejected cleanly with feedback, zero 5xx crash
    await knowledgeRegion.getByLabel("Relative subfolder").fill("../../etc");
    const badSrcPromise = page.waitForResponse(
      (r) => r.url().endsWith("/api/knowledge/sources") && r.request().method() === "POST",
    );
    await knowledgeRegion.getByRole("button", { name: "Add Folder" }).click();
    const badSrcResp = await badSrcPromise;
    expect([403, 422]).toContain(badSrcResp.status());
    await expect(knowledgeRegion.getByText(/escapes|traversal|rejected|blocked/i)).toBeVisible();

    const unexpectedErrors = errors.filter((msg) => !msg.includes("status of 403 (Forbidden)"));
    expect(unexpectedErrors).toEqual([]);
  });

  test("Floating HUD (/hud) renders timer countdown pill and Snooze/Dismiss banner live", async ({
    page,
  }, testInfo) => {
    const errors = attachErrorCollectors(page);
    await page.goto("/hud");

    await expect(page.getByText("Synced live with Core Hub.")).toBeVisible();
    await expect(page.getByText(/^\d{2}:\d{2}$/)).toBeVisible();
    await expectNoHorizontalOverflow(page);

    const uiToken = await page.locator('meta[name="omni-ui-token"]').getAttribute("content");
    expect(uiToken).toBeTruthy();

    const alarmTitle = `PW Ring ${testInfo.project.name}`;
    const triggerResp = await page.request.post("/api/reminders", {
      headers: { "X-Omni-UI-Token": String(uiToken) },
      data: { kind: "alarm", title: alarmTitle, durationSeconds: 1 },
    });
    expect(triggerResp.status()).toBe(200);
    const createdJson = (await triggerResp.json()) as {
      reminder: { reminderId: string };
    };
    const createdId = createdJson.reminder.reminderId;

    const approvalRegion = page.getByRole("region", { name: "Action approval prompt" });
    try {
      await expect(approvalRegion).toBeVisible({ timeout: 8_000 });
      await expect(approvalRegion.getByText(alarmTitle)).toBeVisible();

      const dismissBtn = approvalRegion.getByRole("button", { name: "Dismiss" });
      await expect(dismissBtn).toBeVisible();
      await dismissBtn.click();
      await expect(approvalRegion).toBeHidden({ timeout: 8_000 });
    } finally {
      await page.request.delete(`/api/reminders/${encodeURIComponent(createdId)}`, {
        headers: { "X-Omni-UI-Token": String(uiToken) },
      });
    }

    expect(errors).toEqual([]);
  });

  test("Opening Floating HUD popup from Console navigation works cleanly", async ({
    page,
    context,
  }) => {
    const errors = attachErrorCollectors(page);
    await openConsoleAndDismissSetup(page);

    const popupPromise = context.waitForEvent("page");
    await page.getByRole("main").getByRole("link", { name: "Floating HUD" }).click();
    const hudPage = await popupPromise;
    await hudPage.waitForLoadState();

    const hudErrors = attachErrorCollectors(hudPage);
    await expect(hudPage.getByText("Synced live with Core Hub.")).toBeVisible();
    await expect(hudPage.getByRole("link", { name: "Open Full Console" })).toBeVisible();
    await expectNoHorizontalOverflow(hudPage);
    await hudPage.close();

    expect(errors).toEqual([]);
    expect(hudErrors).toEqual([]);
  });
});
