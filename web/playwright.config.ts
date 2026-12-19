import fs from "node:fs";
import path from "node:path";
import { chromium, defineConfig, devices } from "@playwright/test";

const HUB_E2E_PORT = Number(process.env.OMNI_E2E_PORT || "18765");
const BASE_URL = `http://127.0.0.1:${HUB_E2E_PORT}`;

function resolvePythonExecutable(): string {
  const winVenv = path.resolve(__dirname, "..", ".venv", "Scripts", "python.exe");
  if (fs.existsSync(winVenv)) {
    return winVenv;
  }
  const posixVenv = path.resolve(__dirname, "..", ".venv", "bin", "python");
  if (fs.existsSync(posixVenv)) {
    return posixVenv;
  }
  return process.platform === "win32" ? "python" : "python3";
}

function resolveChromiumExecutable(): string | undefined {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }
  const defaultExe = chromium.executablePath();
  if (defaultExe && fs.existsSync(defaultExe)) {
    return undefined;
  }
  const localAppData = process.env.LOCALAPPDATA;
  if (process.platform === "win32" && localAppData) {
    const cacheRoot = path.join(localAppData, "ms-playwright");
    if (fs.existsSync(cacheRoot)) {
      const dirs = fs
        .readdirSync(cacheRoot)
        .filter((d) => d.startsWith("chromium-"))
        .sort()
        .reverse();
      for (const dir of dirs) {
        const candidate = path.join(cacheRoot, dir, "chrome-win64", "chrome.exe");
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }
  return undefined;
}

const resolvedChromeExe = resolveChromiumExecutable();
const pythonExe = resolvePythonExecutable();

export default defineConfig({
  testDir: "./e2e",
  testMatch: /.*\.spec\.ts/,
  testIgnore: /omni_guided_tour\.spec\.ts/,
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  expect: {
    timeout: 8_000,
  },
  retries: process.env.CI ? 2 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  outputDir: "./test-results",
  use: {
    baseURL: BASE_URL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
    launchOptions: resolvedChromeExe ? { executablePath: resolvedChromeExe } : {},
  },
  projects: [
    {
      name: "desktop-chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1440, height: 900 },
      },
    },
    {
      name: "mobile-chromium",
      use: {
        browserName: "chromium",
        viewport: { width: 390, height: 844 },
        isMobile: true,
        hasTouch: true,
      },
    },
  ],
  webServer: {
    command: `"${pythonExe}" "${path.resolve(__dirname, "e2e", "hub_test_server.py")}" --port ${HUB_E2E_PORT} --seed-tour-done`,
    url: `${BASE_URL}/health`,
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
