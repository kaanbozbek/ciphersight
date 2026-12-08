import { defineConfig, devices } from "@playwright/test";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The E2E suite runs against the real binary (`make build`) with the synthetic demo repository and a second
// synthetic repository created in an isolated workspace. Nothing leaves 127.0.0.1.
const PORT = Number(process.env.E2E_PORT ?? 8098);
const parent = process.env.E2E_ROOT ?? tmpdir();
mkdirSync(parent, { recursive: true });
const ROOT = process.env.E2E_RUN_DIR ??= mkdtempSync(join(parent, "ciphersight-e2e-"));
const binary = process.platform === "win32" ? "..\\bin\\ciphersight.exe" : "../bin/ciphersight";
export const WORKSPACE = join(ROOT, "ws");
mkdirSync(WORKSPACE, { recursive: true });

export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: "retain-on-failure",
    acceptDownloads: true,
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } }],
  webServer: {
    command: [
      `"${binary}" demo init "${WORKSPACE}/e2e-service"`,
      `"${binary}" serve --demo --data-dir "${ROOT}/data" --workspace "${WORKSPACE}" --addr 127.0.0.1:${PORT}`,
    ].join(" && "),
    url: `http://127.0.0.1:${PORT}/healthz`,
    reuseExistingServer: false,
    timeout: 60_000,
    stdout: "ignore",
    stderr: "pipe",
  },
});
