import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { WORKSPACE } from "../playwright.config";

type Scan = { id: string; status: string; mode: string };

async function repoIdByName(request: APIRequestContext, name: string): Promise<string> {
  const res = await request.get("/api/v1/repositories");
  expect(res.ok()).toBeTruthy();
  const body = (await res.json()) as { items: { id: string; name: string }[] };
  const r = body.items.find((x) => x.name === name);
  expect(r, `repository ${name} registered`).toBeTruthy();
  return r!.id;
}

async function waitForScans(request: APIRequestContext, repoId: string, n: number): Promise<Scan[]> {
  let scans: Scan[] = [];
  await expect
    .poll(
      async () => {
        const res = await request.get(`/api/v1/scans?repo_id=${repoId}&limit=10`);
        scans = ((await res.json()) as { items: Scan[] }).items;
        return scans.filter((s) => s.status === "completed").length;
      },
      { timeout: 60_000, intervals: [500, 1000] },
    )
    .toBeGreaterThanOrEqual(n);
  expect(scans.some((s) => s.status === "failed")).toBeFalsy();
  return scans;
}

async function startScan(page: Page, repoName: string, history: boolean) {
  const card = page.locator(".card", { has: page.getByRole("button", { name: repoName, exact: true }) });
  await card.getByRole("button", { name: "New scan" }).click();
  const dialog = page.getByRole("dialog");
  if (history) await dialog.getByLabel(/Git history/).check();
  await dialog.getByRole("button", { name: "Start scan" }).click();
  await expect(dialog).toBeHidden();
}

test("add repository → scan → dashboard → finding detail → history → exports", async ({ page, request }) => {
  const consoleErrors: string[] = [];
  page.on("console", (m) => m.type() === "error" && consoleErrors.push(m.text()));

  // 1. Add a repository through the UI.
  await page.goto("/repositories");
  await expect(page.getByRole("heading", { name: "Repositories", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Add repository" }).first().click();
  const add = page.getByRole("dialog");
  await add.getByLabel("Local path").fill(`${WORKSPACE}/e2e-service`);
  await add.getByLabel("Display name (optional)").fill("e2e-service");
  await add.getByRole("button", { name: "Add repository" }).click();
  await expect(page.getByRole("button", { name: "e2e-service", exact: true })).toBeVisible();
  const repoId = await repoIdByName(request, "e2e-service");

  // 2. Current snapshot, then a limited history scan.
  await startScan(page, "e2e-service", false);
  await waitForScans(request, repoId, 1);
  await page.goto(`/?repo=${repoId}`);
  await page.getByRole("button", { name: "Run scan" }).click();
  const scan = page.getByRole("dialog");
  await scan.getByLabel(/Git history/).check();
  await scan.getByRole("button", { name: "Start scan" }).click();
  await expect(scan).toBeHidden();
  const scans = await waitForScans(request, repoId, 2);
  expect(scans.map((s) => s.mode).sort()).toEqual(["current", "history"]);

  // 3. Dashboard scoped to the repository shows real, API-backed numbers.
  await page.goto(`/?repo=${repoId}`);
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
  const summary = (await (await request.get(`/api/v1/summary?repo_id=${repoId}`)).json()) as { summary: { active: number } };
  expect(summary.summary.active).toBeGreaterThan(0);
  await expect(page.getByRole("link", { name: new RegExp(`^Active findings: ${summary.summary.active}\\b`) })).toBeVisible();
  await expect(page.getByRole("link", { name: /^PQC migration items: \d+/ })).toBeVisible();

  // 4. Findings list → detail drawer with redacted evidence and a recommendation.
  await page.goto(`/findings?repo=${repoId}&severity=high,critical`);
  const row = page.getByRole("row", { name: /^(high|critical) / }).first();
  await expect(row).toBeVisible();
  await row.click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("Evidence (redacted)")).toBeVisible();
  await expect(drawer.getByText(/BEGIN [A-Z ]*PRIVATE KEY/)).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();

  // 5. Git timeline shows lifecycle events, including the reintroduced legacy cipher of the demo history.
  await page.goto(`/timeline?repo=${repoId}`);
  await expect(page.getByRole("heading", { name: "Git Timeline", level: 1 })).toBeVisible();
  await expect(page.getByText("reintroduced", { exact: true }).first()).toBeVisible();

  // 6. HTML and JSON exports download and contain no key material.
  await page.goto(`/reports?repo=${repoId}`);
  for (const [label, check] of [
    ["Download HTML report", (s: string) => expect(s).toMatch(/^<!DOCTYPE html>/i)],
    ["Download JSON", (s: string) => expect(JSON.parse(s).schema).toBe("ciphersight.report/v1")],
  ] as const) {
    const [dl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: label }).click()]);
    const path = await dl.path();
    const body = readFileSync(path!, "utf8");
    check(body);
    expect(body).not.toMatch(/BEGIN [A-Z ]*PRIVATE KEY-----\s*\n[A-Za-z0-9+/]/);
  }

  expect(consoleErrors, consoleErrors.join("\n")).toEqual([]);
});

test("security headers and same-origin guard are enforced", async ({ request }) => {
  const res = await request.get("/");
  expect(res.headers()["content-security-policy"]).toContain("default-src 'self'");
  expect(res.headers()["x-content-type-options"]).toBe("nosniff");
  const cross = await request.post("/api/v1/repositories", {
    headers: { Origin: "https://evil.example.invalid", "Content-Type": "application/json" },
    data: { path: "/etc" },
  });
  expect(cross.status()).toBe(403);
  const rebound = await request.get("/api/v1/repositories", { headers: { Host: "attacker.example.invalid" } });
  expect(rebound.status()).toBe(421);
});
