import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEMO_LOG_PATH = path.resolve(__dirname, '../../../backend/sample_logs/attack_graph_demo.json');
const CSV_LOG_PATH = path.resolve(__dirname, '../../../backend/sample_logs/auth/sample_auth_events.csv');
const ARTIFACT_DIR = 'C:/Users/lenovo/.gemini/antigravity/brain/6cd30b5d-644f-4224-8068-1663870a72f0';

test.describe('VAULTGUARD Comprehensive Live API E2E Suite', () => {
  test('1. invalid login error handling, valid login, logout, and JWT revocation', async ({ page, request }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on('console', (msg) => {
      // Allow expected 401 network console logs during negative-auth verification
      if (msg.type() === 'error' && !msg.text().includes('401')) consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(String(err)));

    await page.goto('/login');

    // Invalid credentials must fail cleanly in UI without redirecting
    await page.locator('#login-email').fill('nonexistent@vaultguard.dev');
    await page.locator('#login-password').fill('WrongPassword!999');
    await page.getByRole('button', { name: /^Sign In$/i }).click();
    await expect(page).toHaveURL(/\/login/);
    await expect(page.getByText(/Invalid email or password/i)).toBeVisible();

    // Valid admin login succeeds and logout revokes active token on server
    await page.locator('#login-email').fill('admin@vaultguard.dev');
    await page.locator('#login-password').fill('AdminPassword!123');
    await page.getByRole('button', { name: /^Sign In$/i }).click();
    await expect(page).toHaveURL(/\/dashboard/);

    // Obtain a direct API token to explicitly assert server-side revocation on /api/auth/logout
    const loginRes = await request.post('http://127.0.0.1:8000/api/auth/login', {
      data: { email: 'admin@vaultguard.dev', password: 'AdminPassword!123' },
    });
    expect(loginRes.ok()).toBeTruthy();
    const { access_token: token } = (await loginRes.json()) as { access_token: string };
    expect((await request.get('http://127.0.0.1:8000/api/auth/me', { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(200);

    const logoutRes = await request.post('http://127.0.0.1:8000/api/auth/logout', {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(logoutRes.status()).toBe(200);
    expect((await request.get('http://127.0.0.1:8000/api/auth/me', { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(401);

    await page.getByRole('button', { name: /Sign out/i }).click();
    await expect(page).toHaveURL(/\/(login)?$/);

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });

  test('2. complete forensic workflow, invalid upload guard, cross-workspace isolation, and reload persistence', async ({ browser }) => {
    test.setTimeout(120_000);
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    const ctxAlpha = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctxAlpha.newPage();
    page.on('console', (msg) => {
      if (msg.type() === 'error' && !msg.text().includes('400')) consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(String(err)));

    const suffix = Date.now();
    const alphaEmail = `alpha_${suffix}@vaultguard.dev`;
    const alphaUser = `alpha_${suffix}`;
    const alphaPass = 'AlphaStrong!123';

    // Register Analyst Alpha in an isolated workspace so repeated E2E runs never collide with default workspace files
    const regAlpha = await page.request.post('http://127.0.0.1:8000/api/auth/register', {
      data: {
        email: alphaEmail,
        username: alphaUser,
        full_name: 'Analyst Alpha',
        password: alphaPass,
        workspace_id: `ws-alpha-${suffix}`,
      },
    });
    expect(regAlpha.status()).toBe(201);

    await page.goto('/login');
    await page.locator('#login-email').fill(alphaEmail);
    await page.locator('#login-password').fill(alphaPass);
    await page.getByRole('button', { name: /^Sign In$/i }).click();
    await expect(page).toHaveURL(/\/dashboard/);

    // Invalid file upload rejected cleanly without crashing Ingestion page
    await page.getByRole('link', { name: 'Log Ingestion' }).click();
    const badExe = path.join(os.tmpdir(), `vg_bad_${suffix}.exe`);
    fs.writeFileSync(badExe, Buffer.from('MZ_BAD_BINARY'));
    await page.locator('input[type="file"]').setInputFiles(badExe);
    await expect(page.getByText(/Unsupported file|Invalid/i).first()).toBeVisible();
    fs.unlinkSync(badExe);

    // Valid attack_graph_demo.json upload -> normalized evidence
    await page.locator('input[type="file"]').setInputFiles(DEMO_LOG_PATH);
    await page.getByRole('button', { name: /Upload & Normalize/i }).click();
    await expect(page.getByText('attack_graph_demo.json').first()).toBeVisible();

    // Overview Recent Events filtering (source, severity, IP search, reset)
    await page.getByRole('link', { name: 'Overview' }).click();
    await expect(page.getByText(/Showing 12 of 12 record\(s\)/i)).toBeVisible();
    await page.getByLabel('Filter by source type').selectOption('network');
    await expect(page.getByText(/Showing 2 of 2 record\(s\)/i)).toBeVisible();
    await page.getByLabel('Filter by severity').selectOption('critical');
    await expect(page.getByText(/Showing 1 of 1 record\(s\)/i)).toBeVisible();
    await page.getByRole('button', { name: /^Reset$/i }).click();
    await expect(page.getByText(/Showing 12 of 12 record\(s\)/i)).toBeVisible();
    await page.getByLabel('Filter events').fill('198.51.100.77');
    await expect(page.getByText(/Showing 6 of 6 record\(s\)/i)).toBeVisible();
    await page.getByRole('button', { name: /^Reset$/i }).click();

    // Single combined button runs both Deterministic Rules & ML Anomaly Scan
    await page.getByRole('link', { name: 'Detections' }).click();
    await page.getByRole('button', { name: /Run Rules & ML Scan/i }).first().click();
    await expect(page.getByText(/DET-/i).first()).toBeVisible();

    await page.getByRole('button', { name: /ML Anomalies/i }).click();
    await expect(page.getByText(/ML-IFOREST-001/i).first()).toBeVisible();
    await page.getByText(/ML-IFOREST-001/i).first().click();
    await expect(page.getByText(/Anomaly Score/i).first()).toBeVisible();
    await expect(page.getByText(/Top Contributing Behavioral Features/i)).toBeVisible();
    // Close drawer
    await page.getByRole('button', { name: 'Close panel' }).click();

    // Incident reconstruction, status change, persisted note
    await page.getByRole('link', { name: 'Incidents' }).click();
    await page.getByRole('button', { name: /Run Reconstruction/i }).first().click();
    await expect(page.getByText(/INC-20\d\d-/i).first()).toBeVisible();
    await page.getByLabel('Update incident status').selectOption('investigating');
    await page.getByRole('button', { name: /Analyst Notes/i }).click();
    const noteText = `E2E note persisted ${suffix}`;
    await page.locator('textarea').fill(noteText);
    await page.getByRole('button', { name: /Append Note/i }).click();
    await expect(page.getByText(noteText)).toBeVisible();

    // Timeline, Interactive Attack Graph Workspace, Vault & Custody
    await page.getByRole('link', { name: 'Timeline' }).click();
    await expect(page.getByText(/Chronological|Timeline/i).first()).toBeVisible();
    await page.getByRole('link', { name: 'Attack Graph' }).click();
    await expect(page.getByText(/Attack Graph Investigation/i)).toBeVisible();
    await expect(page.getByText('198.51.100.77').first()).toBeVisible();

    // Select an entity node and verify Evidence Inspector + real metadata
    await page.locator('.react-flow__node', { hasText: '198.51.100.77' }).first().click();
    await expect(page.getByText(/Forensic Source Evidence/i)).toBeVisible();
    await expect(page.getByText(/attack_graph_demo\.json/i).first()).toBeVisible();
    await page.getByRole('button', { name: /Investigate Neighbors/i }).click();

    // Capture main workspace screenshot
    await page.screenshot({ path: path.join(ARTIFACT_DIR, 'attack_graph_workspace.png'), fullPage: false });

    // Switch layout & test Attack Path Mode (both connected & disconnected feedback)
    await page.getByLabel('Select graph layout').selectOption('hierarchical');
    await page.getByRole('button', { name: /Attack Path Mode/i }).click();
    const srcSelect = page.getByLabel('Attack path source entity');
    const dstSelect = page.getByLabel('Attack path target entity');
    const srcVal = await srcSelect.locator('option', { hasText: '198.51.100.77' }).getAttribute('value');
    const dstVal = await dstSelect.locator('option', { hasText: 'payroll_archive' }).getAttribute('value');
    if (srcVal && dstVal) {
      await srcSelect.selectOption(srcVal);
      await dstSelect.selectOption(dstVal);
      await expect(page.getByText(/evidenced sequence/i)).toBeVisible();
    }
    await page.waitForTimeout(350);
    await page.screenshot({ path: path.join(ARTIFACT_DIR, 'attack_graph_path_mode.png'), fullPage: false });

    // Disconnected entity check -> must never invent a path
    const isoVal = await dstSelect.locator('option', { hasText: 'unverified-relay' }).getAttribute('value');
    if (srcVal && isoVal) {
      await dstSelect.selectOption(isoVal);
      await expect(page.getByText(/No Connected Path Available/i)).toBeVisible();
    }

    // Timeline playback scrubber & Insights tab
    await page.getByRole('button', { name: /Play timeline playback/i }).click();
    await expect(page.getByText(/Step \d+ \/ 12/i)).toBeVisible();
    await page.getByRole('button', { name: /Full View/i }).click();
    await page.getByRole('button', { name: /^Insights$/i }).click();
    await expect(page.getByText(/Evidence-Backed Observations/i)).toBeVisible();

    await page.getByRole('link', { name: 'Infra & Vault' }).click();
    await expect(page.getByText('Infrastructure & Vault')).toBeVisible();
    await expect(page.getByText(/Append-Only Chain of Custody Ledger/i)).toBeVisible();

    // AI Assistant (manual prompt entry)
    await page.getByRole('link', { name: 'AI Assistant' }).click();
    await expect(page.getByText(/Suggested Prompts/i)).toHaveCount(0);
    await page.getByPlaceholder(/Ask a question about this incident or your logs/i).fill('What happened?');
    await page.getByRole('button', { name: /^Ask$/i }).click();
    await expect(page.getByText(/VG-EVT-/i).first()).toBeVisible();

    // Reports PDF generation
    await page.getByRole('link', { name: 'Reports' }).click();
    await page.getByPlaceholder('Report title (min 4 chars)').fill(`E2E Report ${suffix}`);
    await page.getByRole('button', { name: /Generate PDF/i }).click();
    await expect(page.getByText(/RPT-VG-/i).first()).toBeVisible();

    // Settings view (no simulated role switcher)
    await page.getByRole('link', { name: 'Settings' }).click();
    await expect(page.getByText(alphaEmail).first()).toBeVisible();
    await expect(page.getByLabel('Quick switch demo role')).toHaveCount(0);

    // Application reload + re-login verifies persistence from DB
    await page.reload();
    await expect(page).toHaveURL(/\/login/);
    await page.locator('#login-email').fill(alphaEmail);
    await page.locator('#login-password').fill(alphaPass);
    await page.getByRole('button', { name: /^Sign In$/i }).click();
    await expect(page).toHaveURL(/\/dashboard/);
    await page.getByRole('link', { name: 'Incidents' }).click();
    await page.getByRole('button', { name: /Analyst Notes/i }).click();
    await expect(page.getByText(noteText)).toBeVisible();
    await ctxAlpha.close();

    // Cross-workspace isolation: register Beta user in separate workspace via API & inspect UI
    const ctxBeta = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const betaPage = await ctxBeta.newPage();
    const betaEmail = `beta_${suffix}@vaultguard.dev`;
    const betaPass = 'BetaStrong!123';
    const regBeta = await betaPage.request.post('http://127.0.0.1:8000/api/auth/register', {
      data: {
        email: betaEmail,
        username: `beta_${suffix}`,
        full_name: 'Beta Isolated User',
        password: betaPass,
        workspace_id: `ws-isolated-${suffix}`,
      },
    });
    expect(regBeta.status()).toBe(201);

    await betaPage.goto('/login');
    await betaPage.locator('#login-email').fill(betaEmail);
    await betaPage.locator('#login-password').fill(betaPass);
    await betaPage.getByRole('button', { name: /^Sign In$/i }).click();
    await expect(betaPage).toHaveURL(/\/dashboard/);
    await betaPage.getByRole('link', { name: 'Incidents' }).click();
    await expect(betaPage.getByText(/No incidents reconstructed yet/i)).toBeVisible();
    await betaPage.getByRole('link', { name: 'Reports' }).click();
    await expect(betaPage.getByText(/No reports generated yet/i)).toBeVisible();
    await betaPage.getByRole('link', { name: 'Attack Graph' }).click();
    await expect(betaPage.getByText(/No Attack Graph Entities/i)).toBeVisible();

    // Verify synthetic CSV dataset reflects accurately on Attack Graph in isolated Beta workspace
    await betaPage.getByRole('link', { name: 'Log Ingestion' }).click();
    await betaPage.locator('input[type="file"]').setInputFiles(CSV_LOG_PATH);
    await betaPage.getByRole('button', { name: /Upload & Normalize/i }).click();
    await expect(betaPage.getByText('sample_auth_events.csv').first()).toBeVisible();
    await betaPage.getByRole('link', { name: 'Attack Graph' }).click();
    await expect(betaPage.getByText('198.51.100.42').first()).toBeVisible();
    await ctxBeta.close();

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });

  test('3. mobile responsive layout check (390x844)', async ({ browser }) => {
    const mobileCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const page = await mobileCtx.newPage();
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(String(err)));

    await page.goto('/login');
    await page.locator('#login-email').fill('admin@vaultguard.dev');
    await page.locator('#login-password').fill('AdminPassword!123');
    await page.getByRole('button', { name: /^Sign In$/i }).click();
    await expect(page).toHaveURL(/\/dashboard/);

    await page.getByRole('button', { name: /Attack Graph/i }).click();
    await expect(page.getByText(/Attack Graph Investigation/i)).toBeVisible();

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(overflow).toBeLessThanOrEqual(4);
    await page.screenshot({ path: path.join(ARTIFACT_DIR, 'attack_graph_mobile.png'), fullPage: false });
    expect(errors).toEqual([]);
    await mobileCtx.close();
  });
});
