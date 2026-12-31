import { test, expect } from '@playwright/test';

const TARGET_URL = process.env.TARGET_URL || '';
const JUDGE_EMAIL = process.env.JUDGE_EMAIL || '';
const JUDGE_PASSWORD = process.env.JUDGE_PASSWORD || '';
const JUDGE_TENANT = process.env.JUDGE_TENANT || '';

test.describe('IronLedger Omega Browser Judge', () => {
  test.skip(!TARGET_URL, 'Set TARGET_URL to run live Playwright browser checks');

  test('loads cleanly with zero console/page/5xx/CSP errors and hardened headers/storage', async ({ page }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const serverErrors: string[] = [];
    const cspViolations: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const txt = msg.text();
        consoleErrors.push(txt);
        if (/content security policy|refused to/i.test(txt)) cspViolations.push(txt);
      }
    });
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    page.on('response', (res) => {
      if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
    });

    const response = await page.goto(TARGET_URL, { waitUntil: 'networkidle' });
    expect(response, 'initial navigation response').not.toBeNull();
    expect(response!.status()).toBe(200);
    await expect(page.locator('body')).toBeVisible();

    // Header audit (CSP, unsafe-inline ban, nosniff, clickjacking, HSTS)
    const headers = response!.headers();
    const csp = headers['content-security-policy'] || '';
    expect(csp.length, 'missing Content-Security-Policy header').toBeGreaterThan(0);
    expect(csp, 'CSP must not allow unsafe-inline').not.toMatch(/'unsafe-inline'/i);
    expect(csp, 'CSP must not allow unsafe-eval').not.toMatch(/'unsafe-eval'/i);
    expect((headers['x-content-type-options'] || '').toLowerCase()).toBe('nosniff');
    expect(
      Boolean(headers['x-frame-options']) || /frame-ancestors\s+/i.test(csp),
      'missing clickjacking guard (X-Frame-Options or frame-ancestors)'
    ).toBe(true);
    if (TARGET_URL.startsWith('https://')) {
      expect(headers['strict-transport-security'], 'missing HSTS header on HTTPS').toBeTruthy();
    }
    console.log(
      `[headers] coop=${headers['cross-origin-opener-policy'] || '(missing)'} coep=${headers['cross-origin-embedder-policy'] || '(missing)'}`
    );

    // Client storage & cookie isolation audit
    const clientState = await page.evaluate(() => ({
      cookies: document.cookie,
      lsKeys: Object.keys(localStorage),
      ssKeys: Object.keys(sessionStorage),
    }));
    expect(clientState.cookies, 'HttpOnly session cookie exposed to JS').not.toContain('ironledger_sid');
    const tokenKeyRe = /(?:token|jwt|session|ironledger_sid|auth|bearer)/i;
    expect(clientState.lsKeys.filter((k) => tokenKeyRe.test(k)), 'auth keys in localStorage').toHaveLength(0);
    expect(clientState.ssKeys.filter((k) => tokenKeyRe.test(k)), 'auth keys in sessionStorage').toHaveLength(0);

    // Health endpoint latency probe
    const healthUrl = new URL('/healthz', TARGET_URL).toString();
    const t0 = Date.now();
    const healthRes = await page.request.get(healthUrl);
    const healthMs = Date.now() - t0;
    expect(healthRes.status()).toBe(200);
    console.log(`[healthz] status=${healthRes.status()} ms=${healthMs}`);

    expect(pageErrors, `pageerrors: ${pageErrors.join(' | ')}`).toHaveLength(0);
    expect(serverErrors, `5xx responses: ${serverErrors.join(' | ')}`).toHaveLength(0);
    expect(cspViolations, `CSP violations: ${cspViolations.join(' | ')}`).toHaveLength(0);
    expect(consoleErrors, `console errors: ${consoleErrors.join(' | ')}`).toHaveLength(0);
  });

  test('authenticated grid virtualization cap and offline queue persistence', async ({ page }) => {
    test.skip(!JUDGE_EMAIL || !JUDGE_PASSWORD || !JUDGE_TENANT, 'Optional JUDGE_* creds not supplied');

    await page.goto(TARGET_URL, { waitUntil: 'networkidle' });
    await page.getByLabel(/tenant|slug/i).first().fill(JUDGE_TENANT);
    await page.getByLabel(/email/i).first().fill(JUDGE_EMAIL);
    await page.getByLabel(/password/i).first().fill(JUDGE_PASSWORD);
    await page.locator('form button[type="submit"]').click();

    await expect(page.getByRole('navigation', { name: 'Primary sections' })).toBeVisible({ timeout: 15000 });

    const nav = page.getByRole('navigation', { name: 'Primary sections' }); await nav.getByRole('button', { name: 'Audit & Outbox' }).click(); const gridPanel = page.getByTestId('virtual-grid-panel'); await expect(gridPanel).toBeVisible({ timeout: 10000 }); await gridPanel.scrollIntoViewIfNeeded(); const rowCount = await page.getByTestId('virtual-grid-row').count(); expect(rowCount).toBeLessThanOrEqual(80); await page.getByTestId('virtual-grid-jump').fill('5000'); await page.getByTestId('virtual-grid-jump-btn').click(); await expect(page.getByTestId('virtual-grid-window')).toBeVisible(); await nav.getByRole('button', { name: 'Ledger' }).click(); const qPanel = page.getByTestId('offline-queue-panel'); await expect(qPanel).toBeVisible({ timeout: 10000 }); await expect(page.getByTestId('offline-queue-count')).toBeVisible();
  });
});
