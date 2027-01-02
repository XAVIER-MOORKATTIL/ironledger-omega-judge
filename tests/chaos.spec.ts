import { test, expect, type Page } from '@playwright/test';

const TARGET_URL = process.env.TARGET_URL || '';
const JUDGE_EMAIL = process.env.JUDGE_EMAIL || '';
const JUDGE_PASSWORD = process.env.JUDGE_PASSWORD || '';
const JUDGE_TENANT = process.env.JUDGE_TENANT || '';
const OFFLINE_DROP_MS = Number(process.env.OFFLINE_DROP_MS || '10000');

function isLoopbackTarget(urlStr: string): boolean {
  try {
    const h = new URL(urlStr).hostname;
    return h === '127.0.0.1' || h === 'localhost' || h === '::1';
  } catch {
    return false;
  }
}

async function loginWithPassword(page: Page): Promise<void> {
  await page.locator('input[placeholder="acme-holdings"]').fill(JUDGE_TENANT);
  await page.locator('input[placeholder="owner@example.com"]').fill(JUDGE_EMAIL);
  await page.locator('input[placeholder="Your password"]').fill(JUDGE_PASSWORD);
  await page.locator('button[type="submit"]').click();
  await expect(page.getByTestId('passkey-register-btn')).toBeVisible({ timeout: 15000 });
}

test.describe('IronLedger Omega Chaos & Edge Judge (Trap 4)', () => {
  test.skip(!TARGET_URL, 'Set TARGET_URL to run live chaos browser checks');

  test('slow 3G throttling loads cleanly while /healthz stays responsive', async ({ page, context, request, browserName }) => {
    test.skip(browserName !== 'chromium', 'CDP network emulation is Chromium-only');

    const serverErrors: string[] = [];
    page.on('response', (res) => {
      if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
    });

    const cdp = await context.newCDPSession(page);
    await cdp.send('Network.enable');
    await cdp.send('Network.emulateNetworkConditions', {
      offline: false,
      latency: 400,
      downloadThroughput: 50 * 1024,
      uploadThroughput: 25 * 1024,
    });

    const healthUrl = new URL('/healthz', TARGET_URL).toString();
    const t0 = Date.now();
    const healthRes = await request.get(healthUrl);
    const healthMs = Date.now() - t0;
    expect(healthRes.status()).toBe(200);
    expect(healthMs, `/healthz latency=${healthMs}ms`).toBeLessThan(isLoopbackTarget(TARGET_URL) ? 100 : 1500);

    const nav = await page.goto(TARGET_URL, { waitUntil: 'domcontentloaded', timeout: 30000 });
    expect(nav).not.toBeNull();
    expect(nav!.status()).toBe(200);
    await expect(page.locator('body')).toBeVisible();
    expect(serverErrors).toEqual([]);
  });

  test('passkey register + login round-trip via virtual authenticator', async ({ page, context }) => {
    test.skip(!JUDGE_EMAIL || !JUDGE_PASSWORD || !JUDGE_TENANT, 'Set JUDGE_TENANT, JUDGE_EMAIL, JUDGE_PASSWORD');

    const host = new URL(TARGET_URL).hostname;
    test.skip(/^\d+\.\d+\.\d+\.\d+$/.test(host), `WebAuthn requires hostname/localhost, not IP literal (${host})`);

    await context.credentials.install();
    await page.goto(TARGET_URL, { waitUntil: 'networkidle' });
    await loginWithPassword(page);

    await page.getByTestId('passkey-register-btn').click();
    await expect(page.getByTestId('passkey-register-status')).toHaveText('Passkey registered', { timeout: 15000 });

    await context.clearCookies();
    await page.goto(TARGET_URL, { waitUntil: 'networkidle' });
    await expect(page.getByTestId('passkey-login-btn')).toBeVisible();

    await page.locator('input[placeholder="acme-holdings"]').fill(JUDGE_TENANT);
    await page.locator('input[placeholder="owner@example.com"]').fill(JUDGE_EMAIL);
    await page.getByTestId('passkey-login-btn').click();
    await expect(page.getByTestId('passkey-register-btn')).toBeVisible({ timeout: 15000 });
  });

  test('survives +5 minute client clock skew during login & session check', async ({ page }) => {
    test.skip(!JUDGE_EMAIL || !JUDGE_PASSWORD || !JUDGE_TENANT, 'Set JUDGE_TENANT, JUDGE_EMAIL, JUDGE_PASSWORD');

    const serverErrors: string[] = [];
    page.on('response', (res) => {
      if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
    });

    await page.clock.install();
    await page.clock.setSystemTime(new Date(Date.now() + 5 * 60 * 1000));
    await page.goto(TARGET_URL, { waitUntil: 'networkidle' });
    await loginWithPassword(page);

    const meStatus = await page.evaluate(async () => {
      const r = await fetch('/api/auth/me', { credentials: 'include' });
      return r.status;
    });
    expect(meStatus).toBe(200);
    expect(serverErrors).toEqual([]);
  });

  test('survives offline drop and recovers cleanly on reconnect', async ({ page, context }) => {
    test.skip(!JUDGE_EMAIL || !JUDGE_PASSWORD || !JUDGE_TENANT, 'Set JUDGE_TENANT, JUDGE_EMAIL, JUDGE_PASSWORD');
    test.setTimeout(Math.max(45000, OFFLINE_DROP_MS + 30000));

    await page.goto(TARGET_URL, { waitUntil: 'networkidle' });
    await loginWithPassword(page);

    await context.setOffline(true);
    const offlineFailed = await page.evaluate(async () => {
      try {
        await fetch('/api/auth/me', { credentials: 'include' });
        return false;
      } catch {
        return true;
      }
    });
    expect(offlineFailed, 'expected /api/auth/me fetch to fail while offline').toBe(true);
    await page.waitForTimeout(OFFLINE_DROP_MS);

    await context.setOffline(false);
    const recoveredStatus = await page.evaluate(async () => {
      const r = await fetch('/api/auth/me', { credentials: 'include' });
      return r.status;
    });
    expect(recoveredStatus).toBe(200);
    await expect(page.getByTestId('passkey-register-btn')).toBeVisible();
  });

  test('SSE /api/events enforces monotonic seq and Last-Event-ID replay with zero duplicates', async ({ page }) => {
    test.skip(!JUDGE_EMAIL || !JUDGE_PASSWORD || !JUDGE_TENANT, 'Set JUDGE_TENANT, JUDGE_EMAIL, JUDGE_PASSWORD');

    await page.goto(TARGET_URL, { waitUntil: 'networkidle' });
    await loginWithPassword(page);

    const readStream = async (lastEventId?: string) => {
      return page.evaluate(async (lastId) => {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), 2500);
        const headers: Record<string, string> = { Accept: 'text/event-stream' };
        if (lastId) headers['Last-Event-ID'] = lastId;
        let status = 0;
        let contentType = '';
        let accelBuffering = '';
        let raw = '';
        try {
          const res = await fetch('/api/events', { headers, credentials: 'include', signal: ac.signal });
          status = res.status;
          contentType = res.headers.get('content-type') || '';
          accelBuffering = res.headers.get('x-accel-buffering') || '';
          const reader = res.body?.getReader();
          const decoder = new TextDecoder();
          if (reader) {
            while (true) {
              const { value, done } = await reader.read();
              if (done) break;
              raw += decoder.decode(value, { stream: true });
            }
          }
        } catch (err) {
          if (!(err instanceof DOMException && err.name === 'AbortError')) {
            throw err;
          }
        } finally {
          clearTimeout(timer);
        }
        const ids = [...raw.matchAll(/^id:\s*(\d+)/gm)].map((m) => m[1]);
        return { status, contentType, accelBuffering, ids };
      }, lastEventId);
    };

    const first = await readStream();
    expect(first.status).toBe(200);
    expect(first.contentType).toContain('text/event-stream');
    if (isLoopbackTarget(TARGET_URL)) {
      expect(first.accelBuffering.toLowerCase()).toBe('no');
    }
    for (let i = 1; i < first.ids.length; i++) {
      expect(BigInt(first.ids[i]) > BigInt(first.ids[i - 1]), `non-monotonic/dup SSE seq: ${first.ids.join(',')}`).toBe(true);
    }

    if (first.ids.length >= 1) {
      const anchorSeq = first.ids.length >= 2 ? first.ids[0] : first.ids[first.ids.length - 1];
      const replay = await readStream(anchorSeq);
      expect(replay.status).toBe(200);
      if (first.ids.length >= 2) {
        expect(replay.ids.length).toBeGreaterThanOrEqual(1);
      }
      for (const id of replay.ids) {
        expect(BigInt(id) > BigInt(anchorSeq), `replayed seq ${id} <= Last-Event-ID ${anchorSeq}`).toBe(true);
      }
      for (let i = 1; i < replay.ids.length; i++) {
        expect(BigInt(replay.ids[i]) > BigInt(replay.ids[i - 1]), `dup replay seq: ${replay.ids.join(',')}`).toBe(true);
      }
    }
  });

  test('dual-context session isolation and concurrent unbalanced-journal rejection', async ({ browser }) => {
    test.skip(!JUDGE_EMAIL || !JUDGE_PASSWORD || !JUDGE_TENANT, 'Set JUDGE_TENANT, JUDGE_EMAIL, JUDGE_PASSWORD');

    const ctxA = await browser.newContext();
    const ctxB = await browser.newContext();
    try {
      const pageA = await ctxA.newPage();
      const pageB = await ctxB.newPage();
      await Promise.all([
        pageA.goto(TARGET_URL, { waitUntil: 'networkidle' }),
        pageB.goto(TARGET_URL, { waitUntil: 'networkidle' }),
      ]);
      await Promise.all([loginWithPassword(pageA), loginWithPassword(pageB)]);

      const unbalanced = {
        entryDate: '2026-06-15',
        description: 'dual-context-unbalanced-reject',
        lines: [
          { accountId: '11111111-1111-4111-8111-111111111111', currency: 'INR', amountMinor: '100' },
          { accountId: '22222222-2222-4222-8222-222222222222', currency: 'INR', amountMinor: '-50' },
        ],
      };

      const postUnbalanced = async (p: Page, payload: typeof unbalanced) =>
        p.evaluate(async (body) => {
          const r = await fetch('/api/journals', {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          });
          return r.status;
        }, payload);

      const [stA, stB] = await Promise.all([postUnbalanced(pageA, unbalanced), postUnbalanced(pageB, unbalanced)]);
      expect([403, 422]).toContain(stA);
      expect([403, 422]).toContain(stB);

      const logoutA = await pageA.evaluate(async () => {
        const r = await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
        return r.status;
      });
      expect(logoutA).toBe(200);

      const [meA, meB] = await Promise.all([
        pageA.evaluate(async () => (await fetch('/api/auth/me', { credentials: 'include' })).status),
        pageB.evaluate(async () => (await fetch('/api/auth/me', { credentials: 'include' })).status),
      ]);
      expect(meA).toBe(401);
      expect(meB).toBe(200);
    } finally {
      await ctxA.close();
      await ctxB.close();
    }
  });
});