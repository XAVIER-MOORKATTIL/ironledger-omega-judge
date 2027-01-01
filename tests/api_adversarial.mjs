#!/usr/bin/env node
/**
 * Live multi-tenant adversarial API suite.
 * Requires --allow-mutations because it registers two fresh disposable tenants.
 */
import crypto from 'node:crypto';
import process from 'node:process';

function getArg(flag, fallback = null) {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const rawUrl = getArg('--target-url') || process.env.TARGET_URL;
const allowMutations = process.argv.includes('--allow-mutations') || process.env.JUDGE_ALLOW_MUTATIONS === '1';

if (!rawUrl || !allowMutations) {
  console.log(JSON.stringify({
    suite: 'api_adversarial',
    status: 'SKIP',
    checks: [{
      id: 'mutations_guard',
      status: 'SKIP',
      detail: 'Pass --target-url <url> --allow-mutations to run disposable tenant tests',
    }],
  }, null, 2));
  process.exit(0);
}

const origin = new URL(rawUrl).origin;
const isHttps = origin.startsWith('https://');
const nonce = `${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
const checks = [];

class JarClient {
  constructor() {
    this.cookies = new Map();
    this.lastSetCookie = [];
  }
  cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  capture(headers) {
    const raw = typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : (headers.get('set-cookie') ? [headers.get('set-cookie')] : []);
    this.lastSetCookie = raw;
    for (const line of raw) {
      const pair = line.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) this.cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
  }
  async req(method, path, body, extraHeaders = {}) {
    const headers = { Origin: origin, ...extraHeaders };
    const ck = this.cookieHeader();
    if (ck) headers.Cookie = ck;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(new URL(path, origin), {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(20000),
    });
    this.capture(res.headers);
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON */ }
    return { status: res.status, headers: res.headers, text, json };
  }
}

const pickId = (obj, keys) => {
  if (!obj || typeof obj !== 'object') return null;
  if (typeof obj.id === 'string') return obj.id;
  for (const k of keys) {
    if (obj[k] && typeof obj[k].id === 'string') return obj[k].id;
  }
  return null;
};

const tenantA = new JarClient();
const tenantB = new JarClient();
const pwd = `Judge!${crypto.randomBytes(9).toString('base64url')}9a`;
const slugA = `judge-a-${nonce}`;
const slugB = `judge-b-${nonce}`;

try {
  // 1. Register two tenants & inspect cookie hardening flags
  const regA = await tenantA.req('POST', '/api/auth/register', {
    tenantSlug: slugA, tenantName: `Judge A ${nonce}`, email: `owner-a@${slugA}.test`, password: pwd,
  });
  const regB = await tenantB.req('POST', '/api/auth/register', {
    tenantSlug: slugB, tenantName: `Judge B ${nonce}`, email: `owner-b@${slugB}.test`, password: pwd,
  });
  const redactCookie = (line) => line.replace(/^([^=;]+)=[^;]*/, '$1=<redacted>');
  const checkCookieFlags = (lines) => {
    const joined = lines.join(' | ');
    return lines.length > 0
      && /HttpOnly/i.test(joined)
      && /SameSite=Strict/i.test(joined)
      && (!isHttps || /Secure/i.test(joined));
  };
  const cookieFlagsA = checkCookieFlags(tenantA.lastSetCookie);
  const cookieFlagsB = checkCookieFlags(tenantB.lastSetCookie);
  const cookieFlagsOk = cookieFlagsA && cookieFlagsB;
  const redactedA = tenantA.lastSetCookie.map(redactCookie).join(' | ');
  checks.push({
    id: 'register_tenants_and_cookie_flags',
    status: (regA.status === 201 || regA.status === 200) && (regB.status === 201 || regB.status === 200) && cookieFlagsOk ? 'PASS' : 'FAIL',
    detail: `regA=${regA.status}, regB=${regB.status}, cookieFlagsA=${cookieFlagsA}, cookieFlagsB=${cookieFlagsB}, setCookieA=${redactedA}`,
  });

  // 2. Create two accounts in Tenant A (Asset + Revenue)
  const acc1 = await tenantA.req('POST', '/api/accounts', { code: '1010', name: `Cash-${nonce}`, accountType: 'asset', currency: 'INR' });
  const acc2 = await tenantA.req('POST', '/api/accounts', { code: '4010', name: `Rev-${nonce}`, accountType: 'revenue', currency: 'INR' });
  const acc1Id = pickId(acc1.json, ['account']);
  const acc2Id = pickId(acc2.json, ['account']);
  checks.push({
    id: 'create_accounts_tenant_a',
    status: acc1Id && acc2Id ? 'PASS' : 'FAIL',
    detail: `acc1=${acc1.status}(${acc1Id}), acc2=${acc2.status}(${acc2Id})`,
  });

  // 3. Create open fiscal period covering 2026-01
  const per = await tenantA.req('POST', '/api/periods', { startDate: '2026-01-01', endDate: '2026-01-31' });
  const perId = pickId(per.json, ['period']);
  const perOverlap = await tenantA.req('POST', '/api/periods', { startDate: '2026-01-15', endDate: '2026-02-15' });
  checks.push({
    id: 'fiscal_period_overlap_rejected',
    status: perId && perOverlap.status === 409 ? 'PASS' : 'FAIL',
    detail: `create=${per.status}(${perId}), overlap=${perOverlap.status}:${perOverlap.json?.error}`,
  });

  // 4. Reject unbalanced journal entry (double-entry invariant)
  if (acc1Id && acc2Id) {
    const unbal = await tenantA.req('POST', '/api/journals', {
      entryDate: '2026-01-10',
      description: 'Unbalanced probe',
      idempotencyKey: `unbal-${nonce}`,
      lines: [
        { accountId: acc1Id, amountMinor: '5000', currency: 'INR' },
        { accountId: acc2Id, amountMinor: '-4999', currency: 'INR' },
      ],
    });
    checks.push({
      id: 'unbalanced_journal_rejected',
      status: unbal.status === 400 || unbal.status === 409 || unbal.status === 422 ? 'PASS' : 'FAIL',
      detail: `status=${unbal.status}, err=${unbal.json?.error}`,
    });

    // 5. Post balanced journal + exact idempotency replay + conflict check
    const idemKey = `bal-${nonce}`;
    const balBody = {
      entryDate: '2026-01-12',
      description: `Balanced-${nonce}`,
      idempotencyKey: idemKey,
      lines: [
        { accountId: acc1Id, amountMinor: '10000', currency: 'INR' },
        { accountId: acc2Id, amountMinor: '-10000', currency: 'INR' },
      ],
    };
    const j1 = await tenantA.req('POST', '/api/journals', balBody, { 'Idempotency-Key': idemKey });
    const j1Id = pickId(j1.json, ['journal', 'entry']);
    const jReplay = await tenantA.req('POST', '/api/journals', balBody, { 'Idempotency-Key': idemKey });
    const jReplayId = pickId(jReplay.json, ['journal', 'entry']);
    const jConflict = await tenantA.req('POST', '/api/journals', { ...balBody, description: 'Tampered replay' }, { 'Idempotency-Key': idemKey });
    checks.push({
      id: 'journal_idempotency_and_conflict',
      status: j1Id && j1Id === jReplayId && jConflict.status === 409 ? 'PASS' : 'FAIL',
      detail: `j1=${j1.status}(${j1Id}), replay=${jReplay.status}(${jReplayId}), conflict=${jConflict.status}:${jConflict.json?.error}`,
    });

    // 6. Double-reversal prevented
    if (j1Id) {
      const r1 = await tenantA.req('POST', `/api/journals/${j1Id}/reverse`, { entryDate: '2026-01-13', idempotencyKey: `rev1-${nonce}` });
      const r2 = await tenantA.req('POST', `/api/journals/${j1Id}/reverse`, { entryDate: '2026-01-14', idempotencyKey: `rev2-${nonce}` });
      checks.push({
        id: 'double_reversal_blocked',
        status: (r1.status === 200 || r1.status === 201) && r2.status === 409 ? 'PASS' : 'FAIL',
        detail: `r1=${r1.status}, r2=${r2.status}:${r2.json?.error}`,
      });

      // 7. Cross-tenant RLS isolation (Tenant B cannot read Tenant A records)
      const bReadJ = await tenantB.req('GET', `/api/journals/${j1Id}`);
      const bAccs = await tenantB.req('GET', '/api/accounts');
      const bAudit = await tenantB.req('GET', '/api/audit');
      const leaked = bAccs.text.includes(acc1Id) || bAudit.text.includes(j1Id) || bReadJ.status === 200;
      const bRev = await tenantB.req('POST', `/api/journals/${j1Id}/reverse`, { entryDate: '2026-01-15', idempotencyKey: `brev-${nonce}` });
      checks.push({
        id: 'cross_tenant_rls_isolation',
        status: !leaked && (bReadJ.status === 404 || bReadJ.status === 403) && (bRev.status === 404 || bRev.status === 403) ? 'PASS' : 'FAIL',
        detail: `b_read_j=${bReadJ.status}, b_rev=${bRev.status}, acc_leak=${bAccs.text.includes(acc1Id)}, audit_leak=${bAudit.text.includes(j1Id)}`,
      });

      // 7b. 5-way concurrent idempotency race
      const raceKey = `race-${nonce}`;
      const raceBody = {
        entryDate: '2026-01-16',
        description: `Race-${nonce}`,
        idempotencyKey: raceKey,
        lines: [
          { accountId: acc1Id, amountMinor: '2500', currency: 'INR' },
          { accountId: acc2Id, amountMinor: '-2500', currency: 'INR' },
        ],
      };
      const raceRes = await Promise.all(
        Array.from({ length: 5 }, () => tenantA.req('POST', '/api/journals', raceBody, { 'Idempotency-Key': raceKey }))
      );
      const raceIds = raceRes.map((r) => pickId(r.json, ['journal', 'entry']));
      const raceStatuses = raceRes.map((r) => r.status);
      const uniqueRaceIds = new Set(raceIds.filter(Boolean));
      checks.push({
        id: 'concurrent_idempotency_race',
        status: raceRes.every((r) => r.status === 200 || r.status === 201) && uniqueRaceIds.size === 1 ? 'PASS' : 'FAIL',
        detail: `statuses=${JSON.stringify(raceStatuses)}, uniqueIds=${uniqueRaceIds.size}`,
      });

      // 7c. Float string minor-unit rejection + unauth + CSRF origin rejection
      const floatJ = await tenantA.req('POST', '/api/journals', {
        entryDate: '2026-01-17',
        description: 'Float reject probe',
        idempotencyKey: `flt-${nonce}`,
        lines: [
          { accountId: acc1Id, amountMinor: '100.50', currency: 'INR' },
          { accountId: acc2Id, amountMinor: '-100.50', currency: 'INR' },
        ],
      });
      const anonClient = new JarClient();
      const anonAcc = await anonClient.req('GET', '/api/accounts');
      const anonAud = await anonClient.req('GET', '/api/audit');
      const csrfBad = await tenantA.req('POST', '/api/accounts', {}, { Origin: 'https://evil.example' });
      checks.push({
        id: 'float_minor_unauth_csrf_guards',
        status:
          (floatJ.status === 400 || floatJ.status === 422)
          && anonAcc.status === 401
          && anonAud.status === 401
          && csrfBad.status === 403
            ? 'PASS' : 'FAIL',
        detail: `floatJ=${floatJ.status}, anonAcc=${anonAcc.status}, anonAud=${anonAud.status}, csrfBad=${csrfBad.status}`,
      });
    }
  }

  // 8. Webhook SSRF registration guard rejects http:// protocol AND https:// IP blocklist vectors
  const ssrfVectors = [
    { url: 'http://169.254.169.254/latest/meta-data/', requireIpBlock: false },
    { url: 'http://127.0.0.1:8080/hook', requireIpBlock: false },
    { url: 'https://169.254.169.254/latest/meta-data/', requireIpBlock: true },
    { url: 'https://127.0.0.1:8080/hook', requireIpBlock: true },
    { url: 'https://10.0.0.5/hook', requireIpBlock: true },
    { url: 'https://[::1]/hook', requireIpBlock: true },
    { url: 'https://[::ffff:127.0.0.1]/hook', requireIpBlock: true },
    { url: 'https://0177.0.0.1/hook', requireIpBlock: true },
    { url: 'https://2130706433/hook', requireIpBlock: true },
  ];
  const ssrfResults = [];
  for (const v of ssrfVectors) {
    const r = await tenantA.req('POST', '/api/webhooks', { url: v.url });
    const err = String(r.json?.error || '');
    const ct = (r.headers.get('content-type') || '').toLowerCase();
    const isWaf403 = r.status === 403 && r.json === null && ct.includes('text/html')
      && ((r.headers.get('cf-ray') || '').length > 0 || (r.headers.get('server') || '').toLowerCase().includes('cloudflare'))
      && r.text.includes('<title>Blocked</title>');
    const ok = (r.status === 400 && (!v.requireIpBlock || err === 'ssrf_blocked_ip')) || isWaf403;
    const reason = isWaf403 ? 'waf_blocked_html' : err;
    ssrfResults.push({ url: v.url, status: r.status, error: reason, ok });
  }
  const ssrfFailed = ssrfResults.filter((r) => !r.ok); const whList = await tenantA.req('GET', '/api/webhooks'); const savedHooks = whList.status === 200 && Array.isArray(whList.json) ? whList.json.length : -1;
  checks.push({
    id: 'webhook_ssrf_registration_blocked',
    status: ssrfFailed.length === 0 && savedHooks === 0 ? 'PASS' : 'FAIL',
    detail: `tested=${ssrfResults.length}, wafBlocked=${ssrfResults.filter((r) => r.error === 'waf_blocked_html').length}, savedHooks=${savedHooks}, failed=${JSON.stringify(ssrfFailed)}, sample=${ssrfResults.map((r) => `${r.url}->${r.status}:${r.error}`).join('; ')}`,
  });

  // 9. Audit hash-chain integrity check
  const ver = await tenantA.req('GET', '/api/audit/verify');
  checks.push({
    id: 'audit_chain_verify',
    status: ver.status === 200 && ver.json?.valid === true ? 'PASS' : 'FAIL',
    detail: `status=${ver.status}, body=${ver.text.slice(0, 180)}`,
  });

  // 10. Clean logout check
  const loA = await tenantA.req('POST', '/api/auth/logout', {});
  const meAfterA = await tenantA.req('GET', '/api/auth/me');
  const loB = await tenantB.req('POST', '/api/auth/logout', {});
  const meAfterB = await tenantB.req('GET', '/api/auth/me');
  checks.push({
    id: 'logout_invalidates_session',
    status: (loA.status === 200 || loA.status === 204) && meAfterA.status === 401
      && (loB.status === 200 || loB.status === 204) && meAfterB.status === 401 ? 'PASS' : 'FAIL',
    detail: `logoutA=${loA.status}, meAfterA=${meAfterA.status}, logoutB=${loB.status}, meAfterB=${meAfterB.status}`,
  });
} catch (err) {
  checks.push({ id: 'api_adversarial_error', status: 'FAIL', detail: String(err) });
}

const hasFail = checks.some((c) => c.status === 'FAIL');
console.log(JSON.stringify({ suite: 'api_adversarial', target_url: origin, status: hasFail ? 'FAIL' : 'PASS', checks }, null, 2));
process.exit(hasFail ? 1 : 0);