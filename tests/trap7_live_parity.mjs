#!/usr/bin/env node
/**
 * Trap 7 live HTTPS parity driver (runs inside ironledger-omega-judge when --allow-mutations is set).
 * Verifies exact minor-unit parity across:
 *   1) Live API GET /api/journals/:id read-back strings (Postgres-backed write/read path),
 *   2) Live API GET /api/trial-balance?asOf=YYYY-MM-DD JSON,
 *   3) Python Decimal reference + real TMDL measure 'Total Postings Minor' via judge/trap7_live_parity.py.
 */
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
function getArg(name, fallback = '') {
  for (let i = 0; i < args.length; i += 1) {
    const cur = args[i];
    if (cur === name && i + 1 < args.length) return args[i + 1];
    if (cur.startsWith(`${name}=`)) return cur.slice(name.length + 1);
  }
  return fallback;
}
const hasFlag = (name) => args.includes(name);

const targetUrl = getArg('--target-url').trim().replace(/\/+$/, '');
const allowMutations = hasFlag('--allow-mutations');
const defaultTargetRepo = fileURLToPath(new URL('../../target', import.meta.url));
const targetRepo = path.resolve(getArg('--target-repo', defaultTargetRepo));
const pyVerifier = fileURLToPath(new URL('../judge/trap7_live_parity.py', import.meta.url));
const pyBin = process.env.PYTHON_BIN || (process.platform === 'win32' ? 'python' : 'python3');

function emit(report, code) {
  console.log(JSON.stringify(report, null, 2));
  process.exit(code);
}

if (!allowMutations) {
  emit({
    suite: 'trap7_live_parity',
    status: 'SKIP',
    checks: [{ id: 'trap7_live_parity_skipped', status: 'SKIP', detail: 'requires --allow-mutations to register disposable tenants' }],
  }, 0);
}

if (!targetUrl) {
  emit({
    suite: 'trap7_live_parity',
    status: 'FAIL',
    checks: [{ id: 'missing_target_url', status: 'FAIL', detail: '--target-url is required' }],
  }, 1);
}

const origin = new URL(targetUrl).origin;
const nonce = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class JarClient {
  constructor() {
    this.cookies = new Map();
  }
  cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  capture(headers) {
    const raw = typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : (headers.get('set-cookie') ? [headers.get('set-cookie')] : []);
    for (const line of raw) {
      const pair = line.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) this.cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
  }
  async req(method, urlPath, body, extraHeaders = {}) {
    const headers = { Origin: origin, ...extraHeaders };
    const ck = this.cookieHeader();
    if (ck) headers.Cookie = ck;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(new URL(urlPath, origin), {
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
  async reqWith429Retry(method, urlPath, body, extraHeaders = {}, maxRetries = 2) {
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      const res = await this.req(method, urlPath, body, extraHeaders);
      if (res.status !== 429 || attempt === maxRetries) return res;
      const retryAfterSec = Number(res.headers.get('retry-after') || '0');
      const waitMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0
        ? Math.min(retryAfterSec * 1000, 30000)
        : 5000;
      await sleep(waitMs);
    }
    throw new Error('unreachable');
  }
}

function normalizeDate(val) {
  if (typeof val === 'string' && /^\d{4}-\d{2}-\d{2}/.test(val)) return val.slice(0, 10);
  if (val instanceof Date && !Number.isNaN(val.getTime())) return val.toISOString().slice(0, 10);
  throw new Error(`unexpected_entry_date:${String(val)}`);
}

const checks = [];

async function setupTenant(client, slug, name, periods, journals) {
  const pwd = `T7j!${crypto.randomBytes(9).toString('base64url')}9a`;
  const reg = await client.reqWith429Retry('POST', '/api/auth/register', {
    tenantSlug: slug,
    tenantName: name,
    email: `owner@${slug}.test`,
    password: pwd,
  });
  const tenantId = reg.json?.tenant?.id;
  if (!(reg.status === 200 || reg.status === 201) || typeof tenantId !== 'string') {
    throw new Error(`register_failed(${slug}): status=${reg.status}, body=${reg.text.slice(0, 200)}`);
  }

  const acc1 = await client.req('POST', '/api/accounts', { code: '1010', name: `Cash-${nonce}`, accountType: 'asset', currency: 'INR' });
  const acc2 = await client.req('POST', '/api/accounts', { code: '4010', name: `Rev-${nonce}`, accountType: 'revenue', currency: 'INR' });
  const acc1Id = acc1.json?.account?.id;
  const acc2Id = acc2.json?.account?.id;
  if (acc1.status !== 201 || acc2.status !== 201 || !acc1Id || !acc2Id) {
    throw new Error(`account_create_failed(${slug}): acc1=${acc1.status}, acc2=${acc2.status}`);
  }

  for (const [startDate, endDate] of periods) {
    const per = await client.req('POST', '/api/periods', { startDate, endDate });
    if (per.status !== 201) {
      throw new Error(`period_create_failed(${slug},${startDate}..${endDate}): status=${per.status}, body=${per.text.slice(0, 200)}`);
    }
  }

  const entryIds = [];
  const postings = [];
  for (const j of journals) {
    const body = {
      entryDate: j.entryDate,
      description: `${j.label}-${nonce}`,
      idempotencyKey: `${j.label}-${nonce}`,
      lines: [
        { accountId: acc1Id, amountMinor: j.amountMinor, currency: 'INR' },
        { accountId: acc2Id, amountMinor: `-${j.amountMinor}`, currency: 'INR' },
      ],
    };
    const post = await client.req('POST', '/api/journals', body, { 'Idempotency-Key': body.idempotencyKey });
    const entryId = post.json?.entry?.id;
    if (post.status !== 201 || !entryId) {
      throw new Error(`journal_post_failed(${j.label}): status=${post.status}, body=${post.text.slice(0, 200)}`);
    }
    entryIds.push(entryId);

    const readBack = await client.req('GET', `/api/journals/${entryId}`);
    const entry = readBack.json?.entry;
    if (readBack.status !== 200 || !entry || !Array.isArray(entry.lines) || entry.lines.length !== 2) {
      throw new Error(`journal_readback_failed(${j.label}): status=${readBack.status}`);
    }
    const entryDate = normalizeDate(entry.entryDate);
    const dateKey = Number(entryDate.replaceAll('-', ''));
    const expectedSet = new Set([j.amountMinor, `-${j.amountMinor}`]);
    const gotSet = new Set(entry.lines.map((l) => String(l.amountMinor)));
    const exactMatch = entryDate === j.entryDate && expectedSet.size === gotSet.size && [...expectedSet].every((v) => gotSet.has(v));
    if (!exactMatch) {
      throw new Error(`journal_readback_precision_drift(${j.label}): expected=${[...expectedSet]}, got=${[...gotSet]}, date=${entryDate}`);
    }

    for (const line of entry.lines) {
      if (typeof line.amountMinor !== 'string') {
        throw new Error(`journal_amount_not_string(${j.label}): type=${typeof line.amountMinor}`);
      }
      postings.push({
        posting_id: String(line.id),
        tenant_id: tenantId,
        date_key: dateKey,
        account_id: String(line.accountId),
        amount_minor: line.amountMinor,
      });
    }
  }

  return {
    tenant: { tenant_id: tenantId, tenant_name: String(reg.json.tenant.name), slug: String(reg.json.tenant.slug) },
    entryIds,
    postings,
  };
}

try {
  const clientA = new JarClient();
  const clientB = new JarClient();

  const a = await setupTenant(
    clientA,
    `t7ja-${nonce}`,
    `Trap7 Live A ${nonce}`,
    [['2026-01-01', '2026-01-31'], ['2026-02-01', '2026-02-28']],
    [
      { label: 't7ja-jan', entryDate: '2026-01-12', amountMinor: '9007199254740995' },
      { label: 't7ja-feb', entryDate: '2026-02-10', amountMinor: '1234567890124' },
    ]
  );
  const b = await setupTenant(
    clientB,
    `t7jb-${nonce}`,
    `Trap7 Live B ${nonce}`,
    [['2026-01-01', '2026-01-31']],
    [{ label: 't7jb-jan', entryDate: '2026-01-15', amountMinor: '555000' }]
  );

  checks.push({
    id: 'live_seed_and_exact_string_readback',
    status: 'PASS',
    detail: `tenants=2, postings=${a.postings.length + b.postings.length}, all_amountMinor_exact_strings=true`,
  });

  // Cross-tenant isolation check on Tenant A's > 2^53-1 journal
  const bReadA = await clientB.req('GET', `/api/journals/${a.entryIds[0]}`);
  checks.push({
    id: 'cross_tenant_journal_read_blocked',
    status: bReadA.status === 404 || bReadA.status === 403 ? 'PASS' : 'FAIL',
    detail: `status=${bReadA.status}`,
  });

  const slices = [
    { label: 'tenantA_pre', client: clientA, tenantId: a.tenant.tenant_id, asOf: '2025-12-31' },
    { label: 'tenantA_jan', client: clientA, tenantId: a.tenant.tenant_id, asOf: '2026-01-31' },
    { label: 'tenantA_feb', client: clientA, tenantId: a.tenant.tenant_id, asOf: '2026-02-28' },
    { label: 'tenantB_feb', client: clientB, tenantId: b.tenant.tenant_id, asOf: '2026-02-28' },
  ];

  const apiChecks = [];
  for (const s of slices) {
    const tb = await s.client.req('GET', `/api/trial-balance?asOf=${s.asOf}`);
    const inr = (tb.json?.totalsByCurrency || []).find((t) => t.currency === 'INR');
    if (tb.status !== 200 || !inr) {
      throw new Error(`trial_balance_failed(${s.label}): status=${tb.status}, body=${tb.text.slice(0, 200)}`);
    }
    apiChecks.push({
      label: s.label,
      tenant_id: s.tenantId,
      as_of: s.asOf,
      all_balanced: Boolean(tb.json?.allBalanced),
      debit_minor: String(inr.debitMinor),
      credit_minor: String(inr.creditMinor),
      net_minor: String(inr.netMinor),
    });
  }

  const uniqueDates = new Map([
    [20251231, '2025-12-31'],
    [20260112, '2026-01-12'],
    [20260115, '2026-01-15'],
    [20260210, '2026-02-10'],
  ]);
  const payload = {
    require_over_max_safe_int: true,
    tenants: [a.tenant, b.tenant],
    dates: [...uniqueDates.entries()].sort((x, y) => x[0] - y[0]).map(([date_key, date_value]) => ({ date_key, date_value })),
    postings: [...a.postings, ...b.postings],
    api_checks: apiChecks,
  };

  const pyRes = spawnSync(pyBin, [pyVerifier, '--target-repo', targetRepo], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    timeout: 30000,
  });
  let pyJson = null;
  try { pyJson = JSON.parse(pyRes.stdout || ''); } catch { /* handled below */ }
  if (!pyJson || !Array.isArray(pyJson.checks)) {
    throw new Error(`trap7_py_invalid_output: status=${pyRes.status}, stderr=${(pyRes.stderr || '').slice(0, 300)}, stdout=${(pyRes.stdout || '').slice(0, 300)}`);
  }

  checks.push(...pyJson.checks);
  const failed = pyRes.status !== 0 || checks.some((c) => c.status === 'FAIL');
  emit({ suite: 'trap7_live_parity', status: failed ? 'FAIL' : 'PASS', checks }, failed ? 1 : 0);
} catch (err) {
  checks.push({ id: 'trap7_live_parity_error', status: 'FAIL', detail: err instanceof Error ? err.message : String(err) });
  emit({ suite: 'trap7_live_parity', status: 'FAIL', checks }, 1);
}
