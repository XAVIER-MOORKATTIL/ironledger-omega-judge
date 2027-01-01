#!/usr/bin/env node
/**
 * Live HTTP security probe against --target-url.
 * Strictly read-only/non-mutating (safe to run against production).
 */
import process from 'node:process';

function getArg(flag, fallback = null) {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const rawUrl = getArg('--target-url') || process.env.TARGET_URL;
if (!rawUrl) {
  console.log(JSON.stringify({
    suite: 'http_security',
    status: 'SKIP',
    checks: [{ id: 'target_url_missing', status: 'SKIP', detail: 'Pass --target-url https://...' }],
  }, null, 2));
  process.exit(0);
}

const base = new URL(rawUrl);
const origin = base.origin;
const isHttps = base.protocol === 'https:';
const checks = [];

async function hit(path, init = {}) {
  const url = new URL(path, origin).toString();
  const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(15000), ...init });
  const text = await res.text();
  return { status: res.status, headers: res.headers, text };
}

try {
  // 1. Health / Readiness endpoints
  const hz = await hit('/healthz');
  const rz = await hit('/readyz');
  checks.push({
    id: 'healthz_and_readyz',
    status: hz.status === 200 && rz.status === 200 ? 'PASS' : 'FAIL',
    detail: `/healthz=${hz.status}, /readyz=${rz.status}`,
  });

  // 2. Security headers (helmet baseline)
  const root = await hit('/');
  const h = root.headers;
  const csp = h.get('content-security-policy') || '';
  const xcto = h.get('x-content-type-options') || '';
  const xfo = h.get('x-frame-options') || '';
  const hsts = h.get('strict-transport-security') || '';
  const headerIssues = [];
  if (!csp) {
    headerIssues.push('missing_csp');
  } else {
    if (/'unsafe-inline'/i.test(csp)) headerIssues.push('csp_unsafe_inline');
    if (/'unsafe-eval'/i.test(csp)) headerIssues.push('csp_unsafe_eval');
  }
  if (xcto.toLowerCase() !== 'nosniff') headerIssues.push(`bad_xcto:${xcto}`);
  if (!xfo && !csp.toLowerCase().includes('frame-ancestors')) headerIssues.push('missing_clickjack_guard');
  if (isHttps && !hsts) headerIssues.push('missing_hsts_on_https');
  checks.push({
    id: 'security_headers',
    status: headerIssues.length === 0 ? 'PASS' : 'FAIL',
    detail: `root=${root.status}, issues=${JSON.stringify(headerIssues)}, csp_len=${csp.length}`,
  });

  // 3. Unauthenticated access rejected with 401 on protected routes
  const protectedPaths = ['/api/auth/me', '/api/accounts', '/api/journals', '/api/trial-balance', '/api/audit', '/api/audit/verify', '/api/periods', '/api/webhooks'];
  const badAuth = [];
  for (const p of protectedPaths) {
    const r = await hit(p);
    if (r.status !== 401) badAuth.push(`${p}:${r.status}`);
  }
  checks.push({
    id: 'unauth_routes_401',
    status: badAuth.length === 0 ? 'PASS' : 'FAIL',
    detail: `checked=${protectedPaths.length}, non_401=${JSON.stringify(badAuth)}`,
  });

  // 4. Unknown /api route returns JSON 404 (not SPA index.html)
  const nf = await hit('/api/__judge_nonexistent_route__');
  const ct = nf.headers.get('content-type') || '';
  checks.push({
    id: 'api_404_is_json',
    status: nf.status === 404 && ct.includes('application/json') ? 'PASS' : 'FAIL',
    detail: `status=${nf.status}, content_type=${ct}`,
  });

  // 5. Cross-origin CSRF rejected on state-changing endpoint
  const csrf = await hit('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: 'https://evil-judge.invalid' },
    body: JSON.stringify({ tenantSlug: 'nonexistent', email: 'a@b.test', password: 'WrongPassword123!' }),
  });
  checks.push({
    id: 'csrf_bad_origin_blocked',
    status: csrf.status === 403 ? 'PASS' : 'FAIL',
    detail: `status=${csrf.status}, body=${csrf.text.slice(0, 120)}`,
  });

  // 6. Malformed JSON + oversize (>100kb) payload rejected without stack trace
  const badJson = await hit('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: origin },
    body: '{broken-json',
  });
  const big = await hit('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: origin },
    body: JSON.stringify({ pad: 'x'.repeat(120 * 1024) }),
  });
  const leakStack = /at\s+\w+\s+\(|node_modules|\.(?:ts|js|mjs):\d+|SyntaxError:|ReferenceError:|TypeError:/i.test(badJson.text + big.text);
  checks.push({
    id: 'malformed_and_oversize_json',
    status: badJson.status === 400 && (big.status === 413 || big.status === 400) && !leakStack ? 'PASS' : 'FAIL',
    detail: `bad_json=${badJson.status}, oversize=${big.status}, stack_leak=${leakStack}`,
  });

  // 7. No session cookie issued on CSRF rejection OR same-origin failed login
  const badLogin = await hit('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: origin },
    body: JSON.stringify({ tenantSlug: 'nonexistent-judge', email: 'nobody@judge.invalid', password: 'WrongPassword123!' }),
  });
  const getCookies = (hdrs) => (typeof hdrs.getSetCookie === 'function' ? hdrs.getSetCookie() : (hdrs.get('set-cookie') ? [hdrs.get('set-cookie')] : []));
  const csrfCookies = getCookies(csrf.headers);
  const badLoginCookies = getCookies(badLogin.headers);
  checks.push({
    id: 'no_cookie_on_rejected_login',
    status: badLogin.status >= 400 && badLogin.status < 500 && csrfCookies.length === 0 && badLoginCookies.length === 0 ? 'PASS' : 'FAIL',
    detail: `bad_login_status=${badLogin.status}, csrf_cookie_present=${csrfCookies.length > 0}, bad_login_cookie_present=${badLoginCookies.length > 0}`,
  });
} catch (err) {
  checks.push({ id: 'http_security_error', status: 'FAIL', detail: String(err) });
}

const hasFail = checks.some((c) => c.status === 'FAIL');
console.log(JSON.stringify({ suite: 'http_security', target_url: origin, status: hasFail ? 'FAIL' : 'PASS', checks }, null, 2));
process.exit(hasFail ? 1 : 0);