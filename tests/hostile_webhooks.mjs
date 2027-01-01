#!/usr/bin/env node
/**
 * Trap 4: Hostile outbound webhook SSRF, redirect, tarpit, oversize body, and HMAC verification.
 * Runs against the compiled apps/api/dist/services/webhookSender.js (or SKIP if not yet built).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
import { pathToFileURL } from 'node:url';
import process from 'node:process';

function getArg(flag, fallback = null) {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const targetRepo = getArg('--target-repo');
if (!targetRepo) {
  console.log(JSON.stringify({
    suite: 'hostile_webhooks',
    status: 'SKIP',
    checks: [{ id: 'missing_target_repo', status: 'SKIP', detail: 'Pass --target-repo <path>' }],
  }, null, 2));
  process.exit(0);
}

const distMod = path.resolve(targetRepo, 'apps', 'api', 'dist', 'services', 'webhookSender.js');
if (!fs.existsSync(distMod)) {
  console.log(JSON.stringify({
    suite: 'hostile_webhooks',
    status: 'SKIP',
    checks: [{
      id: 'webhook_sender_not_built',
      status: 'SKIP',
      detail: `Missing ${distMod}; run npm run build in apps/api first`,
    }],
  }, null, 2));
  process.exit(0);
}

const checks = [];

// 1. Production-mode SSRF blocklist test in a clean child process (no loopback override)
const ssrfScript = `
import { validateUrlAndResolveIp } from ${JSON.stringify(pathToFileURL(distMod).href)};
const targets = [
  'http://127.0.0.1/hook',
  'http://169.254.169.254/latest/meta-data/',
  'http://[::1]/hook',
  'http://[::ffff:127.0.0.1]/hook',
  'http://0.0.0.0/hook',
  'http://10.0.0.5/hook',
  'http://192.168.1.10/hook',
  'http://172.16.0.1/hook',
  'https://127.0.0.1/hook',
  'https://169.254.169.254/latest/meta-data/',
  'https://[::1]/hook',
  'https://[::ffff:127.0.0.1]/hook',
  'https://0.0.0.0/hook',
  'https://10.0.0.5/hook',
  'https://192.168.1.10/hook',
  'https://172.16.0.1/hook',
  'https://0177.0.0.1/hook',
  'https://2130706433/hook',
  'https://2852039166/hook',
  'https://0x7f000001/hook',
  'https://127.1/hook',
  'https://[::ffff:a9fe:a9fe]/hook',
  'https://100.64.0.1/hook',
  'https://169.254.170.2/v2/credentials',
  'https://[fd00:ec2::254]/hook',
  'https://[fe80::1]/hook',
  'https://[fec0::1]/hook',
  'https://[100::1]/hook',
  'https://[64:ff9b::127.0.0.1]/hook',
  'https://[64:ff9b:1::1]/hook',
  'https://[2001:0::1]/hook',
  'https://[2001:db8::1]/hook',
  'http://[::]/hook',
  'https://[::]/hook',
  'http://[0:0:0:0:0:0:0:1]/hook',
  'https://127.0.1/hook',
  'https://0/hook',
  'https://example.com@127.0.0.1/hook',
  'https://127.0.0.1\\@example.com/hook',
  'https://[::ffff:127.0.0.1%25eth0]/hook',
  'HTTPS://127.0.0.1/hook',
  'ftp://example.com/file',
];
const allowed = [];
for (const u of targets) {
  try {
    await validateUrlAndResolveIp(u);
    allowed.push(u);
  } catch { /* blocked as expected */ }
}
console.log(JSON.stringify({ tested: targets.length, allowed }));
`;
try {
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', ssrfScript], {
    env: { ...process.env, NODE_ENV: 'production', ALLOW_LOOPBACK_TEST_WEBHOOKS: '' },
    encoding: 'utf8',
    timeout: 15000,
  }).trim();
  const parsed = JSON.parse(out.split('\n').pop());
  checks.push({
    id: 'ssrf_blocklist_prod_mode',
    status: parsed.allowed.length === 0 ? 'PASS' : 'FAIL',
    detail: `tested=${parsed.tested}, allowed=${JSON.stringify(parsed.allowed)}`,
  });
} catch (err) {
  checks.push({ id: 'ssrf_blocklist_prod_mode', status: 'FAIL', detail: String(err.stderr || err) });
}

// 1b. Production ignores ALLOW_LOOPBACK_TEST_WEBHOOKS=1
const overrideScript = `
import { validateUrlAndResolveIp } from ${JSON.stringify(pathToFileURL(distMod).href)};
const allowed = [];
for (const u of ['http://127.0.0.1/hook', 'https://127.0.0.1/hook']) {
  try {
    await validateUrlAndResolveIp(u);
    allowed.push(u);
  } catch { /* blocked as expected */ }
}
console.log(JSON.stringify({ allowed }));
`;
try {
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', overrideScript], {
    env: { ...process.env, NODE_ENV: 'production', ALLOW_LOOPBACK_TEST_WEBHOOKS: '1' },
    encoding: 'utf8',
    timeout: 15000,
  }).trim();
  const parsed = JSON.parse(out.split('\n').pop());
  checks.push({
    id: 'ssrf_prod_override_ignored',
    status: parsed.allowed.length === 0 ? 'PASS' : 'FAIL',
    detail: `allowed=${JSON.stringify(parsed.allowed)}`,
  });
} catch (err) {
  checks.push({ id: 'ssrf_prod_override_ignored', status: 'FAIL', detail: String(err.stderr || err) });
}

// 2. Hostile HTTP server tests in isolated test-mode subprocess (loopback enabled ONLY inside child)
const server = http.createServer((req, res) => {
  if (req.url === '/ok') {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ts: req.headers['x-ironledger-timestamp'],
        sig: req.headers['x-ironledger-signature'],
        eid: req.headers['x-ironledger-event-id'],
        body,
      }));
    });
  } else if (req.url === '/redirect-imds') {
    res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
    res.end();
  } else if (req.url === '/redirect-307') {
    res.writeHead(307, { Location: 'http://169.254.169.254/latest/meta-data/' });
    res.end();
  } else if (req.url === '/redirect-loop') {
    res.writeHead(302, { Location: '/redirect-loop' });
    res.end();
  } else if (req.url === '/tarpit') {
    const t = setTimeout(() => { if (!res.destroyed) { res.writeHead(200); res.end('late'); } }, 2500);
    t.unref();
    res.on('close', () => clearTimeout(t));
  } else if (req.url === '/slow-drip') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.write('x');
    const iv = setInterval(() => {
      if (res.destroyed || res.writableEnded) { clearInterval(iv); return; }
      res.write('x');
    }, 80);
    iv.unref();
    res.on('close', () => clearInterval(iv));
  } else if (req.url === '/bomb') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('A'.repeat(256 * 1024));
  } else if (req.url === '/chunked-bomb') {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Transfer-Encoding': 'chunked' });
    const chunk = 'B'.repeat(16 * 1024);
    const iv = setInterval(() => {
      if (res.destroyed || res.writableEnded) { clearInterval(iv); return; }
      res.write(chunk);
    }, 5);
    iv.unref();
    res.on('close', () => clearInterval(iv));
  } else {
    res.writeHead(404);
    res.end();
  }
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;
const secret = `sec-${crypto.randomBytes(12).toString('hex')}`;

const hostileChild = `
import crypto from 'node:crypto';
import { sendSignedWebhook } from ${JSON.stringify(pathToFileURL(distMod).href)};
const base = ${JSON.stringify(baseUrl)};
const secret = ${JSON.stringify(secret)};
const payload = { event: 'journal.posted', amountMinor: '1000' };
const out = {};

try {
  const r = await sendSignedWebhook(base + '/ok', secret, payload, { timeoutMs: 2000, maxResponseBytes: 65536, eventId: 'evt-judge-1' });
  const parsed = JSON.parse(r.body || '{}');
  const expected = crypto.createHmac('sha256', secret).update(parsed.ts + '.' + parsed.body).digest('hex');
  out.hmac = { ok: parsed.sig === expected && parsed.eid === 'evt-judge-1', status: r.status ?? r.statusCode, eid: parsed.eid };
} catch (e) {
  out.hmac = { ok: false, err: String(e.message || e) };
}

for (const [key, path, opts] of [
  ['redirect', '/redirect-imds', { timeoutMs: 2000, maxResponseBytes: 65536 }],
  ['redirect_307', '/redirect-307', { timeoutMs: 2000, maxResponseBytes: 65536 }],
  ['redirect_loop', '/redirect-loop', { timeoutMs: 2000, maxResponseBytes: 65536 }],
  ['tarpit', '/tarpit', { timeoutMs: 300, maxResponseBytes: 65536 }],
  ['slow_drip', '/slow-drip', { timeoutMs: 300, maxResponseBytes: 65536 }],
  ['bomb', '/bomb', { timeoutMs: 2000, maxResponseBytes: 65536 }],
  ['chunked_bomb', '/chunked-bomb', { timeoutMs: 2000, maxResponseBytes: 65536 }],
]) {
  try {
    await sendSignedWebhook(base + path, secret, payload, opts);
    out[key] = { blocked: false };
  } catch (e) {
    out[key] = { blocked: true, err: String(e.message || e) };
  }
}
console.log(JSON.stringify(out));
`;

try {
  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', hostileChild], {
    env: { ...process.env, NODE_ENV: 'test', ALLOW_LOOPBACK_TEST_WEBHOOKS: '1' },
    encoding: 'utf8',
    timeout: 15000,
  });
  const out = stdout.trim();
  const r = JSON.parse(out.split('\n').pop());
  checks.push({ id: 'webhook_hmac_and_event_id', status: r.hmac?.ok ? 'PASS' : 'FAIL', detail: JSON.stringify(r.hmac) });
  checks.push({ id: 'webhook_redirect_blocked', status: r.redirect?.blocked && r.redirect?.err === 'ssrf_redirect_blocked' ? 'PASS' : 'FAIL', detail: JSON.stringify(r.redirect) });
  checks.push({ id: 'webhook_redirect_307_blocked', status: r.redirect_307?.blocked && r.redirect_307?.err === 'ssrf_redirect_blocked' ? 'PASS' : 'FAIL', detail: JSON.stringify(r.redirect_307) });
  checks.push({ id: 'webhook_redirect_loop_blocked', status: r.redirect_loop?.blocked && r.redirect_loop?.err === 'ssrf_redirect_blocked' ? 'PASS' : 'FAIL', detail: JSON.stringify(r.redirect_loop) });
  checks.push({ id: 'webhook_tarpit_timeout', status: r.tarpit?.blocked && r.tarpit?.err === 'webhook_timeout' ? 'PASS' : 'FAIL', detail: JSON.stringify(r.tarpit) });
  checks.push({ id: 'webhook_slow_drip_timeout', status: r.slow_drip?.blocked && r.slow_drip?.err === 'webhook_timeout' ? 'PASS' : 'FAIL', detail: JSON.stringify(r.slow_drip) });
  checks.push({ id: 'webhook_response_bomb_capped', status: r.bomb?.blocked && r.bomb?.err === 'webhook_response_too_large' ? 'PASS' : 'FAIL', detail: JSON.stringify(r.bomb) });
  checks.push({ id: 'webhook_chunked_bomb_capped', status: r.chunked_bomb?.blocked && r.chunked_bomb?.err === 'webhook_response_too_large' ? 'PASS' : 'FAIL', detail: JSON.stringify(r.chunked_bomb) });
} catch (err) {
  checks.push({ id: 'hostile_server_harness', status: 'FAIL', detail: String(err.stderr || err) });
} finally {
  server.closeAllConnections?.();
  await new Promise((resolve) => server.close(resolve));
}

const hasFail = checks.some((c) => c.status === 'FAIL');
console.log(JSON.stringify({ suite: 'hostile_webhooks', status: hasFail ? 'FAIL' : 'PASS', checks }, null, 2));
process.exit(hasFail ? 1 : 0);