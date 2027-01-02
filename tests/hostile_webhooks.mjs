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

// --- Extra Trap 8 probes: DNS rebinding/pinning, bad-TLS cert rejection, gzip-bomb non-inflation ---
{
  const httpsMod = await import('node:https');
  const zlibMod = await import('node:zlib');
  const osMod = await import('node:os');
  const distModUrl = pathToFileURL(distMod).href;

  // 1. DNS rebinding & single-lookup IP pinning (mocked transport, zero real network traffic)
  const rebindCode = [
    'import dns from "node:dns/promises";',
    'import https from "node:https";',
    'import { EventEmitter } from "node:events";',
    'const origLookup = dns.lookup;',
    'let calls = 0;',
    'let captured = null;',
    'dns.lookup = async (host) => {',
    '  calls += 1;',
    '  if (host === "dual.example.test") {',
    '    return [{ address: "93.184.216.34", family: 4 }, { address: "127.0.0.1", family: 4 }];',
    '  }',
    '  if (host === "rebind.example.test") {',
    '    return calls === 1',
    '      ? [{ address: "93.184.216.34", family: 4 }]',
    '      : [{ address: "127.0.0.1", family: 4 }];',
    '  }',
    '  return origLookup(host, { all: true, verbatim: true });',
    '};',
    'https.request = (opts, cb) => {',
    '  captured = {',
    '    hostname: opts.hostname,',
    '    servername: opts.servername,',
    '    rejectUnauthorized: opts.rejectUnauthorized,',
    '    hostHeader: opts.headers?.Host,',
    '  };',
    '  const req = new EventEmitter();',
    '  req.write = () => {};',
    '  req.end = () => {',
    '    const res = new EventEmitter();',
    '    res.statusCode = 200;',
    '    queueMicrotask(() => { cb(res); res.emit("data", Buffer.from("ok")); res.emit("end"); });',
    '  };',
    '  req.destroy = (err) => { if (err) queueMicrotask(() => req.emit("error", err)); };',
    '  return req;',
    '};',
    'const { sendSignedWebhook } = await import(process.env.DIST_MOD_URL);',
    'let dualErr = null;',
    'try { await sendSignedWebhook("https://dual.example.test/hook", "sec", { ok: 1 }); } catch (e) { dualErr = e.message; }',
    'calls = 0; captured = null;',
    'const pinnedRes = await sendSignedWebhook("https://rebind.example.test/hook", "sec", { ok: 1 });',
    'const callsDuringSend = calls;',
    'const secondLookup = await dns.lookup("rebind.example.test");',
    'console.log(JSON.stringify({ dualErr, callsDuringSend, captured, pinnedStatus: pinnedRes.status, secondIp: secondLookup[0]?.address }));',
  ].join('\n');

  try {
    const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', rebindCode], {
      env: { ...process.env, NODE_ENV: 'production', ALLOW_LOOPBACK_TEST_WEBHOOKS: '0', DIST_MOD_URL: distModUrl },
      encoding: 'utf8',
      timeout: 10000,
    });
    const r = JSON.parse(stdout.trim().split('\n').pop());
    const ok = r.dualErr === 'ssrf_blocked_ip'
      && r.callsDuringSend === 1
      && r.captured?.hostname === '93.184.216.34'
      && r.captured?.servername === 'rebind.example.test'
      && r.captured?.rejectUnauthorized === true
      && r.pinnedStatus === 200
      && r.secondIp === '127.0.0.1';
    checks.push({ id: 'webhook_dns_rebinding_pinned', status: ok ? 'PASS' : 'FAIL', detail: JSON.stringify(r) });
  } catch (err) {
    checks.push({ id: 'webhook_dns_rebinding_pinned', status: 'FAIL', detail: String(err.stderr || err) });
  }

  // 2. Self-signed / bad TLS certificate rejection (rejectUnauthorized stays enforced even in test mode)
  const tmpDir = fs.mkdtempSync(path.join(osMod.tmpdir(), 'il-tls-'));
  let tlsServer = null;
  try {
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    const winOssl = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
    const opensslBin = process.platform === 'win32' && fs.existsSync(winOssl) ? winOssl : 'openssl';
    execFileSync(opensslBin, [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', certPath, '-days', '1',
      '-subj', '/CN=127.0.0.1',
      '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
    ], { stdio: 'ignore' });
    tlsServer = httpsMod.createServer(
      { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) },
      (_req, res) => { res.writeHead(200); res.end('tls-bypass'); },
    );
    await new Promise((resolve) => tlsServer.listen(0, '127.0.0.1', resolve));
    const { port: tlsPort } = tlsServer.address();
    const tlsCode = [
      'const { sendSignedWebhook } = await import(process.env.DIST_MOD_URL);',
      'try {',
      '  const res = await sendSignedWebhook(process.env.TLS_URL, "sec", { ok: 1 }, { timeoutMs: 4000 });',
      '  console.log(JSON.stringify({ blocked: false, status: res.status, body: res.body }));',
      '} catch (e) {',
      '  console.log(JSON.stringify({ blocked: true, code: e.code || null, message: e.message || String(e) }));',
      '}',
    ].join('\n');
    const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', tlsCode], {
      env: { ...process.env, NODE_ENV: 'test', ALLOW_LOOPBACK_TEST_WEBHOOKS: '1', DIST_MOD_URL: distModUrl, TLS_URL: `https://127.0.0.1:${tlsPort}/hook` },
      encoding: 'utf8',
      timeout: 10000,
    });
    const r = JSON.parse(stdout.trim().split('\n').pop());
    const ok = r.blocked === true && /SELF_SIGNED|UNABLE_TO_VERIFY|CERT|self[- ]signed|unable to verify/i.test(`${r.code || ''} ${r.message || ''}`);
    checks.push({ id: 'webhook_bad_tls_rejected', status: ok ? 'PASS' : 'FAIL', detail: JSON.stringify(r) });
  } catch (err) {
    checks.push({ id: 'webhook_bad_tls_rejected', status: 'FAIL', detail: String(err.stderr || err) });
  } finally {
    tlsServer?.closeAllConnections?.();
    if (tlsServer) await new Promise((resolve) => tlsServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3. Gzip bomb non-inflation + Accept-Encoding: identity verification
  const gzPayload = zlibMod.gzipSync(Buffer.alloc(5 * 1024 * 1024, 0x41));
  let seenAcceptEncoding = null;
  const gzServer = http.createServer((req, res) => {
    seenAcceptEncoding = req.headers['accept-encoding'] ?? null;
    req.resume();
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip', 'Content-Length': gzPayload.length });
      res.end(gzPayload);
    });
  });
  try {
    await new Promise((resolve) => gzServer.listen(0, '127.0.0.1', resolve));
    const { port: gzPort } = gzServer.address();
    const gzCode = [
      'const { sendSignedWebhook } = await import(process.env.DIST_MOD_URL);',
      'const res = await sendSignedWebhook(process.env.GZ_URL, "sec", { ok: 1 }, { timeoutMs: 4000 });',
      'console.log(JSON.stringify({ status: res.status, bodyLen: res.body.length, inflated: res.body.includes("AAAAAAAA") }));',
    ].join('\n');
    const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', gzCode], {
      env: { ...process.env, NODE_ENV: 'test', ALLOW_LOOPBACK_TEST_WEBHOOKS: '1', DIST_MOD_URL: distModUrl, GZ_URL: `http://127.0.0.1:${gzPort}/gzip-bomb` },
      encoding: 'utf8',
      timeout: 10000,
    });
    const r = JSON.parse(stdout.trim().split('\n').pop());
    const ok = r.status === 200 && seenAcceptEncoding === 'identity' && r.inflated === false && r.bodyLen <= 65536;
    checks.push({ id: 'webhook_gzip_bomb_not_inflated', status: ok ? 'PASS' : 'FAIL', detail: JSON.stringify({ ...r, seenAcceptEncoding, gzBytes: gzPayload.length }) });
  } catch (err) {
    checks.push({ id: 'webhook_gzip_bomb_not_inflated', status: 'FAIL', detail: String(err.stderr || err) });
  } finally {
    gzServer.closeAllConnections?.();
    await new Promise((resolve) => gzServer.close(resolve));
  }
}

const hasFail = checks.some((c) => c.status === 'FAIL');
console.log(JSON.stringify({ suite: 'hostile_webhooks', status: hasFail ? 'FAIL' : 'PASS', checks }, null, 2));
process.exit(hasFail ? 1 : 0);