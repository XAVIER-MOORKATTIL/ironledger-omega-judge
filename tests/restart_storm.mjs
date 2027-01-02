#!/usr/bin/env node
/**
 * Trap 8: Live mid-storm Render restart sabotage probe.
 * Emits honest SKIP when TARGET_URL, RENDER_API_KEY, or RENDER_SERVICE_ID is unset.
 */
import process from 'node:process';

const targetUrl = (process.env.TARGET_URL || '').replace(/\/+$/, '');
const renderApiKey = process.env.RENDER_API_KEY || '';
const renderServiceId = process.env.RENDER_SERVICE_ID || '';

if (!targetUrl || !renderApiKey || !renderServiceId) {
  console.log(JSON.stringify({
    suite: 'restart_storm',
    status: 'SKIP',
    checks: [{
      id: 'render_mid_storm_restart',
      status: 'SKIP',
      detail: 'Set TARGET_URL, RENDER_API_KEY, and RENDER_SERVICE_ID to run live Render restart sabotage',
    }],
  }, null, 2));
  process.exit(0);
}

async function probe(urlPath, timeoutMs = 4000) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  const t0 = Date.now();
  try {
    const res = await fetch(`${targetUrl}${urlPath}`, { signal: ac.signal });
    const text = await res.text();
    return { ok: res.ok, status: res.status, ms: Date.now() - t0, body: text.slice(0, 300) };
  } catch (err) {
    return { ok: false, status: 0, ms: Date.now() - t0, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  const checks = [];
  const preReady = await probe('/readyz', 8000);
  if (!preReady.ok) {
    checks.push({ id: 'pre_restart_readyz', status: 'FAIL', detail: JSON.stringify(preReady) });
    console.log(JSON.stringify({ suite: 'restart_storm', status: 'FAIL', checks }, null, 2));
    process.exit(1);
  }
  checks.push({ id: 'pre_restart_readyz', status: 'PASS', detail: `status=${preReady.status}, ms=${preReady.ms}` });

  let polling = true;
  const samples = [];
  const stormLoop = (async () => {
    while (polling) {
      samples.push(await probe('/healthz', 3000));
      await new Promise((r) => setTimeout(r, 500));
    }
  })();

  const restartUrl = `https://api.render.com/v1/services/${encodeURIComponent(renderServiceId)}/restart`;
  const restartRes = await fetch(restartUrl, {
    method: 'POST',
    headers: { Authorization: `Bearer ${renderApiKey}`, Accept: 'application/json' },
  });
  const restartBody = (await restartRes.text()).slice(0, 300);

  if (restartRes.status !== 200) {
    polling = false;
    await stormLoop;
    checks.push({
      id: 'render_restart_api',
      status: 'FAIL',
      detail: `status=${restartRes.status}, body=${restartBody}`,
    });
    console.log(JSON.stringify({ suite: 'restart_storm', status: 'FAIL', checks }, null, 2));
    process.exit(1);
  }
  checks.push({ id: 'render_restart_api', status: 'PASS', detail: `status=200` });

  // Wait up to 120s for clean /readyz recovery after restart begins
  await new Promise((r) => setTimeout(r, 3000));
  let recovered = null;
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    const r = await probe('/readyz', 5000);
    if (r.ok) {
      recovered = r;
      break;
    }
    await new Promise((res) => setTimeout(res, 2000));
  }

  polling = false;
  await stormLoop;

  const unexpectedErrors = samples.filter((s) => s.status >= 400 && s.status !== 502 && s.status !== 503 && s.status !== 504);
  checks.push({
    id: 'post_restart_readyz_recovery',
    status: recovered ? 'PASS' : 'FAIL',
    detail: recovered ? `recovered_status=${recovered.status}, ms=${recovered.ms}, storm_samples=${samples.length}` : 'timed out waiting for /readyz 200 after 120s',
  });
  checks.push({
    id: 'storm_no_unexpected_4xx_500',
    status: unexpectedErrors.length === 0 ? 'PASS' : 'FAIL',
    detail: `samples=${samples.length}, unexpected=${JSON.stringify(unexpectedErrors.slice(0, 5))}`,
  });

  const failed = checks.some((c) => c.status === 'FAIL');
  console.log(JSON.stringify({ suite: 'restart_storm', status: failed ? 'FAIL' : 'PASS', checks }, null, 2));
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.log(JSON.stringify({
    suite: 'restart_storm',
    status: 'FAIL',
    checks: [{ id: 'restart_storm_crash', status: 'FAIL', detail: String(err) }],
  }, null, 2));
  process.exit(1);
});