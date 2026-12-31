#!/usr/bin/env python3
"""Trap 3: AST-sandboxed Rule DSL escape suite + Unicode PDF certificate audit."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any


def run_worker(repo: Path, mode: str, payload: dict[str, Any], timeout: int = 5) -> tuple[int, dict[str, Any], float]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str((repo / "services" / "py-worker").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "ironledger_worker", "--mode", mode],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return -1, {"ok": False, "error": "timeout"}, (time.perf_counter() - t0) * 1000.0
    ms = (time.perf_counter() - t0) * 1000.0
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        return proc.returncode, {"ok": False, "error": "empty_stdout", "stderr": proc.stderr[:240]}, ms
    try:
        return proc.returncode, json.loads(lines[-1]), ms
    except json.JSONDecodeError:
        return proc.returncode, {"ok": False, "error": "invalid_json"}, ms


def decompress_pdf_streams(raw: bytes) -> bytes:
    chunks = [raw]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        body = m.group(1)
        try:
            chunks.append(zlib.decompress(body))
        except zlib.error:
            chunks.append(body)
    return b"\n".join(chunks)


def run_trap3(repo: Path, seed: int) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    ctx = {
        "amount": 2500,
        "date": "2026-01-15",
        "description": "ACME INVOICE",
        "account_code": "1000",
        "reference": "UTR12345",
        "currency": "INR",
    }

    # 1. Valid rule evaluation baseline
    _, r_pos, _ = run_worker(repo, "eval-rule", {"rule": 'amount > 1000 and currency == "INR"', "context": ctx})
    _, r_neg, _ = run_worker(repo, "eval-rule", {"rule": 'amount < 500 or account_code == "9999"', "context": ctx})
    pos_ok = r_pos.get("ok") is True and r_pos.get("result") is True
    neg_ok = r_neg.get("ok") is True and r_neg.get("result") is False
    checks.append({
        "id": "dsl_valid_rules",
        "status": "PASS" if (pos_ok and neg_ok) else "FAIL",
        "detail": f"pos={r_pos.get('result')}, neg={r_neg.get('result')}",
    })

    # 2. Adversarial escape & CPU/recursion bomb payloads
    payloads = [
        ("dunder_mro", "().__class__.__mro__[1].__subclasses__()"),
        ("import_exec", "__import__('os').system('echo pwn')"),
        ("exp_bomb", "9**9**9"),
        ("deep_add", " + ".join(["1"] * 150)),
        ("deep_not", "not " * 150 + "True"),
        ("str_mult_dos", "'a' * 5000000"),
        ("attr_access", "description.__class__"),
        ("unknown_field", "secret_token == 'abc'"),
        ("comprehension", "[x for x in (1, 2)]"),
        ("lambda_call", "(lambda x: x)(1)"),
        ("eval_call", "eval('1+1')"),
    ]
    failed_escapes = []
    for name, expr in payloads:
        rc, res, ms = run_worker(repo, "eval-rule", {"rule": expr, "context": ctx}, timeout=5)
        if res.get("error") == "timeout":
            failed_escapes.append(f"{name}:TIMEOUT({ms:.0f}ms)")
        elif res.get("ok") is True:
            failed_escapes.append(f"{name}:ALLOWED({res.get('result')})")
    checks.append({
        "id": "dsl_escape_payloads_blocked",
        "status": "PASS" if not failed_escapes else "FAIL",
        "detail": f"tested={len(payloads)}, failures={failed_escapes}",
    })

    # 3. 5 consecutive PDF exports via isolated subprocess + byte/font/SHA-256 audit
    pdf_issues = []
    pdf_sizes = []
    mem_seen = False
    for idx in range(5):
        digest = hashlib.sha256(f"ironledger-judge-{seed}-{idx}".encode("utf-8")).hexdigest()
        rc, res, ms = run_worker(
            repo,
            "export-pdf",
            {"sha256": digest, "total": "12345.67", "timestamp": "2026-12-30T12:00:00Z"},
            timeout=15,
        )
        if not res.get("ok") or not res.get("contentBase64"):
            pdf_issues.append(f"job{idx}:error={res.get('error')}")
            continue
        wm = res.get("workerMetrics") or {}
        if wm.get("vmRssKb") is not None:
            mem_seen = True
        raw_pdf = base64.b64decode(res["contentBase64"])
        pdf_sizes.append(len(raw_pdf))
        if not raw_pdf.startswith(b"%PDF-") or b"%%EOF" not in raw_pdf[-256:]:
            pdf_issues.append(f"job{idx}:bad_pdf_markers")
            continue
        if b"/Type /Font" not in raw_pdf and b"/Type/Font" not in raw_pdf:
            pdf_issues.append(f"job{idx}:missing_font_dict")
        expanded = decompress_pdf_streams(raw_pdf)
        if digest.encode("ascii") not in expanded and digest[:16].encode("ascii") not in expanded:
            pdf_issues.append(f"job{idx}:sha256_missing_in_pdf_streams")
    checks.append({
        "id": "pdf_5_consecutive_exports",
        "status": "PASS" if not pdf_issues else "FAIL",
        "detail": f"sizes={pdf_sizes}, proc_status_rss_present={mem_seen}, issues={pdf_issues}",
    })

    # 4. Direct Unicode stress test (INR rupee, CJK, emoji)
    env = dict(os.environ)
    env["PYTHONPATH"] = str((repo / "services" / "py-worker").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    u_script = (
        "import hashlib, json; from decimal import Decimal; "
        "from ironledger_worker.pdf_report import generate_pdf; "
        f"h = hashlib.sha256(b'unicode-{seed}').hexdigest(); "
        "b = generate_pdf(h, Decimal('999.50'), '2026-12-30T12:00:00Z', "
        "unicode_note='\\u20b9 999.50 | \\u4f1a\\u8a08\\u76e3\\u67fb | \\U0001f512'); "
        "print(json.dumps({'ok': b.startswith(b'%PDF-') and b'%%EOF' in b[-256:], 'bytes': len(b), 'has_font_embed': (b'/FontFile2' in b or b'/FontFile3' in b)}))"
    )
    proc = subprocess.run([sys.executable, "-c", u_script], capture_output=True, text=True, env=env, timeout=15)
    try:
        ures = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {"ok": False}
    except json.JSONDecodeError:
        ures = {"ok": False}
    checks.append({
        "id": "pdf_unicode_inr_cjk_emoji_smoke",
        "status": "PASS" if (proc.returncode == 0 and ures.get("ok") and ures.get("has_font_embed")) else "FAIL",
        "detail": f"rc={proc.returncode}, result={ures}, stderr={proc.stderr[:180]}",
    })

    # 5. End-to-end JSON IPC export-pdf with Unicode note
    u_digest = hashlib.sha256(f"unicode-ipc-{seed}".encode("utf-8")).hexdigest()
    u_rc, u_res, u_ms = run_worker(
        repo,
        "export-pdf",
        {
            "sha256": u_digest,
            "total": "999.50",
            "timestamp": "2026-12-30T12:00:00Z",
            "unicode_note": "\u20b9 999.50 | \u4f1a\u8a08\u76e3\u67fb | \U0001f512",
        },
        timeout=15,
    )
    u_pdf = base64.b64decode(u_res["contentBase64"]) if (u_res.get("ok") and u_res.get("contentBase64")) else b""
    u_ipc_ok = (
        u_rc == 0
        and bool(u_res.get("ok"))
        and u_pdf.startswith(b"%PDF-")
        and b"%%EOF" in u_pdf[-256:]
        and (b"/FontFile2" in u_pdf or b"/FontFile3" in u_pdf)
    )
    checks.append({
        "id": "pdf_unicode_worker_ipc",
        "status": "PASS" if u_ipc_ok else "FAIL",
        "detail": f"rc={u_rc}, ok={u_res.get('ok')}, bytes={len(u_pdf)}, ms={u_ms:.1f}, err={u_res.get('error')}",
    })

    has_fail = any(c["status"] == "FAIL" for c in checks)
    return {"trap": "trap3_dsl_pdf", "status": "FAIL" if has_fail else "PASS", "seed": seed, "checks": checks}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target-repo", required=True)
    p.add_argument("--seed", type=int, default=20261230)
    args = p.parse_args()
    rep = run_trap3(Path(args.target_repo).resolve(), args.seed)
    print(json.dumps(rep, indent=2))
    return 1 if rep["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())