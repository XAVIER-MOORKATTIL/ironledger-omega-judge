#!/usr/bin/env python3
"""IronLedger Omega Standalone Adversarial Judge Orchestrator.

Zero fake passes. Every gate runs the real script and reports PASS, FAIL, or SKIP.
Always exits 1 on any FAIL; also exits 1 on any SKIP when --strict is set.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from config import parse_args

JUDGE_DIR = Path(__file__).resolve().parent


def exec_py_gate(
    gate_id: str, trap: str, script: str, extra_args: list[str], timeout: int = 90
) -> list[dict[str, Any]]:
    path = JUDGE_DIR / script
    if not path.is_file():
        return [{
            "id": gate_id,
            "trap": trap,
            "status": "SKIP",
            "duration_ms": 0,
            "detail": f"Missing script {script}",
        }]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, str(path), *extra_args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return [{
            "id": gate_id,
            "trap": trap,
            "status": "FAIL",
            "duration_ms": round((time.perf_counter() - t0) * 1000),
            "detail": f"Timed out after {timeout}s",
        }]
    ms = round((time.perf_counter() - t0) * 1000)
    raw = proc.stdout.strip()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return [{
            "id": gate_id,
            "trap": trap,
            "status": "FAIL",
            "duration_ms": ms,
            "detail": f"Non-JSON output (rc={proc.returncode}): {(raw or proc.stderr)[:300]}",
        }]

    gates: list[dict[str, Any]] = []
    if "checks" in data and isinstance(data["checks"], list):
        for c in data["checks"]:
            gates.append({
                "id": f"{gate_id}:{c.get('id', 'check')}",
                "trap": trap,
                "status": c.get("status", "FAIL"),
                "duration_ms": ms,
                "detail": str(c.get("detail", "")),
            })
        # Also carry WARN/FAIL findings counts if present (static_audit)
        if "findings" in data and isinstance(data["findings"], list):
            fails = [f for f in data["findings"] if f.get("severity") == "FAIL"]
            warns = [f for f in data["findings"] if f.get("severity") == "WARN"]
            if fails:
                gates.append({
                    "id": f"{gate_id}:findings",
                    "trap": trap,
                    "status": "FAIL",
                    "duration_ms": 0,
                    "detail": "; ".join(f"{f.get('rule')}@{f.get('file')}:{f.get('line')}" for f in fails[:5]),
                })
            elif warns:
                gates.append({
                    "id": f"{gate_id}:warnings",
                    "trap": trap,
                    "status": "PASS",
                    "duration_ms": 0,
                    "detail": f"WARN({len(warns)}): " + "; ".join(str(w.get("rule")) for w in warns),
                })
    else:
        st = data.get("status", "FAIL")
        detail = f"measures_parsed={data.get('measures_parsed')}, fails={sum(1 for f in data.get('findings', []) if f.get('severity') == 'FAIL')}, warns={sum(1 for f in data.get('findings', []) if f.get('severity') == 'WARN')}"
        gates.append({
            "id": gate_id,
            "trap": trap,
            "status": "PASS" if st == "PASS" and proc.returncode == 0 else "FAIL",
            "duration_ms": ms,
            "detail": detail,
        })
        for w in [f for f in data.get("findings", []) if f.get("severity") == "WARN"]:
            gates.append({
                "id": f"{gate_id}:warn:{w.get('rule')}",
                "trap": trap,
                "status": "PASS",
                "duration_ms": 0,
                "detail": f"WARN: {w.get('detail')}",
            })
    return gates


def main() -> int:
    args = parse_args()
    repo = str(Path(args.target_repo).resolve())
    seed = str(args.seed)
    mode = args.mode
    gates: list[dict[str, Any]] = []

    if mode in ("static", "all"):
        gates.extend(exec_py_gate("static_audit", "static", "static_audit.py", ["--target-repo", repo]))
    if mode in ("tmdl", "all"):
        gates.extend(exec_py_gate("tmdl_judge", "trap7", "tmdl_judge.py", ["--target-repo", repo]))
    if mode in ("excel", "all"):
        gates.extend(exec_py_gate("trap1_excel", "trap1", "trap1_excel.py", ["--target-repo", repo, "--seed", seed]))
    if mode in ("worker", "all"):
        gates.extend(exec_py_gate("trap3_dsl_pdf", "trap3", "trap3_dsl_pdf.py", ["--target-repo", repo, "--seed", seed]))
    if mode in ("dsa-stats", "all"):
        gates.extend(exec_py_gate("trap5_dsa", "trap5", "trap5_dsa.py", ["--target-repo", repo, "--seed", seed]))
        gates.extend(exec_py_gate("trap6_stats", "trap6", "trap6_stats.py", ["--target-repo", repo, "--seed", seed]))

    if mode == "all":
        if args.target_url:
            gates.append({
                "id": "live_node_suites",
                "trap": "trap4_trap8",
                "status": "SKIP",
                "duration_ms": 0,
                "detail": "Run npm run judge:http / judge:api / judge:webhooks / judge:browser (Sub-batch J3)",
            })
        else:
            gates.append({
                "id": "live_target_url",
                "trap": "trap4_trap8",
                "status": "SKIP",
                "duration_ms": 0,
                "detail": "No --target-url supplied",
            })

    summary = {
        "pass": sum(1 for g in gates if g["status"] == "PASS"),
        "fail": sum(1 for g in gates if g["status"] == "FAIL"),
        "skip": sum(1 for g in gates if g["status"] == "SKIP"),
    }
    report = {
        "seed": args.seed,
        "target_repo": repo,
        "target_url": args.target_url,
        "mode": mode,
        "strict": bool(args.strict),
        "summary": summary,
        "gates": gates,
    }
    out_path = Path(args.report_out)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(f"Seed={args.seed} Mode={mode} | PASS={summary['pass']} FAIL={summary['fail']} SKIP={summary['skip']}")
    for g in gates:
        print(f"  [{g['status']:4s}] {g['id']} :: {g['detail']}")
    print(f"Report written to {out_path}")

    if summary["fail"] > 0:
        return 1
    if args.strict and summary["skip"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())