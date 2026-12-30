#!/usr/bin/env python3
"""Trap 6: Statistical Data Analysis traps (Simpson, MAD/IQR, Benford, leakage, waterfall)."""
from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

STATS_SCRIPT = r"""
import json, random
from decimal import Decimal
from ironledger_worker.analytics.simpson import analyze_simpsons_paradox
from ironledger_worker.analytics.robust_outliers import robust_outlier_detection
from ironledger_worker.analytics.settlement_lag import predict_settlement_lag
from ironledger_worker.analytics.waterfall import calculate_waterfall_bridge
from ironledger_worker.forensics import run_forensics

seed = int(__import__("sys").argv[1])
rng = random.Random(seed)
checks = []

# 1. Simpson's Paradox (paradox + control)
pa = [{"cohort": "North", "successes": 18, "total": 20}, {"cohort": "South", "successes": 50, "total": 100}]
pb = [{"cohort": "North", "successes": 85, "total": 100}, {"cohort": "South", "successes": 9, "total": 20}]
simp = analyze_simpsons_paradox(pa, pb)
ctrl_b = [{"cohort": "North", "successes": 19, "total": 20}, {"cohort": "South", "successes": 60, "total": 100}]
simp_ctrl = analyze_simpsons_paradox(pa, ctrl_b)
s_ok = (
    simp.get("simpsonsParadoxWarning") is True
    and Decimal(simp["blendedDiff"]) > 0
    and all(Decimal(c["rateDiff"]) < 0 for c in simp["cohortBreakdown"])
    and abs(Decimal(simp["decompositionResidual"])) <= Decimal("1e-20")
    and simp_ctrl.get("simpsonsParadoxWarning") is False
)
checks.append({
    "id": "stats_simpsons_paradox_and_control",
    "status": "PASS" if s_ok else "FAIL",
    "detail": f"warning={simp.get('simpsonsParadoxWarning')}, ctrl_warning={simp_ctrl.get('simpsonsParadoxWarning')}, residual={simp.get('decompositionResidual')}",
})

# 2. Robust outliers (whale inflates std, medium anomalies must still trigger)
base = [10000 + rng.randint(-200, 200) for _ in range(40)]
dataset = base + [25000, 30000, 500_000_000]
ro = robust_outlier_detection(dataset)
flagged = {int(o.get("amountMinor") if isinstance(o, dict) else o) for o in ro.get("outliers", [])}
ro_ok = {25000, 30000, 500_000_000}.issubset(flagged)
checks.append({
    "id": "stats_robust_outliers_masking_whale",
    "status": "PASS" if ro_ok else "FAIL",
    "detail": f"median={ro.get('medianMinor')}, mad={ro.get('madMinor')}, flagged={sorted(flagged)}",
})

# 3. Settlement lag right-censoring + look-ahead leakage guard
invoices = [
    {"invoiceDate": "2026-01-01", "settledDate": "2026-01-02", "createdAt": "2026-01-01T09:00:00Z"},
    {"invoiceDate": "2026-01-02", "settledDate": "2026-01-04", "createdAt": "2026-01-02T09:00:00Z"},
    {"invoiceDate": "2026-01-03", "settledDate": None, "createdAt": "2026-01-03T09:00:00Z"},
    {"invoiceDate": "2026-01-04", "settledDate": None, "createdAt": "2026-01-04T09:00:00Z"},
]
lag = predict_settlement_lag(invoices, "2026-01-10T00:00:00Z")
censor_ok = lag.get("totalInvoices") == 4 and lag.get("settledCount") == 2 and lag.get("censoredOpenCount") == 2
leak_invoices = invoices + [
    {"invoiceDate": "2026-01-05", "settledDate": "2026-01-06", "createdAt": "2026-01-15T00:00:00Z"}
]
leak_caught = False
try:
    predict_settlement_lag(leak_invoices, "2026-01-10T00:00:00Z")
except ValueError:
    leak_caught = True
checks.append({
    "id": "stats_right_censoring_and_leakage_guard",
    "status": "PASS" if (censor_ok and leak_caught) else "FAIL",
    "detail": f"total={lag.get('totalInvoices')}, settled={lag.get('settledCount')}, censored={lag.get('censoredOpenCount')}, leak_caught={leak_caught}",
})

# 4. Waterfall exact zero-residual bridge + 1-minor tamper rejection
buckets = {"volume": 120000, "channelMix": -15000, "feeRate": -5000, "taxTds": -2000, "timingUnreconciled": 2000}
wf = calculate_waterfall_bridge(1000000, 1100000, buckets)
wf_tamper_caught = False
try:
    calculate_waterfall_bridge(1000000, 1100001, buckets)
except ValueError:
    wf_tamper_caught = True
wf_ok = wf.get("ok") is True and wf.get("residualMinor") == "0" and wf_tamper_caught
checks.append({
    "id": "stats_waterfall_zero_residual",
    "status": "PASS" if wf_ok else "FAIL",
    "detail": f"exactDelta={wf.get('exactDeltaMinor')}, residual={wf.get('residualMinor')}, tamper_caught={wf_tamper_caught}",
})

# 5. Benford's Law fraud cluster detection via run_forensics
fab_entries = []
for i in range(80):
    amt = 50000 + (i % 9) * 1000
    fab_entries.append({
        "id": f"e-{i}",
        "entryDate": f"2026-01-{(i % 28) + 1:02d}",
        "status": "posted",
        "lines": [
            {"currency": "INR", "accountId": "1000", "amountMinor": str(amt)},
            {"currency": "INR", "accountId": "4000", "amountMinor": str(-amt)},
        ],
    })
for_res = run_forensics({"tenantId": "t-judge", "entries": fab_entries, "auditEvents": []})
ben = for_res.get("benford") or {}
bal_ok = bool((for_res.get("balanceCheck") or {}).get("balanced", True))
# Expect Benford to report insufficient=False and flag deviation/non-conformity on digit-5 fabricated data
ben_blob = json.dumps(ben).lower()
ben_ran = ("chi" in ben_blob or "mad" in ben_blob or "digit" in ben_blob) and ("insufficient" not in ben_blob or '"insufficient": false' in ben_blob or '"sampleSize": 160' in ben_blob)
ben_flagged = any(k in ben_blob for k in ['"suspicious": true', '"conforms": false', '"conformity": "non', '"flagged": true', '"alert": true', 'nonconforming', 'non_conforming', 'anomaly'])
checks.append({
    "id": "stats_benford_fabricated_cluster",
    "status": "PASS" if (for_res.get("ok") and ben_ran and ben_flagged) else "FAIL",
    "detail": f"bal_ok={bal_ok}, benford_keys={list(ben.keys())}, benford_preview={json.dumps(ben)[:220]}",
})

print(json.dumps({"checks": checks}))
"""


def run_trap6(repo: Path, seed: int) -> dict[str, Any]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str((repo / "services" / "py-worker").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-c", STATS_SCRIPT, str(seed)],
            capture_output=True, text=True, env=env, timeout=20,
        )
    except subprocess.TimeoutExpired:
        return {"trap": "trap6_stats", "status": "FAIL", "seed": seed, "checks": [{"id": "stats_timeout", "status": "FAIL", "detail": "Exceeded 20s budget"}]}
    if proc.returncode != 0 or not proc.stdout.strip():
        return {"trap": "trap6_stats", "status": "FAIL", "seed": seed, "checks": [{"id": "stats_crash", "status": "FAIL", "detail": f"rc={proc.returncode}, stderr={proc.stderr[:400]}"}]}
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    checks = data["checks"]
    has_fail = any(c["status"] == "FAIL" for c in checks)
    return {"trap": "trap6_stats", "status": "FAIL" if has_fail else "PASS", "seed": seed, "checks": checks}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target-repo", required=True)
    p.add_argument("--seed", type=int, default=20261230)
    args = p.parse_args()
    rep = run_trap6(Path(args.target_repo).resolve(), args.seed)
    print(json.dumps(rep, indent=2))
    return 1 if rep["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())