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

# 3. Settlement lag right-censoring (200-invoice cohort + KM monotonicity) + look-ahead leakage guard
from datetime import date, timedelta
invoices = []
base_d = date(2026, 1, 1)
for i in range(120):
    inv_d = base_d + timedelta(days=i % 20)
    lag_d = 1 + (i % 6)
    invoices.append({
        "invoiceDate": inv_d.isoformat(),
        "settledDate": (inv_d + timedelta(days=lag_d)).isoformat(),
        "createdAt": f"{inv_d.isoformat()}T09:00:00Z",
    })
for i in range(80):
    inv_d = base_d + timedelta(days=10 + (i % 15))
    invoices.append({
        "invoiceDate": inv_d.isoformat(),
        "settledDate": None,
        "createdAt": f"{inv_d.isoformat()}T09:00:00Z",
    })
lag = predict_settlement_lag(invoices, "2026-02-01T00:00:00Z")
km = lag.get("kaplanMeierCurve") or []
km_probs = [Decimal(pt["survivalProb"]) for pt in km]
km_ok = bool(km_probs) and all(Decimal("0") <= p <= Decimal("1") for p in km_probs) and all(km_probs[i] >= km_probs[i + 1] for i in range(len(km_probs) - 1))
censor_ok = lag.get("totalInvoices") == 200 and lag.get("settledCount") == 120 and lag.get("censoredOpenCount") == 80 and km_ok
leak_invoices = invoices + [
    {"invoiceDate": "2026-01-25", "settledDate": "2026-01-26", "createdAt": "2026-02-05T00:00:00Z"}
]
leak_caught = False
try:
    predict_settlement_lag(leak_invoices, "2026-02-01T00:00:00Z")
except ValueError:
    leak_caught = True
checks.append({
    "id": "stats_right_censoring_and_leakage_guard",
    "status": "PASS" if (censor_ok and leak_caught) else "FAIL",
    "detail": f"total={lag.get('totalInvoices')}, settled={lag.get('settledCount')}, censored={lag.get('censoredOpenCount')}, km_pts={len(km)}, km_ok={km_ok}, leak_caught={leak_caught}",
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
mad_val = Decimal(str(ben["mad"])) if ben.get("mad") is not None else None
mad_ok = (mad_val is not None) and (mad_val > Decimal("0.015")) and (ben.get("conformity") == "nonconforming")
benford_counts = {1: 27, 2: 16, 3: 11, 4: 9, 5: 7, 6: 6, 7: 5, 8: 5, 9: 4}
gen_entries = []
idx_g = 0
for d_lead, cnt in benford_counts.items():
    for j in range(cnt):
        amt = d_lead * 10000 + ((j * 731 + d_lead * 137) % 9999)
        gen_entries.append({
            "id": f"g-{idx_g}",
            "entryDate": f"2026-02-{(idx_g % 28) + 1:02d}",
            "status": "posted",
            "lines": [
                {"currency": "INR", "accountId": "1000", "amountMinor": str(amt)},
                {"currency": "INR", "accountId": "4000", "amountMinor": str(-amt)},
            ],
        })
        idx_g += 1
ctrl_res = run_forensics({"tenantId": "t-judge-ctrl", "entries": gen_entries, "auditEvents": []})
ctrl_ben = ctrl_res.get("benford") or {}
ctrl_mad = Decimal(str(ctrl_ben["mad"])) if ctrl_ben.get("mad") is not None else None
ctrl_ok = bool(ctrl_res.get("ok")) and (ctrl_ben.get("flagged") is False) and (ctrl_mad is not None) and (ctrl_mad <= Decimal("0.012"))
checks.append({
    "id": "stats_benford_fabricated_cluster",
    "status": "PASS" if (for_res.get("ok") and ben_ran and ben_flagged and mad_ok and ctrl_ok) else "FAIL",
    "detail": f"bal_ok={bal_ok}, fab_mad={ben.get('mad')}, fab_conf={ben.get('conformity')}, ctrl_flagged={ctrl_ben.get('flagged')}, ctrl_mad={ctrl_ben.get('mad')}, ctrl_conf={ctrl_ben.get('conformity')}",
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