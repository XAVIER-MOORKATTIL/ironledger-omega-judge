#!/usr/bin/env python3
"""Trap 5: Scaled adversarial DSA gauntlet & empirical doubling-N scaling judge."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

BENCH_SCRIPT = r"""
import json, math, random, time
from datetime import date, timedelta
from ironledger_worker.dsa.cycles import tarjan_scc, enumerate_cycles
from ironledger_worker.dsa.subset_sum import reconcile_split_settlement
from ironledger_worker.dsa.streaming import pre_screen_utr_duplicates
from ironledger_worker.dsa.intervals import detect_interval_overlaps
from ironledger_worker.dsa.fuzzy import match_bank_narration
from ironledger_worker.dsa.merkle import MerkleTree, verify_merkle_proof

seed = int(__import__("sys").argv[1])
rng = random.Random(seed)
checks = []

# 1. Cycles & iterative SCC (deep chain > Python recursion limit 1000)
wash_graph = {"A": ["B"], "B": ["C"], "C": ["D"], "D": ["A", "E"], "E": ["F"], "F": []}
sccs = tarjan_scc(wash_graph)
has_4_scc = any(sorted(s) == ["A", "B", "C", "D"] for s in sccs)
cycles = enumerate_cycles(wash_graph, max_length=5, max_cycles=100)
has_wash_cycle = any(len(c) == 4 and set(c) == {"A", "B", "C", "D"} for c in cycles)
deep = {f"n{i}": ([f"n{i+1}"] if i < 2499 else []) for i in range(2500)}
t0 = time.perf_counter()
deep_sccs = tarjan_scc(deep)
t_deep = (time.perf_counter() - t0) * 1000.0
checks.append({
    "id": "dsa_cycles_and_deep_scc",
    "status": "PASS" if (has_4_scc and has_wash_cycle and len(deep_sccs) == 2500) else "FAIL",
    "detail": f"has_4_scc={has_4_scc}, has_wash_cycle={has_wash_cycle}, deep_n=2500_ms={t_deep:.1f}",
})

# 2. Split-settlement subset-sum (anti-greedy trap + seeded 16-item subset)
anti_greedy = [
    {"id": "inv_greedy_bait", "amountMinor": 600},
    {"id": "inv_a", "amountMinor": 500},
    {"id": "inv_b", "amountMinor": 500},
    {"id": "inv_c", "amountMinor": 100},
]
ag_res = reconcile_split_settlement(1000, anti_greedy, tolerance_minor=0)
ag_sum_raw = ag_res.get("sumMinor")
ag_diff_raw = ag_res.get("diffMinor")
ag_ok = (
    ag_res.get("matched") is True
    and set(ag_res.get("selectedInvoiceIds", [])) == {"inv_a", "inv_b"}
    and isinstance(ag_sum_raw, str)
    and int(ag_sum_raw) == 1000
    and isinstance(ag_diff_raw, str)
    and int(ag_diff_raw) == 0
)

pool = [{"id": f"s{i}", "amountMinor": rng.randint(1000, 99999)} for i in range(16)]
chosen = rng.sample(pool, 5)
target = sum(x["amountMinor"] for x in chosen)
t0 = time.perf_counter()
sub_res = reconcile_split_settlement(target, pool, tolerance_minor=0)
t_sub = (time.perf_counter() - t0) * 1000.0
sel_map = {x["id"]: x["amountMinor"] for x in pool}
sel_sum = sum(sel_map.get(i, 0) for i in sub_res.get("selectedInvoiceIds", []))
sub_ok = sub_res.get("matched") is True and sel_sum == target
checks.append({
    "id": "dsa_subset_sum_anti_greedy_and_exact",
    "status": "PASS" if (ag_ok and sub_ok) else "FAIL",
    "detail": f"anti_greedy_ok={ag_ok}, seeded16_ok={sub_ok}, target={target}, sum={sel_sum}, ms={t_sub:.1f}",
})

# 3. Streaming UTR duplicate pre-screen (200k + 40 planted duplicates + 20x heavy hitter + HLL/CMS)
base_utrs = [f"{1000000000000000000 + i}" for i in range(200000)]
planted = rng.sample(base_utrs, 40)
heavy_utr = "9999999999999999999"
stream = base_utrs + planted + ([heavy_utr] * 20)
rng.shuffle(stream)
t0 = time.perf_counter()
st_res = pre_screen_utr_duplicates(stream)
t_st = (time.perf_counter() - t0) * 1000.0
cands = set(st_res.get("candidate_duplicates") or [])
missed = [u for u in (planted + [heavy_utr]) if u not in cands]
fp_utrs = cands - set(planted) - {heavy_utr}
fp_rate = len(fp_utrs) / 200000.0
est_u = int(st_res.get("estimatedUniqueCount") or 0)
hll_ok = 170000 <= est_u <= 230000
max_freq = int(st_res.get("maxEstimatedFrequency") or 0)
hh_ids = {h.get("utr") for h in (st_res.get("heavyHitters") or [])}
cms_ok = (max_freq >= 20) and (heavy_utr in hh_ids)
rss_mb = None
try:
    import resource
    raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = round(raw_rss / 1024.0, 1)
except Exception:
    pass
ok_st = (len(missed) == 0) and st_res.get("screenedCount") == len(stream) and fp_rate <= 0.02 and hll_ok and cms_ok
checks.append({
    "id": "dsa_streaming_zero_fn_and_fp_rate",
    "status": "PASS" if ok_st else "FAIL",
    "detail": f"stream={len(stream)}, missed={len(missed)}, fp_rate={fp_rate:.4f} (max 0.02), hll={est_u}, cms_max={max_freq}, heavy_hit={heavy_utr in hh_ids}, rss_mb={rss_mb}, ms={t_st:.1f}",
})

# 4. Sweep-line interval overlaps + empirical doubling-N sub-quadratic check
def make_intervals(n, base_d):
    out = []
    for i in range(n):
        s = base_d + timedelta(days=i * 3)
        e = s + timedelta(days=(2 if i % 10 != 0 else 4))
        out.append({"id": f"w{i}", "start": s.isoformat(), "end": e.isoformat()})
    return out

d0 = date(2000, 1, 1)
known = [
    {"id": "k1", "start": "2026-01-01", "end": "2026-01-10"},
    {"id": "k2", "start": "2026-01-05", "end": "2026-01-15"},
    {"id": "k3", "start": "2026-02-01", "end": "2026-02-05"},
]
kov = detect_interval_overlaps(known)
iv_n = 10000
arr1 = make_intervals(iv_n, d0)
arr2 = make_intervals(iv_n * 2, d0)
t0 = time.perf_counter()
ov1 = detect_interval_overlaps(arr1)
t1 = time.perf_counter() - t0
if t1 < 0.015:
    iv_n = 25000
    arr1 = make_intervals(iv_n, d0)
    arr2 = make_intervals(iv_n * 2, d0)
    t0 = time.perf_counter()
    ov1 = detect_interval_overlaps(arr1)
    t1 = time.perf_counter() - t0
t0 = time.perf_counter()
ov2 = detect_interval_overlaps(arr2)
t2 = time.perf_counter() - t0
ratio = t2 / max(t1, 1e-6)
iv_ok = (len(kov) == 1) and (ratio < 3.5) and (len(ov2) == 2 * len(ov1))
checks.append({
    "id": "dsa_intervals_subquadratic_scaling",
    "status": "PASS" if iv_ok else "FAIL",
    "detail": f"known_overlaps={len(kov)}, n={iv_n}->{iv_n*2}, t1_ms={t1*1000:.1f}, t2_ms={t2*1000:.1f}, ratio={ratio:.2f}",
})

# 5. Fuzzy narration entity resolution (10k vendors: AC substring + bounded Levenshtein typo)
vendors = [f"VENDOR_{i:05d}_ENTERPRISES" for i in range(10000)] + ["ACME GLOBAL LOGISTICS", "ACME GLBAL LOGISTIC", "BHARAT FREIGHT"]
narration = "NEFT/HDFC0009911/ACME GLOBAL LOGISTICS/INV-404"
t0 = time.perf_counter()
matches = match_bank_narration(narration, vendors)
typo_matches = match_bank_narration("ACME GLOBAL LOGISTICS", vendors)
t_fz = (time.perf_counter() - t0) * 1000.0
matched_names = [m.get("vendor") or m.get("name") or str(m) for m in matches]
typo_names = [m.get("vendor") or m.get("name") or str(m) for m in typo_matches]
fz_ok = ("ACME GLOBAL LOGISTICS" in matched_names) and ("ACME GLBAL LOGISTIC" in typo_names) and (t_fz < 15000.0)
checks.append({
    "id": "dsa_fuzzy_narration_match",
    "status": "PASS" if fz_ok else "FAIL",
    "detail": f"vendors={len(vendors)}, top={matched_names[:2]}, typo_hit={'ACME GLBAL LOGISTIC' in typo_names}, ms={t_fz:.1f}",
})

# 6. Merkle inclusion proof (O(log n), tamper detection)
items = [f"settlement-{i}-{rng.randint(1000,9999)}" for i in range(1024)]
tree = MerkleTree(items)
root = tree.get_root()
idx = rng.randrange(len(items))
proof = tree.get_proof(idx)
valid_ok = verify_merkle_proof(items[idx], proof, root)
tamper_leaf = verify_merkle_proof(items[idx] + "X", proof, root)
bad_proof = list(proof)
if bad_proof:
    side, hval = bad_proof[0]
    flipped = ("0" if hval[0] != "0" else "1") + hval[1:]
    bad_proof[0] = (side, flipped)
tamper_proof = verify_merkle_proof(items[idx], bad_proof, root)
len_ok = len(proof) <= math.ceil(math.log2(len(items)))
mk_ok = valid_ok and (not tamper_leaf) and (not tamper_proof) and len_ok
checks.append({
    "id": "dsa_merkle_proof_and_tamper",
    "status": "PASS" if mk_ok else "FAIL",
    "detail": f"n=1024, proof_len={len(proof)}, valid={valid_ok}, tamper_leaf={tamper_leaf}, tamper_proof={tamper_proof}",
})

print(json.dumps({"checks": checks}))
"""


def run_trap5(repo: Path, seed: int) -> dict[str, Any]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str((repo / "services" / "py-worker").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-c", BENCH_SCRIPT, str(seed)],
            capture_output=True, text=True, env=env, timeout=60,
        )
    except subprocess.TimeoutExpired:
        return {"trap": "trap5_dsa", "status": "FAIL", "seed": seed, "checks": [{"id": "dsa_timeout", "status": "FAIL", "detail": "Exceeded 45s budget"}]}
    if proc.returncode != 0 or not proc.stdout.strip():
        return {"trap": "trap5_dsa", "status": "FAIL", "seed": seed, "checks": [{"id": "dsa_crash", "status": "FAIL", "detail": f"rc={proc.returncode}, stderr={proc.stderr[:400]}"}]}
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    checks = data["checks"]
    has_fail = any(c["status"] == "FAIL" for c in checks)
    return {"trap": "trap5_dsa", "status": "FAIL" if has_fail else "PASS", "seed": seed, "checks": checks}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target-repo", required=True)
    p.add_argument("--seed", type=int, default=20261230)
    args = p.parse_args()
    rep = run_trap5(Path(args.target_repo).resolve(), args.seed)
    print(json.dumps(rep, indent=2))
    return 1 if rep["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())