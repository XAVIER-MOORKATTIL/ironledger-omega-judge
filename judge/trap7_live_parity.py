#!/usr/bin/env python3
"""
Trap 7 live parity verifier: reuses judge/tmdl_judge.py DaxEvaluator AST engine
to prove exact Decimal parity across:
  (1) live API /api/trial-balance JSON (and optional Postgres SQL leg),
  (2) Python Decimal reference,
  (3) real TMDL measure 'Total Postings Minor' with dim_tenant RLS & dim_date propagation.
"""
from __future__ import annotations

import argparse
import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from tmdl_judge import DaxEvaluator, parse_relationships, parse_tmdl_measures  # noqa: E402


def _as_decimal(value: Any, label: str) -> Decimal:
    if value is None:
        return Decimal(0)
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(f"{label} returned disallowed type {type(value).__name__}: {value!r}")
    if isinstance(value, Decimal):
        return value
    if isinstance(value, int):
        return Decimal(value)
    return Decimal(str(value))


def verify_live_parity(target_repo: Path, payload: dict[str, Any]) -> dict[str, Any]:
    def_dir = target_repo / "bi" / "IronLedgerOmega.SemanticModel" / "definition"
    tables_dir = def_dir / "tables"
    rel_path = def_dir / "relationships.tmdl"
    rls_path = def_dir / "roles" / "tenant_rls.tmdl"

    checks: list[dict[str, Any]] = []

    rls_text = rls_path.read_text(encoding="utf-8") if rls_path.is_file() else ""
    rls_ok = "[tenant_id] = USERPRINCIPALNAME()" in rls_text
    checks.append({
        "id": "tenant_rls_tmdl_present",
        "status": "PASS" if rls_ok else "FAIL",
        "detail": f"path={rls_path.name}, has_upn_filter={rls_ok}",
    })
    if not rls_ok:
        return {"suite": "trap7_live_parity", "status": "FAIL", "checks": checks}

    measures = parse_tmdl_measures(tables_dir)
    rels = parse_relationships(rel_path)
    if "Total Postings Minor" not in measures:
        checks.append({
            "id": "tmdl_measure_present",
            "status": "FAIL",
            "detail": f"missing 'Total Postings Minor'; found={sorted(measures.keys())}",
        })
        return {"suite": "trap7_live_parity", "status": "FAIL", "checks": checks}

    tenants = list(payload["tenants"])
    dates = [{"date_key": int(d["date_key"]), "date_value": d["date_value"]} for d in payload["dates"]]
    postings_all: list[dict[str, Any]] = []
    postings_debit: list[dict[str, Any]] = []
    postings_credit: list[dict[str, Any]] = []

    for p in payload["postings"]:
        amt_raw = p["amount_minor"]
        if isinstance(amt_raw, (float, bool)):
            raise ValueError(f"Disallowed non-exact amount_minor: {amt_raw!r}")
        amt = Decimal(str(amt_raw))
        if amt != amt.to_integral_value():
            raise ValueError(f"Non-integer minor unit amount_minor: {amt_raw!r}")
        row = {
            "posting_id": str(p["posting_id"]),
            "tenant_id": str(p["tenant_id"]),
            "date_key": int(p["date_key"]),
            "account_id": str(p["account_id"]),
            "amount_minor": amt,
        }
        postings_all.append(row)
        if amt > 0:
            postings_debit.append(row)
        elif amt < 0:
            postings_credit.append(row)

    def make_eval(fact_rows: list[dict[str, Any]]) -> DaxEvaluator:
        return DaxEvaluator(
            {
                "dim_tenant": tenants,
                "dim_date": dates,
                "fact_journal_postings": fact_rows,
                "fact_settlements": [],
            },
            rels,
            measures,
        )

    ev_all = make_eval(postings_all)
    ev_deb = make_eval(postings_debit)
    ev_crd = make_eval(postings_credit)

    # Cross-tenant RLS fail-closed check: unknown UPN sees zero postings
    ghost_val = _as_decimal(
        ev_deb.eval_measure(
            "Total Postings Minor",
            ctx_filters={("dim_tenant", "tenant_id"): frozenset(["00000000-0000-0000-0000-000000000000"])},
        ),
        "rls_ghost",
    )
    checks.append({
        "id": "dax_rls_unknown_tenant_zero",
        "status": "PASS" if ghost_val == Decimal(0) else "FAIL",
        "detail": f"ghost_sum={ghost_val}",
    })

    for ac in payload["api_checks"]:
        tid = str(ac["tenant_id"])
        as_of = str(ac["as_of"])
        as_of_key = int(as_of.replace("-", ""))
        allowed_dates = frozenset(d["date_key"] for d in dates if d["date_key"] <= as_of_key)
        ctx = {
            ("dim_tenant", "tenant_id"): frozenset([tid]),
            ("dim_date", "date_key"): allowed_dates,
        }

        # Python Decimal reference
        scoped = [r for r in postings_all if r["tenant_id"] == tid and r["date_key"] <= as_of_key]
        ref_net = sum((r["amount_minor"] for r in scoped), Decimal(0))
        ref_deb = sum((r["amount_minor"] for r in scoped if r["amount_minor"] > 0), Decimal(0))
        ref_crd = sum((abs(r["amount_minor"]) for r in scoped if r["amount_minor"] < 0), Decimal(0))

        # TMDL DAX AST evaluation
        dax_net = _as_decimal(ev_all.eval_measure("Total Postings Minor", ctx_filters=ctx), "dax_net")
        dax_deb = _as_decimal(ev_deb.eval_measure("Total Postings Minor", ctx_filters=ctx), "dax_deb")
        dax_crd = abs(_as_decimal(ev_crd.eval_measure("Total Postings Minor", ctx_filters=ctx), "dax_crd"))

        api_net = Decimal(str(ac["net_minor"]))
        api_deb = Decimal(str(ac["debit_minor"]))
        api_crd = Decimal(str(ac["credit_minor"]))
        api_bal = bool(ac["all_balanced"])

        ok = (
            api_bal
            and ref_net == dax_net == api_net == Decimal(0)
            and ref_deb == dax_deb == api_deb
            and ref_crd == dax_crd == api_crd
        )
        detail = (
            f"tenant={tid}, as_of={as_of}, debit=(ref={ref_deb}, dax={dax_deb}, api={api_deb}), "
            f"credit=(ref={ref_crd}, dax={dax_crd}, api={api_crd}), net=(ref={ref_net}, dax={dax_net}, api={api_net})"
        )
        if "sql_debit_minor" in ac:
            sql_deb = Decimal(str(ac["sql_debit_minor"]))
            sql_crd = Decimal(str(ac["sql_credit_minor"]))
            sql_net = Decimal(str(ac["sql_net_minor"]))
            ok = ok and (sql_deb == ref_deb) and (sql_crd == ref_crd) and (sql_net == ref_net)
            detail += f", sql=(deb={sql_deb}, crd={sql_crd}, net={sql_net})"

        checks.append({
            "id": f"parity_{ac.get('label', tid)}_{as_of}",
            "status": "PASS" if ok else "FAIL",
            "detail": detail,
        })

    # Verify IEEE-754 float trap was genuinely exercised when payload claims > 2^53 - 1
    if payload.get("require_over_max_safe_int", False):
        candidates = [
            abs(Decimal(str(ac[k])))
            for ac in payload["api_checks"]
            for k in ("debit_minor", "credit_minor")
        ]
        over_safe = [v for v in candidates if v > Decimal(9007199254740991)]
        drifting = [(v, int(float(int(v)))) for v in over_safe if int(float(int(v))) != int(v)]
        sample = f"{drifting[0][0]}->{drifting[0][1]}" if drifting else "none"
        checks.append({
            "id": "precision_beyond_ieee754_safe_int",
            "status": "PASS" if (bool(over_safe) and bool(drifting)) else "FAIL",
            "detail": f"over_safe_count={len(over_safe)}, drifting_count={len(drifting)}, sample_drift={sample}",
        })

    status = "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL"
    return {"suite": "trap7_live_parity", "status": status, "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description="IronLedger Omega Trap 7 Live Parity Verifier")
    parser.add_argument("--target-repo", required=True)
    parser.add_argument("--payload-file", help="Path to JSON payload (defaults to stdin)")
    args = parser.parse_args()

    raw = Path(args.payload_file).read_text(encoding="utf-8") if args.payload_file else sys.stdin.read()
    payload = json.loads(raw)
    report = verify_live_parity(Path(args.target_repo).resolve(), payload)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
