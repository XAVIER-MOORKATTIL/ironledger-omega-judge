import argparse
import os

def parse_args():
    parser = argparse.ArgumentParser(description="IronLedger Omega Adversarial Judge")
    parser.add_argument("--target-repo", required=True)
    parser.add_argument("--target-url")
    parser.add_argument("--seed", type=int, default=20261230)
    parser.add_argument("--mode", choices=["static", "tmdl", "worker", "dsa-stats", "excel", "all"], default="all")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--allow-destructive", action="store_true")
    parser.add_argument("--report-out", default="judge-report.json")
    return parser.parse_args()