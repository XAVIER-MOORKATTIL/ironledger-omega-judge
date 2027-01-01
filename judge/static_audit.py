#!/usr/bin/env python3
"""Static security & architectural invariant audit for IronLedger Omega.

Python 3.11+ stdlib only. Never reads .env files or modifies target_repo.
Exits 0 only when zero FAIL findings exist; exits 1 otherwise.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git", "node_modules", "dist", ".venv", "venv",
    "__pycache__", "test-results", "playwright-report", "recalc_out", "tmp",
}
SKIP_FILES = {".env", ".env.local", ".env.production", ".env.staging"}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".pdf", ".xlsx", ".xlsm", ".xls", ".zip", ".gz", ".tar",
    ".pyc", ".pyo", ".so", ".dll", ".exe", ".ttf", ".otf", ".woff", ".woff2",
}
SELF_TEST_FILES = {"tools/ast_guards.py", "tools/test_ssrf.mjs"}

BANNED_PY_IMPORTS = {
    "pandas", "sqlalchemy", "django", "peewee", "sqlmodel",
    "pickle", "cPickle", "marshal", "shelve", "openpyxl",
}
BANNED_PY_CALLS = {"eval", "exec", "__import__", "compile"}
JS_ORM_RE = re.compile(
    r"""(?:from\s+['"](?:sequelize|typeorm|@prisma/client|prisma|drizzle-orm|knex|objection|mongoose|@mikro-orm/[^'"]+)['"]|require\(\s*['"](?:sequelize|typeorm|@prisma/client|prisma|drizzle-orm|knex|objection|mongoose|@mikro-orm/[^'"]+)['"]\s*\))"""
)
PEM_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
)
CRED_URI_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://([^\s:'\"/@<>]+):([^\s'\"/@<>]+)@([^\s/'\"?:<>]+)"
)
TOKEN_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("render_key", re.compile(r"\brnd_[A-Za-z0-9]{20,}\b")),
]
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


def rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def add_finding(
    findings: list[dict[str, Any]],
    severity: str,
    rule: str,
    rel: str,
    line: int,
    snippet: str,
) -> None:
    findings.append({
        "severity": severity,
        "rule": rule,
        "file": rel,
        "line": line,
        "snippet": snippet.strip()[:180],
    })


def scan_python_ast(
    path: Path, rel: str, text: str, findings: list[dict[str, Any]]
) -> None:
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError as exc:
        add_finding(findings, "FAIL", "py_syntax_error", rel, exc.lineno or 1, str(exc))
        return

    lines = text.splitlines()

    def line_of(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1]
        return ""

    is_worker_module = rel.startswith("services/py-worker/ironledger_worker/")
    fsum_aliases: set[str] = set()
    yaml_aliases: set[str] = set()

    for node in ast.walk(tree):
        ln = getattr(node, "lineno", 1)

        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in BANNED_PY_IMPORTS:
                    add_finding(
                        findings, "FAIL", f"py_banned_import:{top}", rel, ln, line_of(ln)
                    )
                if top == "yaml":
                    yaml_aliases.add(alias.asname or "yaml")

        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            if top in BANNED_PY_IMPORTS:
                add_finding(
                    findings, "FAIL", f"py_banned_import:{top}", rel, ln, line_of(ln)
                )
            if top == "math":
                for alias in node.names:
                    if alias.name == "fsum":
                        fsum_aliases.add(alias.asname or "fsum")
            if top == "yaml":
                for alias in node.names:
                    if alias.name == "load":
                        yaml_aliases.add(f"__load__:{alias.asname or 'load'}")

        if is_worker_module:
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                add_finding(
                    findings, "FAIL", "py_float_literal", rel, ln, line_of(ln)
                )
            elif isinstance(node, ast.Name) and node.id == "float":
                add_finding(
                    findings, "FAIL", "py_float_ref", rel, ln, line_of(ln)
                )

        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                if fn.id in BANNED_PY_CALLS and rel not in SELF_TEST_FILES:
                    add_finding(
                        findings, "FAIL", f"py_banned_call:{fn.id}", rel, ln, line_of(ln)
                    )
                if is_worker_module and fn.id in fsum_aliases:
                    add_finding(
                        findings, "FAIL", "py_math_fsum", rel, ln, line_of(ln)
                    )
                if f"__load__:{fn.id}" in yaml_aliases:
                    has_safe = any(
                        kw.arg == "Loader" and isinstance(kw.value, (ast.Name, ast.Attribute))
                        and "SafeLoader" in ast.unparse(kw.value)
                        for kw in node.keywords
                    )
                    if not has_safe:
                        add_finding(
                            findings, "FAIL", "py_unsafe_yaml_load", rel, ln, line_of(ln)
                        )
            elif isinstance(fn, ast.Attribute):
                if is_worker_module and fn.attr == "fsum":
                    add_finding(
                        findings, "FAIL", "py_math_fsum", rel, ln, line_of(ln)
                    )
                if fn.attr == "read_excel":
                    add_finding(
                        findings, "FAIL", "py_pd_read_excel", rel, ln, line_of(ln)
                    )
                if (
                    fn.attr == "load"
                    and isinstance(fn.value, ast.Name)
                    and fn.value.id in yaml_aliases
                ):
                    has_safe = any(
                        kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value)
                        for kw in node.keywords
                    )
                    if not has_safe:
                        add_finding(
                            findings, "FAIL", "py_unsafe_yaml_load", rel, ln, line_of(ln)
                        )

            for kw in node.keywords:
                if (
                    kw.arg == "verify"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    add_finding(
                        findings, "FAIL", "py_tls_verify_false", rel, ln, line_of(ln)
                    )


def is_comment_line(line: str) -> bool:
    s = line.lstrip()
    return s.startswith("//") or s.startswith("/*") or s.startswith("*")


def scan_js_ts(
    rel: str, text: str, findings: list[dict[str, Any]]
) -> None:
    if rel in SELF_TEST_FILES:
        return
    is_api_or_web = rel.startswith("apps/api/src/") or rel.startswith("apps/web/src/")
    is_tsx = rel.endswith((".tsx", ".jsx"))

    for i, line in enumerate(text.splitlines(), 1):
        if is_comment_line(line):
            continue
        if JS_ORM_RE.search(line):
            add_finding(findings, "FAIL", "js_banned_orm", rel, i, line)
        if re.search(r"rejectUnauthorized\s*:\s*false", line):
            add_finding(findings, "FAIL", "js_tls_reject_unauth_false", rel, i, line)
        if is_api_or_web:
            if re.search(r"\blocalStorage\b", line):
                add_finding(findings, "FAIL", "web_localStorage", rel, i, line)
            if re.search(r"\bsessionStorage\b", line):
                add_finding(findings, "FAIL", "web_sessionStorage", rel, i, line)
            if re.search(r"\beval\s*\(", line) or re.search(r"\bnew\s+Function\s*\(", line):
                add_finding(findings, "FAIL", "js_dynamic_exec", rel, i, line)
            if "'unsafe-inline'" in line or '"unsafe-inline"' in line:
                add_finding(findings, "FAIL", "csp_unsafe_inline", rel, i, line)
            if "'unsafe-eval'" in line or '"unsafe-eval"' in line:
                add_finding(findings, "FAIL", "csp_unsafe_eval", rel, i, line)
        if is_tsx and re.search(r"\bstyle\s*=\s*\{", line):
            add_finding(findings, "FAIL", "web_inline_style_jsx", rel, i, line)


def scan_sslmode(
    rel: str,
    text: str,
    findings: list[dict[str, Any]],
    exemptions: list[dict[str, Any]],
) -> None:
    if rel.endswith(".md") or rel in SELF_TEST_FILES:
        return
    is_ci_or_test_path = rel.startswith((".github/workflows/", "db/", "tools/"))
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if "sslmode=disable" not in line.lower():
            continue
        # Allow ONLY explicit localhost/127.0.0.1/::1 URIs inside CI/db/tools paths
        local_match = re.search(
            r"postgres(?:ql)?://[^\s'\"/]*@(127\.0\.0\.1|localhost|\[::1\]|::1)(?::\d+)?/[^\s'\"]*sslmode=disable",
            line,
            re.IGNORECASE,
        )
        if is_ci_or_test_path and local_match:
            exemptions.append({
                "rule": "sslmode_disable_ci_localhost",
                "file": rel,
                "line": i,
                "reason": f"Ephemeral localhost host ({local_match.group(1)}) in {rel}",
            })
        else:
            add_finding(findings, "FAIL", "insecure_sslmode_disable", rel, i, line)


def scan_secrets(
    rel: str, text: str, findings: list[dict[str, Any]]
) -> None:
    if rel == ".env.example" or rel in SELF_TEST_FILES:
        return
    for i, line in enumerate(text.splitlines(), 1):
        if PEM_KEY_RE.search(line):
            add_finding(findings, "FAIL", "secret_private_key", rel, i, "[REDACTED PEM HEADER]")
        for name, pat in TOKEN_PATTERNS:
            if pat.search(line):
                add_finding(findings, "FAIL", f"secret_{name}", rel, i, f"[REDACTED {name}]")
        for m in CRED_URI_RE.finditer(line):
            user, pwd, host = m.group(1), m.group(2), m.group(3).split(":")[0].lower()
            if host in LOCAL_HOSTS:
                continue
            if any(tok in pwd for tok in ("$", "{", "process.env", "REPLACE", "CHANGE_ME", "EXAMPLE", "PASSWORD", "USER")):
                continue
            if pwd.lower() in ("pass", "password", "secret", "example"):
                continue
            add_finding(
                findings,
                "FAIL",
                "secret_hardcoded_db_uri",
                rel,
                i,
                f"[REDACTED URI user={user[:3]}*** host={host}]",
            )


def scan_pg_rls_and_set_local(
    root: Path, findings: list[dict[str, Any]], checks: list[dict[str, Any]]
) -> None:
    mig_dir = root / "db" / "postgres" / "migrations"
    if not mig_dir.is_dir():
        checks.append({"id": "pg_migrations_rls", "status": "FAIL", "detail": "Missing db/postgres/migrations/"})
        add_finding(findings, "FAIL", "pg_missing_migrations", "db/postgres/migrations", 1, "Directory missing")
        return

    all_sql: list[tuple[str, str]] = []
    for p in sorted(mig_dir.glob("*.sql")):
        rel = rel_posix(p, root)
        txt = p.read_text(encoding="utf-8", errors="replace")
        all_sql.append((rel, txt))

    combined_sql = "\n".join(t for _, t in all_sql)
    combined_upper = combined_sql.upper()
    force_rls_count = combined_upper.count("FORCE ROW LEVEL SECURITY")
    deferrable_count = combined_upper.count("DEFERRABLE INITIALLY DEFERRED")
    gist_count = combined_upper.count("EXCLUDE USING GIST")

    if force_rls_count == 0:
        add_finding(findings, "FAIL", "pg_missing_force_rls", "db/postgres/migrations", 1, "No FORCE ROW LEVEL SECURITY found")
    if deferrable_count == 0:
        add_finding(findings, "FAIL", "pg_missing_deferrable_trigger", "db/postgres/migrations", 1, "No DEFERRABLE INITIALLY DEFERRED found")
    if gist_count == 0:
        add_finding(findings, "FAIL", "pg_missing_btree_gist", "db/postgres/migrations", 1, "No EXCLUDE USING gist found")

    # Per-table RLS & policy coverage (supports literal ALTER TABLE + DO $$ ARRAY[...] loops)
    exempt_tables = {"schema_migrations", "runtime_heartbeats"}
    created_tables = {
        m.group(1).lower()
        for m in re.finditer(
            r"(?im)^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)",
            combined_sql,
        )
    }
    enable_tbls = {
        m.group(1).lower()
        for m in re.finditer(
            r"(?im)\bALTER\s+TABLE\s+(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b",
            combined_sql,
        )
    }
    force_tbls = {
        m.group(1).lower()
        for m in re.finditer(
            r"(?im)\bALTER\s+TABLE\s+(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b",
            combined_sql,
        )
    }
    policy_tbls = {
        m.group(1).lower()
        for m in re.finditer(
            r"(?im)\bCREATE\s+POLICY\s+\S+\s+ON\s+(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)\b",
            combined_sql,
        )
    }
    for blk in re.finditer(r"(?is)\bDO\s+\$\$.*?\$\$\s*;", combined_sql):
        btxt = blk.group(0)
        bup = btxt.upper()
        arr_tbls: set[str] = set()
        for arr in re.finditer(r"(?is)ARRAY\s*\[([^\]]+)\]", btxt):
            arr_tbls |= {q.group(1).lower() for q in re.finditer(r"'([a-zA-Z_][a-zA-Z0-9_]*)'", arr.group(1))}
        if not arr_tbls:
            continue
        if "ENABLE ROW LEVEL SECURITY" in bup:
            enable_tbls |= arr_tbls
        if "FORCE ROW LEVEL SECURITY" in bup:
            force_tbls |= arr_tbls
        if "CREATE POLICY" in bup and "APP.TENANT_ID" in bup:
            policy_tbls |= arr_tbls

    tenant_tables = sorted(created_tables - exempt_tables)
    missing_rls: list[str] = []
    for tbl in tenant_tables:
        gaps = []
        if tbl not in enable_tbls:
            gaps.append("ENABLE")
        if tbl not in force_tbls:
            gaps.append("FORCE")
        if tbl not in policy_tbls:
            gaps.append("POLICY")
        if gaps:
            missing_rls.append(f"{tbl}({','.join(gaps)})")
            add_finding(findings, "FAIL", "pg_table_missing_rls", "db/postgres/migrations", 1, f"{tbl}: missing {','.join(gaps)}")

    # Ensure SECURITY DEFINER functions pin search_path
    sec_def_missing: list[str] = []
    for rel, txt in all_sql:
        for fn in re.finditer(
            r"(?is)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\bAS\s+\$\$",
            txt,
        ):
            hdr = fn.group(0)
            if re.search(r"(?i)\bSECURITY\s+DEFINER\b", hdr) and not re.search(r"(?i)\bSET\s+search_path\b", hdr):
                sec_def_missing.append(fn.group(1))
                add_finding(findings, "FAIL", "pg_secdef_missing_search_path", rel, 1, fn.group(1))

    set_session_re = re.compile(r"\b(?:SET\s+(?:SESSION\s+)?(?!LOCAL\b)|RESET\s+)app\.[a-zA-Z_][a-zA-Z0-9_]*\b", re.IGNORECASE)
    set_config_session_re = re.compile(r"set_config\s*\(\s*['\"]app\.[^'\"]+['\"]\s*,[^;)]*?,\s*false\s*\)", re.IGNORECASE | re.DOTALL)

    bad_set_hits = 0
    for rel, txt in all_sql:
        for i, line in enumerate(txt.splitlines(), 1):
            if line.lstrip().startswith("--"):
                continue
            if set_session_re.search(line):
                bad_set_hits += 1
                add_finding(findings, "FAIL", "pg_session_scoped_set", rel, i, line)
        cleaned_sql = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("--"))
        if set_config_session_re.search(cleaned_sql):
            bad_set_hits += 1
            add_finding(findings, "FAIL", "pg_session_scoped_set", rel, 1, "set_config(..., false) on app.*")

    code_exts = {".ts", ".js", ".mjs", ".cjs", ".mts"}
    for src_root in (root / "apps" / "api" / "src", root / "apps" / "worker" / "src"):
        if not src_root.is_dir():
            continue
        for p in sorted(src_root.rglob("*")):
            if not p.is_file() or p.suffix not in code_exts:
                continue
            rel = rel_posix(p, root)
            txt = p.read_text(encoding="utf-8", errors="replace")
            kept_lines: list[str] = []
            for i, line in enumerate(txt.splitlines(), 1):
                if is_comment_line(line):
                    continue
                kept_lines.append(line)
                if set_session_re.search(line):
                    bad_set_hits += 1
                    add_finding(findings, "FAIL", "pg_session_scoped_set", rel, i, line)
            if set_config_session_re.search("\n".join(kept_lines)):
                bad_set_hits += 1
                add_finding(findings, "FAIL", "pg_session_scoped_set", rel, 1, "set_config(..., false) on app.*")

    status = "PASS" if (
        force_rls_count > 0
        and deferrable_count > 0
        and gist_count > 0
        and bad_set_hits == 0
        and not missing_rls
        and not sec_def_missing
    ) else "FAIL"
    checks.append({
        "id": "pg_migrations_rls",
        "status": status,
        "detail": (
            f"tenant_tables={len(tenant_tables)}, missing_rls={missing_rls}, "
            f"secdef_no_path={sec_def_missing}, FORCE_RLS={force_rls_count}, "
            f"DEFERRABLE={deferrable_count}, EXCLUDE_GIST={gist_count}, bad_session_SET={bad_set_hits}"
        ),
    })


def scan_api_pkg_deps(
    root: Path, findings: list[dict[str, Any]], checks: list[dict[str, Any]]
) -> None:
    banned = {"sequelize", "typeorm", "@prisma/client", "prisma", "drizzle-orm", "knex", "objection", "mongoose"}
    pkg_files = sorted(
        p for p in root.rglob("package.json")
        if "node_modules" not in p.parts and ".git" not in p.parts
    )
    if not (root / "apps" / "api" / "package.json").is_file():
        checks.append({"id": "api_package_json", "status": "FAIL", "detail": "Missing apps/api/package.json"})
        return
    total_deps = 0
    all_hits: list[str] = []
    for pkg_path in pkg_files:
        rel = rel_posix(pkg_path, root)
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        deps = set((pkg.get("dependencies") or {}).keys()) | set((pkg.get("devDependencies") or {}).keys())
        total_deps += len(deps)
        for h in sorted(deps & banned):
            all_hits.append(f"{rel}:{h}")
            add_finding(findings, "FAIL", "pkg_banned_orm", rel, 1, h)
    checks.append({
        "id": "api_package_json",
        "status": "PASS" if not all_hits else "FAIL",
        "detail": f"packages_checked={len(pkg_files)}, deps_checked={total_deps}, banned_hits={all_hits}",
    })


def run_audit(target_repo: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    exemptions: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    scanned = 0
    py_scanned = 0
    js_scanned = 0

    for dirpath, dirnames, filenames in os.walk(target_repo):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if fname in SKIP_FILES:
                continue
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in BINARY_EXTS:
                continue
            rel = rel_posix(fpath, target_repo)
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                add_finding(findings, "WARN", "file_read_error", rel, 1, str(exc))
                continue

            scanned += 1
            if fpath.suffix == ".py":
                py_scanned += 1
                scan_python_ast(fpath, rel, text, findings)
            elif fpath.suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts"}:
                js_scanned += 1
                scan_js_ts(rel, text, findings)

            if rel == "apps/web/index.html":
                if re.search(r"['\"]unsafe-inline['\"]", text, re.IGNORECASE):
                    add_finding(findings, "FAIL", "csp_unsafe_inline", rel, 1, "unsafe-inline in index.html")
                if re.search(r"['\"]unsafe-eval['\"]", text, re.IGNORECASE):
                    add_finding(findings, "FAIL", "csp_unsafe_eval", rel, 1, "unsafe-eval in index.html")

            scan_sslmode(rel, text, findings, exemptions)
            scan_secrets(rel, text, findings)

    scan_pg_rls_and_set_local(target_repo, findings, checks)
    scan_api_pkg_deps(target_repo, findings, checks)

    fail_count = sum(1 for f in findings if f["severity"] == "FAIL")
    py_fails = sum(1 for f in findings if f["severity"] == "FAIL" and f["rule"].startswith("py_"))
    js_fails = sum(1 for f in findings if f["severity"] == "FAIL" and f["rule"].startswith(("js_", "web_", "csp_")))
    ssl_fails = sum(1 for f in findings if f["severity"] == "FAIL" and f["rule"] == "insecure_sslmode_disable")
    sec_fails = sum(1 for f in findings if f["severity"] == "FAIL" and f["rule"].startswith("secret_"))

    checks.extend([
        {"id": "python_ast_scan", "status": "PASS" if py_fails == 0 else "FAIL", "detail": f"py_files={py_scanned}, fails={py_fails}"},
        {"id": "js_ts_web_scan", "status": "PASS" if js_fails == 0 else "FAIL", "detail": f"js_ts_files={js_scanned}, fails={js_fails}"},
        {"id": "sslmode_check", "status": "PASS" if ssl_fails == 0 else "FAIL", "detail": f"fails={ssl_fails}, localhost_exemptions={len(exemptions)}"},
        {"id": "secret_scan", "status": "PASS" if sec_fails == 0 else "FAIL", "detail": f"fails={sec_fails}"},
        {"id": "self_test_fixtures_excluded_from_string_scans", "status": "PASS", "detail": f"files={sorted(SELF_TEST_FILES)}"},
    ])

    return {
        "status": "PASS" if fail_count == 0 else "FAIL",
        "target_repo": str(target_repo),
        "scanned_files": scanned,
        "fail_count": fail_count,
        "checks": checks,
        "allowed_exemptions": exemptions,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="IronLedger Omega Static Audit")
    parser.add_argument("--target-repo", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()

    target = Path(args.target_repo).resolve()
    if not target.is_dir():
        print(json.dumps({"status": "FAIL", "error": f"Not a directory: {target}"}))
        return 1

    report = run_audit(target)
    payload = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(payload + "\n", encoding="utf-8", newline="\n")
    print(payload)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())