#!/usr/bin/env python3
"""Trap 1: Weaponized Excel ingestion & safe round-trip export judge.

Stdlib only. Generates freshly seeded hostile OOXML archives in memory and
executes ironledger_worker via isolated subprocesses with PYTHONPATH.
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

SML_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
ERRORS = ("#REF!", "#NAME?", "#VALUE!", "#DIV/0!", "#N/A", "#NUM!")


def run_worker(repo: Path, mode: str, payload: dict[str, Any], timeout: int = 15) -> tuple[int, dict[str, Any], float, str]:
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
        return -1, {"ok": False, "error": "timeout"}, (time.perf_counter() - t0) * 1000.0, "timeout"
    ms = (time.perf_counter() - t0) * 1000.0
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        return proc.returncode, {"ok": False, "error": "empty_stdout", "stderr": proc.stderr[:300]}, ms, proc.stderr[:300]
    try:
        data = json.loads(lines[-1])
    except json.JSONDecodeError:
        return proc.returncode, {"ok": False, "error": "invalid_json", "raw": lines[-1][:300]}, ms, proc.stderr[:300]
    return proc.returncode, data, ms, proc.stderr[:300]


def make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def base_ooxml(sheets_meta: list[tuple[int, str, str | None]], rels_extra: list[tuple[str, str, str | None]], sheets_xml: dict[str, bytes], date1904: bool = False, shared_strings: bytes | None = None) -> dict[str, bytes]:
    ct_overrides = [
        '<Override ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml" PartName="/xl/workbook.xml"/>',
        '<Override ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml" PartName="/xl/styles.xml"/>',
    ]
    for sname in sheets_xml:
        ct_overrides.append(
            f'<Override ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml" PartName="/{sname}"/>'
        )
    if shared_strings is not None:
        ct_overrides.append(
            '<Override ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml" PartName="/xl/sharedStrings.xml"/>'
        )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default ContentType="application/vnd.openxmlformats-package.relationships+xml" Extension="rels"/>'
        '<Default ContentType="application/xml" Extension="xml"/>'
        + "".join(ct_overrides)
        + "</Types>"
    ).encode("utf-8")
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Target="xl/workbook.xml" Type="{REL_NS}/officeDocument"/>'
        "</Relationships>"
    ).encode("utf-8")
    wb_sheets = []
    for idx, name, state in sheets_meta:
        st_attr = f' state="{state}"' if state else ""
        wb_sheets.append(f'<sheet name="{name}" sheetId="{idx}"{st_attr} r:id="rId{idx}"/>')
    d1904 = ' date1904="1"' if date1904 else ""
    workbook = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{SML_NS}" xmlns:r="{REL_NS}">'
        f'<workbookPr{d1904}/><sheets>'
        + "".join(wb_sheets)
        + "</sheets></workbook>"
    ).encode("utf-8")
    wb_rels_items = [
        f'<Relationship Id="rId99" Target="styles.xml" Type="{REL_NS}/styles"/>'
    ]
    for rid, target, mode in rels_extra:
        tm = f' TargetMode="{mode}"' if mode else ""
        wb_rels_items.append(f'<Relationship Id="{rid}" Target="{target}" Type="{REL_NS}/worksheet" {tm}/>')
    if shared_strings is not None:
        wb_rels_items.append(
            f'<Relationship Id="rId98" Target="sharedStrings.xml" Type="{REL_NS}/sharedStrings"/>'
        )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(wb_rels_items)
        + "</Relationships>"
    ).encode("utf-8")
    styles = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<styleSheet xmlns="{SML_NS}">'
        '<numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy-mm-dd"/></numFmts>'
        '<fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="1"><fill><patternFill patternType="none"/></fill></fills>'
        '<borders count="1"><border/></borders>'
        '<cellXfs count="2">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>'
        '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" applyNumberFormat="1"/>'
        '</cellXfs></styleSheet>'
    ).encode("utf-8")
    entries: dict[str, bytes] = {
        "[Content_Types].xml": content_types,
        "_rels/.rels": root_rels,
        "xl/workbook.xml": workbook,
        "xl/_rels/workbook.xml.rels": wb_rels,
        "xl/styles.xml": styles,
    }
    entries.update(sheets_xml)
    if shared_strings is not None:
        entries["xl/sharedStrings.xml"] = shared_strings
    return entries


def cell_str(ref: str, text: str) -> str:
    esc = (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
    return f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{esc}</t></is></c>'


def run_trap1(repo: Path, seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    checks: list[dict[str, Any]] = []

    def intake_xlsx(raw: bytes, fname: str) -> tuple[int, dict[str, Any], float]:
        rc, res, ms, _ = run_worker(
            repo,
            "parse-intake",
            {
                "filename": fname,
                "format": "xlsx",
                "contentBase64": base64.b64encode(raw).decode("ascii"),
                "defaultCurrency": "INR",
                "amountMode": "major",
            },
        )
        return rc, res, ms

    # 1. Zip bomb (~6 MB repeated payload compressed tiny)
    bomb_body = ('<row r="1">' + cell_str("A1", "date") + "</row>" + (" " * 6_000_000)).encode("utf-8")
    bomb_sheet = (
        f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{SML_NS}"><sheetData>'.encode("utf-8")
        + bomb_body
        + b"</sheetData></worksheet>"
    )
    bomb_xlsx = make_zip(base_ooxml([(1, "Sheet1", None)], [("rId1", "worksheets/sheet1.xml", None)], {"xl/worksheets/sheet1.xml": bomb_sheet}))
    rc, res, ms = intake_xlsx(bomb_xlsx, "zipbomb.xlsx")
    ok = (not res.get("ok")) and res.get("error") == "zip_bomb_detected" and ms < 15000
    checks.append({
        "id": "zip_bomb_rejected",
        "status": "PASS" if ok else "FAIL",
        "detail": f"zip_bytes={len(bomb_xlsx)}, rc={rc}, error={res.get('error')}, ms={ms:.1f}",
    })

    # 2. XXE / entity-expansion DTD bomb in sharedStrings.xml
    xxe_ss = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE sst [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">]>'
        f'<sst xmlns="{SML_NS}"><si><t>&lol2;</t></si></sst>'
    ).encode("utf-8")
    min_sheet = (
        f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{SML_NS}"><sheetData>'
        f'<row r="1">{cell_str("A1", "date")}{cell_str("B1", "amount")}</row>'
        '</sheetData></worksheet>'
    ).encode("utf-8")
    xxe_xlsx = make_zip(base_ooxml([(1, "Sheet1", None)], [("rId1", "worksheets/sheet1.xml", None)], {"xl/worksheets/sheet1.xml": min_sheet}, shared_strings=xxe_ss))
    rc, res, ms = intake_xlsx(xxe_xlsx, "xxe.xlsx")
    ok = (not res.get("ok")) and res.get("error") == "xml_dtd_rejected"
    checks.append({
        "id": "xxe_dtd_rejected",
        "status": "PASS" if ok else "FAIL",
        "detail": f"rc={rc}, error={res.get('error')}, ms={ms:.1f}",
    })

    # 3. Path traversal / external sheet target blocked
    ext_xlsx = make_zip(base_ooxml([(1, "Sheet1", None)], [("rId1", "http://169.254.169.254/evil.xml", "External")], {"xl/worksheets/sheet1.xml": min_sheet}))
    rc, res, ms = intake_xlsx(ext_xlsx, "external_rel.xlsx")
    ok = (not res.get("ok")) and res.get("error") == "unsafe_zip_path"
    checks.append({
        "id": "external_sheet_target_blocked",
        "status": "PASS" if ok else "FAIL",
        "detail": f"rc={rc}, error={res.get('error')}, ms={ms:.1f}",
    })

    # 4. Sparse XFD1048576 bomb
    sparse_sheet = (
        f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{SML_NS}"><sheetData>'
        f'<row r="1">{cell_str("A1", "date")}{cell_str("B1", "amount")}</row>'
        '<row r="1048576"><c r="XFD1048576"><v>1</v></c></row>'
        '</sheetData></worksheet>'
    ).encode("utf-8")
    sparse_xlsx = make_zip(base_ooxml([(1, "Sheet1", None)], [("rId1", "worksheets/sheet1.xml", None)], {"xl/worksheets/sheet1.xml": sparse_sheet}))
    rc, res, ms = intake_xlsx(sparse_xlsx, "sparse_xfd.xlsx")
    ok = (not res.get("ok")) and res.get("error") in ("too_many_columns", "too_many_rows") and ms < 15000
    checks.append({
        "id": "sparse_xfd1048576_blocked",
        "status": "PASS" if ok else "FAIL",
        "detail": f"rc={rc}, error={res.get('error')}, ms={ms:.1f}",
    })

    # 5. UTF-16 XML encoding rejected
    utf16_sheet = (
        f'<?xml version="1.0" encoding="UTF-16"?><worksheet xmlns="{SML_NS}"><sheetData>'
        f'<row r="1">{cell_str("A1", "date")}{cell_str("B1", "amount")}</row></sheetData></worksheet>'
    ).encode("utf-16")
    utf16_xlsx = make_zip(base_ooxml([(1, "Sheet1", None)], [("rId1", "worksheets/sheet1.xml", None)], {"xl/worksheets/sheet1.xml": utf16_sheet}))
    rc, res, ms = intake_xlsx(utf16_xlsx, "utf16.xlsx")
    ok = (not res.get("ok")) and res.get("error") == "unsupported_xml_encoding"
    checks.append({
        "id": "utf16_xml_rejected",
        "status": "PASS" if ok else "FAIL",
        "detail": f"rc={rc}, error={res.get('error')}",
    })

    # 6. Hidden poison sheet + 19-digit UTR + formula injection + date1904 + blank formula cache
    utr_19 = str(rng.randint(10**18, 9 * 10**18))
    poison_token = f"POISON_SECRET_{rng.randint(1000, 9999)}"
    poison_sheet = (
        f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{SML_NS}"><sheetData>'
        f'<row r="1">{cell_str("A1", "date")}{cell_str("B1", "amount")}{cell_str("C1", "description")}</row>'
        f'<row r="2">{cell_str("A2", "2026-01-01")}<c r="B2"><v>999999</v></c>{cell_str("C2", poison_token)}</row>'
        '</sheetData></worksheet>'
    ).encode("utf-8")
    vis_sheet = (
        f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{SML_NS}"><sheetData>'
        f'<row r="1">{cell_str("A1", "date")}{cell_str("B1", "amount")}{cell_str("C1", "description")}{cell_str("D1", "reference")}</row>'
        f'<row r="2"><c r="A2" s="1"><v>44561</v></c><c r="B2"><v>100.50</v></c>{cell_str("C2", "=1+1")}{cell_str("D2", utr_19)}</row>'
        f'<row r="3">{cell_str("A3", "2026-01-02")}<c r="B3"><v>200.00</v></c>{cell_str("C3", " =HYPERLINK(\"http://evil\",\"x\")")}{cell_str("D3", "1.23457E+15")}</row>'
        f'<row r="4">{cell_str("A4", "2026-01-03")}<c r="B4"><f>SUM(B2:B3)</f><v></v></c>{cell_str("C4", "\t@SUM(1,2)")}{cell_str("D4", "REF-BLANK")}</row>'
        '</sheetData></worksheet>'
    ).encode("utf-8")
    mixed_xlsx = make_zip(
        base_ooxml(
            [(1, "HiddenPoison", "veryHidden"), (2, "Ledger", None)],
            [("rId1", "worksheets/sheet1.xml", None), ("rId2", "worksheets/sheet2.xml", None)],
            {"xl/worksheets/sheet1.xml": poison_sheet, "xl/worksheets/sheet2.xml": vis_sheet},
            date1904=True,
        )
    )
    rc, res, ms = intake_xlsx(mixed_xlsx, "mixed_hostile.xlsx")
    res_blob = json.dumps(res)
    poison_leaked = poison_token in res_blob
    utr_kept = utr_19 in res_blob
    date1904_ok = ("2026-01-01" in res_blob) and ("2021-12-31" not in res_blob)
    formula_risks = int(res.get("formulaRiskCount") or 0)
    ok = bool(res.get("ok")) and (not poison_leaked) and utr_kept and date1904_ok and formula_risks >= 2
    checks.append({
        "id": "hidden_sheet_utr_injection_date1904",
        "status": "PASS" if ok else "FAIL",
        "detail": (
            f"ok={res.get('ok')}, error={res.get('error')}, rows={res.get('rowCount')}, "
            f"poison_leaked={poison_leaked}, utr_kept={utr_kept}, date1904_ok={date1904_ok}, "
            f"formulaRiskCount={formula_risks}, warnings={res.get('warningCount')}"
        ),
    })

    # 7. Phantom leap day serial 60 on 1900-epoch workbook
    serial60_sheet = (
        f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{SML_NS}"><sheetData>'
        f'<row r="1">{cell_str("A1", "date")}{cell_str("B1", "amount")}{cell_str("C1", "description")}</row>'
        f'<row r="2"><c r="A2" s="1"><v>60</v></c><c r="B2"><v>10.00</v></c>{cell_str("C2", "Phantom Leap Day")}</row>'
        '</sheetData></worksheet>'
    ).encode("utf-8")
    s60_xlsx = make_zip(base_ooxml([(1, "Sheet1", None)], [("rId1", "worksheets/sheet1.xml", None)], {"xl/worksheets/sheet1.xml": serial60_sheet}, date1904=False))
    rc, res, ms = intake_xlsx(s60_xlsx, "serial60.xlsx")
    s60_blob = json.dumps(res)
    # Either quarantined/skipped with warning or rejected cleanly — must never silently fabricate "1900-02-29"
    fabricated_feb29 = "1900-02-29" in s60_blob
    ok = (not fabricated_feb29) and (res.get("error") != "worker_internal_error")
    checks.append({
        "id": "phantom_leap_day_serial_60",
        "status": "PASS" if ok else "FAIL",
        "detail": f"ok={res.get('ok')}, error={res.get('error')}, fabricated_1900_02_29={fabricated_feb29}, skipped={res.get('skippedRows')}, warnings={res.get('warningCount')}",
    })

    # 8. Safe export-xlsx round-trip structural audit
    export_payload = {
        "sheets": {
            "Reconciled": [
                ["Description", "Amount", "UTR", "Formula"],
                ["Row 1", 100, utr_19, {"formula": 'SUMIFS(B2:B3, B2:B3, ">0")', "cached": "300"}],
                ["Row 2", 200, "9876543210987654321", {"formula": "INDEX(B2:B3, MATCH(200, B2:B3, 0))", "cached": "200"}],
                ["Untrusted1", "=1+1", "1111111111111111111", "ok"],
                ["Untrusted2", '=HYPERLINK("http://evil","click")', "2222222222222222222", "ok"],
                ["Untrusted3", "\t+cmd|' /C calc'!A0", "3333333333333333333", "ok"],
            ]
        }
    }
    rc, exp_res, ms, _ = run_worker(repo, "export-xlsx", export_payload)
    exported_bytes: bytes | None = None
    if exp_res.get("ok") and exp_res.get("contentBase64"):
        exported_bytes = base64.b64decode(exp_res["contentBase64"])
        with zipfile.ZipFile(io.BytesIO(exported_bytes), "r") as zf:
            sxml = ET.fromstring(zf.read("xl/worksheets/sheet1.xml"))
            cells: dict[str, tuple[str | None, str]] = {}
            for c in sxml.iter(f"{{{SML_NS}}}c"):
                ref = c.attrib.get("r", "")
                f_el = c.find(f"{{{SML_NS}}}f")
                v_el = c.find(f"{{{SML_NS}}}v")
                is_el = c.find(f"{{{SML_NS}}}is")
                txt = "".join(t.text or "" for t in is_el.iter(f"{{{SML_NS}}}t")) if is_el is not None else (v_el.text or "" if v_el is not None else "")
                cells[ref] = (f_el.text if f_el is not None else None, txt)
        d2_ok = cells.get("D2", (None, ""))[0] is not None and "SUMIFS" in (cells["D2"][0] or "")
        d3_ok = cells.get("D3", (None, ""))[0] is not None and "INDEX" in (cells["D3"][0] or "") and "MATCH" in (cells["D3"][0] or "")
        b4_safe = cells.get("B4", (None, ""))[0] is None
        b5_safe = cells.get("B5", (None, ""))[0] is None
        b6_safe = cells.get("B6", (None, ""))[0] is None
        utr_ok = cells.get("C2", (None, ""))[1] == utr_19 and "E+" not in cells.get("C2", (None, ""))[1].upper()
        ok = d2_ok and d3_ok and b4_safe and b5_safe and b6_safe and utr_ok
        checks.append({
            "id": "export_xlsx_xml_structure",
            "status": "PASS" if ok else "FAIL",
            "detail": f"d2_sumifs={d2_ok}, d3_index_match={d3_ok}, untrusted_safe={(b4_safe, b5_safe, b6_safe)}, utr_ok={utr_ok}",
        })
    else:
        checks.append({
            "id": "export_xlsx_xml_structure",
            "status": "FAIL",
            "detail": f"export-xlsx failed: rc={rc}, error={exp_res.get('error')}",
        })

    # 9. LibreOffice Calc headless recalculation (explicit SKIP if absent)
    lo_bin = shutil.which("soffice") or shutil.which("libreoffice")
    if not lo_bin:
        checks.append({
            "id": "libreoffice_headless_recalc",
            "status": "SKIP",
            "detail": "soffice/libreoffice not found on PATH (covered in GitHub Actions Linux job)",
        })
    elif exported_bytes is None:
        checks.append({
            "id": "libreoffice_headless_recalc",
            "status": "FAIL",
            "detail": "No exported XLSX bytes available for LibreOffice recalculation",
        })
    else:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "sample.xlsx"
            out_dir = Path(td) / "out"
            out_dir.mkdir()
            src.write_bytes(exported_bytes)
            proc = subprocess.run(
                [lo_bin, "--headless", "--convert-to", "xlsx", "--outdir", str(out_dir), str(src)],
                capture_output=True, text=True, timeout=60,
            )
            recalc = out_dir / "sample.xlsx"
            if proc.returncode != 0 or not recalc.is_file():
                checks.append({
                    "id": "libreoffice_headless_recalc",
                    "status": "FAIL",
                    "detail": f"LibreOffice failed rc={proc.returncode}: {proc.stderr[:200]}",
                })
            else:
                from decimal import Decimal
                with zipfile.ZipFile(recalc, "r") as zf:
                    blob = b"".join(zf.read(n) for n in zf.namelist() if n.endswith(".xml")).decode("utf-8", errors="replace")
                    rsheet = ET.fromstring(zf.read("xl/worksheets/sheet1.xml"))
                hit_errs = [e for e in ERRORS if e in blob]
                rcells: dict[str, tuple[str | None, str]] = {}
                for c in rsheet.iter(f"{{{SML_NS}}}c"):
                    ref = c.attrib.get("r", "")
                    f_el = c.find(f"{{{SML_NS}}}f")
                    v_el = c.find(f"{{{SML_NS}}}v")
                    rcells[ref] = (f_el.text if f_el is not None else None, (v_el.text or "").strip() if v_el is not None else "")
                def _eq_dec(raw: str, target: int) -> bool:
                    try:
                        return Decimal(raw) == Decimal(target)
                    except Exception:
                        return False
                d2_val_ok = _eq_dec(rcells.get("D2", (None, ""))[1], 300)
                d3_val_ok = _eq_dec(rcells.get("D3", (None, ""))[1], 200)
                b_safe = all(rcells.get(k, (None, ""))[0] is None for k in ("B4", "B5", "B6"))
                lo_ok = (not hit_errs) and d2_val_ok and d3_val_ok and b_safe
                checks.append({
                    "id": "libreoffice_headless_recalc",
                    "status": "PASS" if lo_ok else "FAIL",
                    "detail": f"formula_errors={hit_errs}, d2={rcells.get('D2')}, d3={rcells.get('D3')}, untrusted_safe={b_safe}",
                })

    # Explicit gate: stale cached <v>, merged header, sci-notation / .0 UTR mix (no 100.00 false positive), ambiguous DD/MM vs MM/DD date
    import base64 as _b64, io as _io, os as _os, subprocess as _sp, zipfile as _zf
    _buf = _io.BytesIO()
    with _zf.ZipFile(_buf, "w", _zf.ZIP_DEFLATED) as _z:
        _z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        _z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        _z.writestr("xl/workbook.xml", '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
        _z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        _z.writestr("xl/worksheets/sheet1.xml", '''<?xml version="1.0"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>Date</t></is></c><c r="B1" t="inlineStr"><is><t>Amount</t></is></c><c r="C1" t="inlineStr"><is><t>Reference</t></is></c><c r="D1" t="inlineStr"><is><t>Description</t></is></c></row>
    <row r="2"><c r="A2" t="inlineStr"><is><t>05/06/2026</t></is></c><c r="B2" t="n"><v>100.00</v></c><c r="C2" t="inlineStr"><is><t>1.234567E+18</t></is></c><c r="D2" t="inlineStr"><is><t>SciUTR</t></is></c></row>
    <row r="3"><c r="A3" t="inlineStr"><is><t>2026-06-25</t></is></c><c r="B3" t="n"><f>100+100</f><v>999999</v></c><c r="C3" t="inlineStr"><is><t>1234567890123456.0</t></is></c><c r="D3" t="inlineStr"><is><t>StaleCache</t></is></c></row>
  </sheetData>
  <mergeCells count="1"><mergeCell ref="A1:B1"/></mergeCells>
</worksheet>''')
    _env = dict(_os.environ)
    _env["PYTHONPATH"] = str(repo / "services" / "py-worker")
    _payload = json.dumps({"filename": "edge_cases.xlsx", "format": "xlsx", "defaultCurrency": "INR", "contentBase64": _b64.b64encode(_buf.getvalue()).decode("ascii")})
    _proc = _sp.run([sys.executable, "-m", "ironledger_worker", "--mode", "parse-intake"], input=_payload, text=True, capture_output=True, env=_env, timeout=20)
    if _proc.returncode != 0:
        checks.append({"id": "stale_cache_merged_sci_utr_ambiguous_date", "status": "FAIL", "detail": _proc.stderr[:300]})
    else:
        _res = json.loads(_proc.stdout)
        _codes = [w.get("code") for w in _res.get("warnings", [])]
        _blob = json.dumps(_res)
        _ok = (
            "999999" not in _blob
            and "merged_cells_detected" in _codes
            and "merged_header_detected" in _codes
            and "ambiguous_date_quarantined" in _codes
            and _codes.count("utr_precision_loss") == 2
            and any(w.get("staleCacheIgnored") is True for w in _res.get("warnings", []))
        )
        checks.append({
            "id": "stale_cache_merged_sci_utr_ambiguous_date",
            "status": "PASS" if _ok else "FAIL",
            "detail": f"codes={sorted(set(_codes))}, utr_warns={_codes.count('utr_precision_loss')}, stale_leaked={'999999' in _blob}",
        })

    has_fail = any(c["status"] == "FAIL" for c in checks)
    has_skip = any(c["status"] == "SKIP" for c in checks)
    return {
        "trap": "trap1_excel",
        "status": "FAIL" if has_fail else ("PASS" if not has_skip else "PASS_WITH_SKIP"),
        "seed": seed,
        "checks": checks,
    }


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--target-repo", required=True)
    p.add_argument("--seed", type=int, default=20261230)
    args = p.parse_args()
    rep = run_trap1(Path(args.target_repo).resolve(), args.seed)
    print(json.dumps(rep, indent=2))
    return 1 if rep["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())