#!/usr/bin/env python3
"""Trap 7: PBIP/TMDL Static Audit + Real DAX AST Evaluator & Parity Judge.

Python 3.11+ stdlib only. Zero float arithmetic (strict Decimal).
Never dispatches or hardcodes measure values by name.
Exits 0 only when zero FAIL findings exist; exits 1 otherwise.
"""
from __future__ import annotations

import argparse
import calendar
import csv
import json
import re
import sqlite3
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal, getcontext
from pathlib import Path
from typing import Any

getcontext().prec = 28

VALID_M_TYPES = {
    "type text", "type date", "type datetime", "type datetimezone",
    "type time", "type number", "type logical", "Int64.Type",
    "Currency.Type", "Percentage.Type",
}
CRED_PATTERNS = [
    "server=", "data source=", "postgres://", "postgresql://",
    "mongodb://", "mongodb+srv://", "password=", "accountkey=",
    "-----begin ",
]
META_PREFIXES = (
    "formatString:", "lineageTag:", "displayFolder:", "description:",
    "annotation ", "isHidden", "dataCategory:", "summarizeBy:", "sourceColumn:",
    "isKey", "dataType:", "column ", "measure ", "partition ",
)
RLS_BYPASS_TOKENS = ("||", '<> ""', "<>''", "1=1", "1 = 1", "true()", "or ")


class DaxError(Exception):
    pass


class DaxSyntaxError(DaxError):
    pass


class DaxEvalError(DaxError):
    pass


# --- Lexer & AST ---

@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    pos: int


def tokenize_dax(expr: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and expr[i + 1] == "/":
            while i < n and expr[i] != "\n":
                i += 1
            continue
        if ch == '"':
            start = i
            i += 1
            buf = []
            while i < n:
                if expr[i] == '"':
                    if i + 1 < n and expr[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(expr[i])
                i += 1
            else:
                raise DaxSyntaxError(f"Unterminated string literal at pos {start}")
            tokens.append(Token("STRING", "".join(buf), start))
            continue
        if expr[i : i + 2] in ("<>", "!=", "<=", ">=", "&&", "||"):
            tokens.append(Token("OP", expr[i : i + 2], i))
            i += 2
            continue
        if ch in "=<>+-*/&":
            tokens.append(Token("OP", ch, i))
            i += 1
            continue
        if ch == "(":
            tokens.append(Token("LPAREN", ch, i))
            i += 1
            continue
        if ch == ")":
            tokens.append(Token("RPAREN", ch, i))
            i += 1
            continue
        if ch == ",":
            tokens.append(Token("COMMA", ch, i))
            i += 1
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and expr[i + 1].isdigit()):
            start = i
            has_dot = False
            while i < n and (expr[i].isdigit() or (expr[i] == "." and not has_dot)):
                if expr[i] == ".":
                    has_dot = True
                i += 1
            tokens.append(Token("NUMBER", expr[start:i], start))
            continue
        if ch == "[":
            start = i
            end = expr.find("]", i + 1)
            if end == -1:
                raise DaxSyntaxError(f"Unterminated bracket reference at pos {start}")
            tokens.append(Token("BRACKET", expr[i + 1 : end], start))
            i = end + 1
            continue
        if ch == "'":
            start = i
            end = expr.find("'", i + 1)
            if end == -1:
                raise DaxSyntaxError(f"Unterminated quoted table name at pos {start}")
            tname = expr[i + 1 : end]
            i = end + 1
            if i < n and expr[i] == "[":
                bend = expr.find("]", i + 1)
                if bend == -1:
                    raise DaxSyntaxError(f"Unterminated column reference at pos {i}")
                tokens.append(Token("TABLE_COL", f"{tname}::{expr[i + 1 : bend]}", start))
                i = bend + 1
            else:
                tokens.append(Token("IDENT", tname, start))
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (expr[i].isalnum() or expr[i] == "_"):
                i += 1
            ident = expr[start:i]
            if i < n and expr[i] == "[":
                bend = expr.find("]", i + 1)
                if bend == -1:
                    raise DaxSyntaxError(f"Unterminated column reference at pos {i}")
                tokens.append(Token("TABLE_COL", f"{ident}::{expr[i + 1 : bend]}", start))
                i = bend + 1
            else:
                tokens.append(Token("IDENT", ident, start))
            continue
        raise DaxSyntaxError(f"Unexpected character {ch!r} at pos {i} in DAX: {expr!r}")
    return tokens


@dataclass(frozen=True)
class NumberLit:
    value: Decimal


@dataclass(frozen=True)
class BoolLit:
    value: bool


@dataclass(frozen=True)
class StringLit:
    value: str


@dataclass(frozen=True)
class IdentRef:
    name: str


@dataclass(frozen=True)
class ColRef:
    table: str
    column: str


@dataclass(frozen=True)
class MeasureRef:
    name: str


@dataclass(frozen=True)
class UnaryOp:
    op: str
    operand: Any


@dataclass(frozen=True)
class BinOp:
    op: str
    left: Any
    right: Any


@dataclass(frozen=True)
class FuncCall:
    name: str
    args: tuple[Any, ...]


@dataclass(frozen=True)
class VarBlock:
    bindings: tuple[tuple[str, Any], ...]
    body: Any


class DaxParser:
    def __init__(self, tokens: list[Token], raw_expr: str) -> None:
        self.tokens = tokens
        self.raw_expr = raw_expr
        self.pos = 0

    def peek(self) -> Token | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, kind: str | None = None, value: str | None = None) -> Token:
        tok = self.peek()
        if tok is None:
            raise DaxSyntaxError(f"Unexpected end of DAX expression: {self.raw_expr!r}")
        if kind is not None and tok.kind != kind:
            raise DaxSyntaxError(
                f"Expected token {kind}, got {tok.kind}({tok.value!r}) at pos {tok.pos}"
            )
        if value is not None and tok.value.upper() != value.upper():
            raise DaxSyntaxError(
                f"Expected {value!r}, got {tok.value!r} at pos {tok.pos}"
            )
        self.pos += 1
        return tok

    def parse(self) -> Any:
        node = self.parse_expr()
        if self.peek() is not None:
            tok = self.peek()
            raise DaxSyntaxError(
                f"Unexpected trailing token {tok.kind}({tok.value!r}) at pos {tok.pos}"
            )
        return node

    def parse_expr(self) -> Any:
        tok = self.peek()
        if tok and tok.kind == "IDENT" and tok.value.upper() == "VAR":
            bindings: list[tuple[str, Any]] = []
            while True:
                t = self.peek()
                if not (t and t.kind == "IDENT" and t.value.upper() == "VAR"):
                    break
                self.consume("IDENT", "VAR")
                var_name = self.consume("IDENT").value
                self.consume("OP", "=")
                val_expr = self.parse_or()
                bindings.append((var_name, val_expr))
            self.consume("IDENT", "RETURN")
            body = self.parse_expr()
            return VarBlock(tuple(bindings), body)
        return self.parse_or()

    def parse_or(self) -> Any:
        node = self.parse_and()
        while True:
            tok = self.peek()
            if tok and ((tok.kind == "OP" and tok.value == "||") or (tok.kind == "IDENT" and tok.value.upper() == "OR")):
                self.consume()
                node = BinOp("OR", node, self.parse_and())
            else:
                break
        return node

    def parse_and(self) -> Any:
        node = self.parse_not()
        while True:
            tok = self.peek()
            if tok and ((tok.kind == "OP" and tok.value == "&&") or (tok.kind == "IDENT" and tok.value.upper() == "AND")):
                self.consume()
                node = BinOp("AND", node, self.parse_not())
            else:
                break
        return node

    def parse_not(self) -> Any:
        tok = self.peek()
        if tok and tok.kind == "IDENT" and tok.value.upper() == "NOT":
            self.consume()
            return UnaryOp("NOT", self.parse_not())
        return self.parse_cmp()

    def parse_cmp(self) -> Any:
        node = self.parse_add()
        while True:
            tok = self.peek()
            if tok and tok.kind == "OP" and tok.value in ("=", "<>", "!=", "<", "<=", ">", ">="):
                op = self.consume().value
                if op == "!=":
                    op = "<>"
                node = BinOp(op, node, self.parse_add())
            else:
                break
        return node

    def parse_add(self) -> Any:
        node = self.parse_mul()
        while True:
            tok = self.peek()
            if tok and tok.kind == "OP" and tok.value in ("+", "-", "&"):
                op = self.consume().value
                node = BinOp(op, node, self.parse_mul())
            else:
                break
        return node

    def parse_mul(self) -> Any:
        node = self.parse_unary()
        while True:
            tok = self.peek()
            if tok and tok.kind == "OP" and tok.value in ("*", "/"):
                op = self.consume().value
                node = BinOp(op, node, self.parse_unary())
            else:
                break
        return node

    def parse_unary(self) -> Any:
        tok = self.peek()
        if tok and tok.kind == "OP" and tok.value in ("+", "-"):
            op = self.consume().value
            return UnaryOp(op, self.parse_unary())
        return self.parse_primary()

    def parse_primary(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise DaxSyntaxError(f"Unexpected end of DAX expression: {self.raw_expr!r}")
        if tok.kind == "NUMBER":
            self.consume()
            return NumberLit(Decimal(tok.value))
        if tok.kind == "STRING":
            self.consume()
            return StringLit(tok.value)
        if tok.kind == "TABLE_COL":
            self.consume()
            tbl, col = tok.value.split("::", 1)
            return ColRef(tbl, col)
        if tok.kind == "BRACKET":
            self.consume()
            return MeasureRef(tok.value)
        if tok.kind == "LPAREN":
            self.consume("LPAREN")
            inner = self.parse_expr()
            self.consume("RPAREN")
            return inner
        if tok.kind == "IDENT":
            ident = self.consume().value
            nxt = self.peek()
            if nxt and nxt.kind == "LPAREN":
                self.consume("LPAREN")
                args: list[Any] = []
                if self.peek() and self.peek().kind != "RPAREN":
                    while True:
                        args.append(self.parse_expr())
                        if self.peek() and self.peek().kind == "COMMA":
                            self.consume("COMMA")
                        else:
                            break
                self.consume("RPAREN")
                return FuncCall(ident.upper(), tuple(args))
            up = ident.upper()
            if up == "TRUE":
                return BoolLit(True)
            if up == "FALSE":
                return BoolLit(False)
            return IdentRef(ident)
        raise DaxSyntaxError(f"Unexpected token {tok.kind}({tok.value!r}) at pos {tok.pos}")


def parse_dax(expr: str) -> Any:
    return DaxParser(tokenize_dax(expr), expr).parse()


# --- Context & Evaluator ---

@dataclass(frozen=True)
class Relationship:
    name: str
    from_table: str
    from_col: str
    to_table: str
    to_col: str
    cross_filtering: str


def add_months_clamped(d: date, months: int) -> date:
    total = (d.year * 12 + (d.month - 1)) + months
    yr = total // 12
    mo = (total % 12) + 1
    last_day = calendar.monthrange(yr, mo)[1]
    return date(yr, mo, min(d.day, last_day))


def compare_values(op: str, left: Any, right: Any) -> bool:
    if left is None and right is None:
        return op in ("=", "<=", ">=")
    if left is None or right is None:
        return op == "<>"
    if op == "=":
        return left == right
    if op == "<>":
        return left != right
    if op == "<":
        return left < right
    if op == "<=":
        return left <= right
    if op == ">":
        return left > right
    if op == ">=":
        return left >= right
    raise DaxEvalError(f"Unsupported comparison operator: {op}")


def to_decimal_or_zero(val: Any) -> Decimal:
    if val is None:
        return Decimal(0)
    if isinstance(val, Decimal):
        return val
    if isinstance(val, bool):
        return Decimal(1 if val else 0)
    if isinstance(val, int):
        return Decimal(val)
    raise DaxEvalError(f"Cannot coerce value to Decimal: {val!r}")


class DaxEvaluator:
    def __init__(
        self,
        tables: dict[str, list[dict[str, Any]]],
        relationships: list[Relationship],
        measures: dict[str, str],
    ) -> None:
        self.tables = tables
        self.relationships = relationships
        self.measures = measures
        self.parsed_measures: dict[str, Any] = {
            name: parse_dax(expr) for name, expr in measures.items()
        }

    def filtered_rows(
        self,
        table: str,
        ctx_filters: dict[tuple[str, str], frozenset[Any]],
        row_masks: dict[str, frozenset[int]],
        _seen: frozenset[str] = frozenset(),
    ) -> list[dict[str, Any]]:
        if table not in self.tables:
            raise DaxEvalError(f"Unknown table: {table}")
        if table in _seen:
            raise DaxEvalError(f"Cyclic relationship detected involving table {table}")
        rows = self.tables[table]
        if table in row_masks:
            mask = row_masks[table]
            indexed = [(idx, r) for idx, r in enumerate(rows) if idx in mask]
        else:
            indexed = list(enumerate(rows))

        # Apply direct column filters on this table
        direct = [(col, allowed) for (t, col), allowed in ctx_filters.items() if t == table]
        for col, allowed in direct:
            indexed = [(idx, r) for idx, r in indexed if r.get(col) in allowed]

        # Propagate oneDirection relationships: to_table -> from_table
        for rel in self.relationships:
            if rel.from_table != table:
                continue
            if rel.cross_filtering not in ("oneDirection", "bothDirections"):
                continue
            to_has_filter = (
                any(t == rel.to_table for (t, _) in ctx_filters)
                or rel.to_table in row_masks
                or self._ancestor_has_filter(rel.to_table, ctx_filters, row_masks, _seen | {table})
            )
            if not to_has_filter:
                continue
            dim_rows = self.filtered_rows(rel.to_table, ctx_filters, row_masks, _seen | {table})
            allowed_keys = {r[rel.to_col] for r in dim_rows}
            indexed = [(idx, r) for idx, r in indexed if r.get(rel.from_col) in allowed_keys]

        return [r for _, r in indexed]

    def _ancestor_has_filter(
        self,
        table: str,
        ctx_filters: dict[tuple[str, str], frozenset[Any]],
        row_masks: dict[str, frozenset[int]],
        _seen: frozenset[str],
    ) -> bool:
        if table in _seen:
            return False
        for rel in self.relationships:
            if rel.from_table == table:
                if (
                    any(t == rel.to_table for (t, _) in ctx_filters)
                    or rel.to_table in row_masks
                    or self._ancestor_has_filter(rel.to_table, ctx_filters, row_masks, _seen | {table})
                ):
                    return True
        return False

    def _active_dates(
        self,
        table: str,
        col: str,
        ctx_filters: dict[tuple[str, str], frozenset[Any]],
        row_masks: dict[str, frozenset[int]],
    ) -> list[date]:
        rows = self.filtered_rows(table, ctx_filters, row_masks)
        return sorted({r[col] for r in rows if isinstance(r.get(col), date)})

    def _all_dates(self, table: str, col: str) -> set[date]:
        return {r[col] for r in self.tables[table] if isinstance(r.get(col), date)}

    def _compute_dateadd(
        self,
        table: str,
        col: str,
        offset: int,
        interval: str,
        ctx_filters: dict[tuple[str, str], frozenset[Any]],
        row_masks: dict[str, frozenset[int]],
    ) -> frozenset[date]:
        active = self._active_dates(table, col, ctx_filters, row_masks)
        base_dates = self._all_dates(table, col)
        if not active:
            return frozenset()
        iv = interval.upper()
        shifted: set[date] = set()
        if iv == "MONTH":
            # Match Power BI full-month expansion when all days of a month are selected
            by_ym: dict[tuple[int, int], set[date]] = {}
            for d in base_dates:
                by_ym.setdefault((d.year, d.month), set()).add(d)
            active_by_ym: dict[tuple[int, int], set[date]] = {}
            for d in active:
                active_by_ym.setdefault((d.year, d.month), set()).add(d)
            for (yr, mo), sel_days in active_by_ym.items():
                target_first = add_months_clamped(date(yr, mo, 1), offset)
                ty, tm = target_first.year, target_first.month
                if sel_days == by_ym.get((yr, mo), set()):
                    shifted.update(by_ym.get((ty, tm), set()))
                else:
                    for d in sel_days:
                        cand = add_months_clamped(d, offset)
                        if cand in base_dates:
                            shifted.add(cand)
        elif iv == "DAY":
            for d in active:
                cand = d + timedelta(days=offset)
                if cand in base_dates:
                    shifted.add(cand)
        elif iv == "YEAR":
            for d in active:
                cand = add_months_clamped(d, offset * 12)
                if cand in base_dates:
                    shifted.add(cand)
        elif iv == "QUARTER":
            for d in active:
                cand = add_months_clamped(d, offset * 3)
                if cand in base_dates:
                    shifted.add(cand)
        else:
            raise DaxEvalError(f"Unsupported DATEADD interval: {interval}")
        return frozenset(shifted)

    def _compute_datesytd(
        self,
        table: str,
        col: str,
        ctx_filters: dict[tuple[str, str], frozenset[Any]],
        row_masks: dict[str, frozenset[int]],
    ) -> frozenset[date]:
        active = self._active_dates(table, col, ctx_filters, row_masks)
        if not active:
            return frozenset()
        max_d = max(active)
        start_d = date(max_d.year, 1, 1)
        return frozenset(d for d in self._all_dates(table, col) if start_d <= d <= max_d)

    def eval_measure(
        self,
        name: str,
        ctx_filters: dict[tuple[str, str], frozenset[Any]] | None = None,
        row_masks: dict[str, frozenset[int]] | None = None,
    ) -> Any:
        if name not in self.parsed_measures:
            raise DaxEvalError(f"Measure not found in parsed TMDL: {name}")
        return self.eval_node(
            self.parsed_measures[name],
            dict(ctx_filters or {}),
            dict(row_masks or {}),
            {},
            None,
            frozenset([name]),
        )

    def eval_node(
        self,
        node: Any,
        ctx_filters: dict[tuple[str, str], frozenset[Any]],
        row_masks: dict[str, frozenset[int]],
        env: dict[str, Any],
        row_ctx: tuple[str, dict[str, Any]] | None,
        visiting: frozenset[str],
    ) -> Any:
        if isinstance(node, NumberLit):
            return node.value
        if isinstance(node, BoolLit):
            return node.value
        if isinstance(node, StringLit):
            return node.value
        if isinstance(node, IdentRef):
            if node.name in env:
                return env[node.name]
            raise DaxEvalError(f"Unbound identifier in DAX expression: {node.name}")
        if isinstance(node, ColRef):
            if row_ctx and row_ctx[0] == node.table:
                return row_ctx[1].get(node.column)
            raise DaxEvalError(
                f"Column reference {node.table}[{node.column}] evaluated outside row context"
            )
        if isinstance(node, MeasureRef):
            if node.name in visiting:
                raise DaxEvalError(f"Circular measure reference detected: {node.name}")
            if node.name not in self.parsed_measures:
                raise DaxEvalError(f"Unknown measure reference: [{node.name}]")
            return self.eval_node(
                self.parsed_measures[node.name],
                ctx_filters,
                row_masks,
                {},
                None,
                visiting | {node.name},
            )
        if isinstance(node, VarBlock):
            local_env = dict(env)
            for k, v_expr in node.bindings:
                local_env[k] = self.eval_node(v_expr, ctx_filters, row_masks, local_env, row_ctx, visiting)
            return self.eval_node(node.body, ctx_filters, row_masks, local_env, row_ctx, visiting)
        if isinstance(node, UnaryOp):
            val = self.eval_node(node.operand, ctx_filters, row_masks, env, row_ctx, visiting)
            if node.op == "+":
                return to_decimal_or_zero(val)
            if node.op == "-":
                return -to_decimal_or_zero(val)
            if node.op == "NOT":
                return not bool(val)
            raise DaxEvalError(f"Unsupported unary op: {node.op}")
        if isinstance(node, BinOp):
            lv = self.eval_node(node.left, ctx_filters, row_masks, env, row_ctx, visiting)
            rv = self.eval_node(node.right, ctx_filters, row_masks, env, row_ctx, visiting)
            if node.op == "+":
                return to_decimal_or_zero(lv) + to_decimal_or_zero(rv)
            if node.op == "-":
                return to_decimal_or_zero(lv) - to_decimal_or_zero(rv)
            if node.op == "*":
                if lv is None or rv is None:
                    return None
                return to_decimal_or_zero(lv) * to_decimal_or_zero(rv)
            if node.op == "/":
                den = to_decimal_or_zero(rv)
                if den == 0:
                    return None
                return to_decimal_or_zero(lv) / den
            if node.op == "&":
                return f"{'' if lv is None else lv}{'' if rv is None else rv}"
            if node.op == "AND":
                return bool(lv) and bool(rv)
            if node.op == "OR":
                return bool(lv) or bool(rv)
            if node.op in ("=", "<>", "<", "<=", ">", ">="):
                return compare_values(node.op, lv, rv)
            raise DaxEvalError(f"Unsupported binary op: {node.op}")
        if isinstance(node, FuncCall):
            return self._eval_func(node, ctx_filters, row_masks, env, row_ctx, visiting)
        raise DaxEvalError(f"Unsupported AST node: {type(node).__name__}")

    def _eval_func(
        self,
        node: FuncCall,
        ctx_filters: dict[tuple[str, str], frozenset[Any]],
        row_masks: dict[str, frozenset[int]],
        env: dict[str, Any],
        row_ctx: tuple[str, dict[str, Any]] | None,
        visiting: frozenset[str],
    ) -> Any:
        fn = node.name
        args = node.args

        if fn == "TRUE":
            return True
        if fn == "FALSE":
            return False
        if fn == "BLANK":
            return None
        if fn == "SUM":
            if len(args) != 1 or not isinstance(args[0], ColRef):
                raise DaxEvalError("SUM requires exactly one table[column] argument")
            colref = args[0]
            rows = self.filtered_rows(colref.table, ctx_filters, row_masks)
            if not rows:
                return None
            return sum((to_decimal_or_zero(r[colref.column]) for r in rows), Decimal(0))
        if fn == "SUMX":
            if len(args) != 2 or not isinstance(args[0], IdentRef):
                raise DaxEvalError("SUMX requires (table, expr)")
            tname = args[0].name
            rows = self.filtered_rows(tname, ctx_filters, row_masks)
            if not rows:
                return None
            total = Decimal(0)
            for r in rows:
                total += to_decimal_or_zero(
                    self.eval_node(args[1], ctx_filters, row_masks, env, (tname, r), visiting)
                )
            return total
        if fn == "COUNTROWS":
            if len(args) != 1 or not isinstance(args[0], IdentRef):
                raise DaxEvalError("COUNTROWS requires a single table name argument")
            return Decimal(len(self.filtered_rows(args[0].name, ctx_filters, row_masks)))
        if fn == "DISTINCTCOUNT":
            if len(args) != 1 or not isinstance(args[0], ColRef):
                raise DaxEvalError("DISTINCTCOUNT requires table[column]")
            rows = self.filtered_rows(args[0].table, ctx_filters, row_masks)
            return Decimal(len({r[args[0].column] for r in rows}))
        if fn == "DIVIDE":
            if len(args) not in (2, 3):
                raise DaxEvalError("DIVIDE requires 2 or 3 arguments")
            num = self.eval_node(args[0], ctx_filters, row_masks, env, row_ctx, visiting)
            den = self.eval_node(args[1], ctx_filters, row_masks, env, row_ctx, visiting)
            alt = (
                self.eval_node(args[2], ctx_filters, row_masks, env, row_ctx, visiting)
                if len(args) == 3
                else None
            )
            if den is None or to_decimal_or_zero(den) == 0:
                return alt
            if num is None:
                return Decimal(0)
            return to_decimal_or_zero(num) / to_decimal_or_zero(den)
        if fn == "IF":
            if len(args) not in (2, 3):
                raise DaxEvalError("IF requires 2 or 3 arguments")
            cond = self.eval_node(args[0], ctx_filters, row_masks, env, row_ctx, visiting)
            if cond:
                return self.eval_node(args[1], ctx_filters, row_masks, env, row_ctx, visiting)
            if len(args) == 3:
                return self.eval_node(args[2], ctx_filters, row_masks, env, row_ctx, visiting)
            return None
        if fn == "COALESCE":
            for a in args:
                val = self.eval_node(a, ctx_filters, row_masks, env, row_ctx, visiting)
                if val is not None:
                    return val
            return None
        if fn == "ABS":
            if len(args) != 1:
                raise DaxEvalError("ABS requires 1 argument")
            v = self.eval_node(args[0], ctx_filters, row_masks, env, row_ctx, visiting)
            return None if v is None else abs(to_decimal_or_zero(v))
        if fn == "TOTALYTD":
            if len(args) != 2 or not isinstance(args[1], ColRef):
                raise DaxEvalError("TOTALYTD requires (expr, date_table[date_col])")
            colref = args[1]
            ytd_dates = self._compute_datesytd(colref.table, colref.column, ctx_filters, row_masks)
            new_filters = dict(ctx_filters)
            new_filters[(colref.table, colref.column)] = ytd_dates
            return self.eval_node(args[0], new_filters, row_masks, env, None, visiting)
        if fn == "CALCULATE":
            if not args:
                raise DaxEvalError("CALCULATE requires at least 1 argument")
            new_filters = dict(ctx_filters)
            new_masks = dict(row_masks)
            for fa in args[1:]:
                if isinstance(fa, FuncCall) and fa.name in ("ALL", "REMOVEFILTERS"):
                    if not fa.args:
                        new_filters.clear()
                        new_masks.clear()
                    else:
                        for target in fa.args:
                            if isinstance(target, IdentRef):
                                new_filters = {k: v for k, v in new_filters.items() if k[0] != target.name}
                                new_masks.pop(target.name, None)
                            elif isinstance(target, ColRef):
                                new_filters.pop((target.table, target.column), None)
                            else:
                                raise DaxEvalError(f"Unsupported {fa.name} argument: {target}")
                elif isinstance(fa, FuncCall) and fa.name == "DATEADD":
                    if len(fa.args) != 3 or not isinstance(fa.args[0], ColRef):
                        raise DaxEvalError("DATEADD requires (date_col, offset, interval)")
                    dref = fa.args[0]
                    offset_val = int(
                        to_decimal_or_zero(
                            self.eval_node(fa.args[1], ctx_filters, row_masks, env, row_ctx, visiting)
                        )
                    )
                    iv_node = fa.args[2]
                    if isinstance(iv_node, (IdentRef, StringLit)):
                        interval = iv_node.name if isinstance(iv_node, IdentRef) else iv_node.value
                    else:
                        raise DaxEvalError(f"Unsupported DATEADD interval node: {iv_node}")
                    new_filters[(dref.table, dref.column)] = self._compute_dateadd(
                        dref.table, dref.column, offset_val, interval, ctx_filters, row_masks
                    )
                elif isinstance(fa, FuncCall) and fa.name == "DATESYTD":
                    if len(fa.args) != 1 or not isinstance(fa.args[0], ColRef):
                        raise DaxEvalError("DATESYTD requires (date_col)")
                    dref = fa.args[0]
                    new_filters[(dref.table, dref.column)] = self._compute_datesytd(
                        dref.table, dref.column, ctx_filters, row_masks
                    )
                elif isinstance(fa, FuncCall) and fa.name == "FILTER":
                    if len(fa.args) != 2 or not isinstance(fa.args[0], IdentRef):
                        raise DaxEvalError("FILTER requires (table, predicate)")
                    tname = fa.args[0].name
                    cur_rows = self.filtered_rows(tname, ctx_filters, row_masks)
                    cur_ids = {id(r) for r in cur_rows}
                    matched = frozenset(
                        idx
                        for idx, r in enumerate(self.tables[tname])
                        if id(r) in cur_ids
                        and bool(self.eval_node(fa.args[1], ctx_filters, row_masks, env, (tname, r), visiting))
                    )
                    new_masks[tname] = matched
                elif isinstance(fa, BinOp) and fa.op in ("=", "<>", "<", "<=", ">", ">=") and isinstance(fa.left, ColRef):
                    cref = fa.left
                    rhs_val = self.eval_node(fa.right, ctx_filters, row_masks, env, row_ctx, visiting)
                    allowed_vals = frozenset(
                        r.get(cref.column)
                        for r in self.tables[cref.table]
                        if compare_values(fa.op, r.get(cref.column), rhs_val)
                    )
                    new_filters[(cref.table, cref.column)] = allowed_vals
                else:
                    raise DaxEvalError(f"Unsupported CALCULATE filter argument: {fa}")
            return self.eval_node(args[0], new_filters, new_masks, env, None, visiting)

        raise DaxEvalError(f"Unsupported DAX function: {fn}")


# --- TMDL & CSV Loaders ---

def parse_tmdl_measures(tables_dir: Path) -> dict[str, str]:
    measures: dict[str, str] = {}
    for t_path in sorted(tables_dir.glob("*.tmdl")):
        lines = t_path.read_text(encoding="utf-8").replace("\r\n", "\n").splitlines()
        i = 0
        while i < len(lines):
            m = re.match(r"^([ \t]*)measure\s+(?:'([^']+)'|([^\s=]+))\s*=\s*(.*)$", lines[i])
            if not m:
                i += 1
                continue
            base_indent = len(m.group(1).expandtabs(4))
            name = m.group(2) or m.group(3)
            first = m.group(4).strip()
            expr_lines: list[str] = []
            if first.startswith("```"):
                rest = first[3:]
                if rest.endswith("```") and len(rest) >= 3:
                    expr_lines.append(rest[:-3])
                    i += 1
                else:
                    if rest:
                        expr_lines.append(rest)
                    i += 1
                    while i < len(lines):
                        s = lines[i].strip()
                        if s == "```":
                            i += 1
                            break
                        expr_lines.append(lines[i])
                        i += 1
            else:
                if first:
                    expr_lines.append(first)
                i += 1
                while i < len(lines):
                    raw = lines[i]
                    if not raw.strip():
                        i += 1
                        continue
                    indent = len(raw[: len(raw) - len(raw.lstrip(" \t"))].expandtabs(4))
                    stripped = raw.strip()
                    if indent <= base_indent or stripped.startswith(META_PREFIXES):
                        break
                    expr_lines.append(stripped)
                    i += 1
            measures[name] = "\n".join(expr_lines).strip()
    return measures


def parse_relationships(rel_path: Path) -> list[Relationship]:
    text = rel_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    rels: list[Relationship] = []
    for block in re.split(r"(?m)^relationship\s+", text)[1:]:
        blines = [l.strip() for l in block.splitlines() if l.strip()]
        rname = blines[0]
        from_col = next((l.split("fromColumn:", 1)[1].strip() for l in blines if l.startswith("fromColumn:")), "")
        to_col = next((l.split("toColumn:", 1)[1].strip() for l in blines if l.startswith("toColumn:")), "")
        cfb = next((l.split("crossFilteringBehavior:", 1)[1].strip() for l in blines if l.startswith("crossFilteringBehavior:")), "oneDirection")
        ft, fc = from_col.split(".", 1)
        tt, tc = to_col.split(".", 1)
        rels.append(Relationship(rname, ft, fc, tt, tc, cfb))
    return rels


def parse_table_columns(tables_dir: Path) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for p in sorted(tables_dir.glob("*.tmdl")):
        txt = p.read_text(encoding="utf-8").replace("\r\n", "\n")
        cols: dict[str, str] = {}
        for m in re.finditer(r"(?m)^[ \t]+column\s+(\w+)\s*\n((?:[ \t]{2,}.*\n?)*)", txt):
            cname = m.group(1)
            body = m.group(2)
            dm = re.search(r"dataType:\s*([^\n]+)", body)
            if dm:
                cols[cname] = dm.group(1).strip()
        out[p.stem] = cols
    return out


def typed_csv_load(path: Path, col_types: dict[str, str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", newline="") as fh:
        for raw in csv.DictReader(fh):
            row: dict[str, Any] = {}
            for k, v in raw.items():
                dt = col_types.get(k, "string").lower()
                if dt == "int64":
                    row[k] = Decimal(v)
                elif dt == "boolean":
                    lv = v.strip().lower()
                    if lv not in ("true", "false"):
                        raise ValueError(f"Invalid boolean {v!r} in {path.name}.{k}")
                    row[k] = lv == "true"
                elif dt == "datetime":
                    row[k] = date.fromisoformat(v[:10])
                else:
                    row[k] = v
            rows.append(row)
    return rows


def add_finding(findings: list[dict[str, Any]], severity: str, rule: str, detail: str) -> None:
    findings.append({"severity": severity, "rule": rule, "detail": detail})


def decimal_eq(a: Any, b: Any) -> bool:
    if a is None and b is None:
        return True
    if a is None or b is None:
        return False
    return Decimal(a) == Decimal(b)


def run_judge(target_repo: Path) -> dict[str, Any]:
    bi_dir = target_repo / "bi"
    def_dir = bi_dir / "IronLedgerOmega.SemanticModel" / "definition"
    tables_dir = def_dir / "tables"
    roles_dir = def_dir / "roles"
    fixtures_dir = bi_dir / "fixtures"

    findings: list[dict[str, Any]] = []
    static_checks: list[dict[str, Any]] = []
    parity_checks: list[dict[str, Any]] = []

    if not def_dir.is_dir() or not fixtures_dir.is_dir():
        add_finding(findings, "FAIL", "missing_bi_structure", f"Missing {def_dir} or {fixtures_dir}")
        return {
            "status": "FAIL",
            "static_checks": static_checks,
            "measures_parsed": 0,
            "parity_checks": parity_checks,
            "findings": findings,
        }

    # 1. BOM + credential scan across all TMDL/PBIP/PBISM files
    bom_hits = []
    cred_hits = []
    for p in sorted(bi_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in (".tmdl", ".pbip", ".pbism"):
            continue
        raw = p.read_bytes()
        rel = p.relative_to(target_repo).as_posix()
        if raw.startswith(b"\xef\xbb\xbf"):
            bom_hits.append(rel)
            add_finding(findings, "FAIL", "tmdl_utf8_bom", rel)
        low = raw.decode("utf-8", errors="replace").lower()
        for pat in CRED_PATTERNS:
            if pat in low:
                cred_hits.append(f"{rel}:{pat}")
                add_finding(findings, "FAIL", "tmdl_hardcoded_credential", f"{rel} contains {pat!r}")
    static_checks.append({
        "id": "bom_and_credentials",
        "status": "PASS" if not (bom_hits or cred_hits) else "FAIL",
        "detail": f"bom_hits={bom_hits}, cred_hits={cred_hits}",
    })

    # 2. model.tmdl <-> tables/*.tmdl bijection
    model_txt = (def_dir / "model.tmdl").read_text(encoding="utf-8")
    ref_tables = set(re.findall(r"(?m)^ref table\s+(\w+)", model_txt))
    disk_tables = {p.stem for p in tables_dir.glob("*.tmdl")}
    missing_tbls = sorted(ref_tables - disk_tables)
    orphan_tbls = sorted(disk_tables - ref_tables)
    for t in missing_tbls:
        add_finding(findings, "FAIL", "model_missing_table", t)
    for t in orphan_tbls:
        add_finding(findings, "FAIL", "model_orphan_table", t)
    static_checks.append({
        "id": "model_table_bijection",
        "status": "PASS" if not (missing_tbls or orphan_tbls) else "FAIL",
        "detail": f"tables={sorted(disk_tables)}",
    })

    # 3. Table columns, Power Query M strict text types, no Table.Buffer
    table_cols = parse_table_columns(tables_dir)
    m_issues = []
    for t_path in sorted(tables_dir.glob("*.tmdl")):
        txt = t_path.read_text(encoding="utf-8")
        tname = t_path.stem
        if "Table.Buffer(" in txt:
            m_issues.append(f"{tname}:Table.Buffer")
            add_finding(findings, "FAIL", "m_table_buffer", f"{t_path.name} uses Table.Buffer(")
        if tname == "dim_date" and "dataCategory: Time" not in txt:
            m_issues.append("dim_date:missing_Time_category")
            add_finding(findings, "FAIL", "dim_date_category", "dim_date missing dataCategory: Time")
        for cname, dtype in table_cols[tname].items():
            if (cname == "utr_reference" or cname.endswith("_id")) and dtype.lower() != "string":
                m_issues.append(f"{tname}.{cname}:{dtype}")
                add_finding(findings, "FAIL", "tmdl_id_not_string", f"{tname}.{cname} dataType={dtype}")
        for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*([^}]+?)\s*\}', txt):
            cn, mtype = m.group(1), m.group(2).strip()
            if mtype not in VALID_M_TYPES:
                m_issues.append(f"{tname}.{cn}:invalid_m_type:{mtype}")
                add_finding(findings, "FAIL", "m_invalid_type", f"{tname}.{cn} -> {mtype}")
            if (cn == "utr_reference" or cn.endswith("_id")) and mtype != "type text":
                m_issues.append(f"{tname}.{cn}:m_not_text:{mtype}")
                add_finding(findings, "FAIL", "m_id_not_text", f"{tname}.{cn} -> {mtype}")
    static_checks.append({
        "id": "m_types_and_buffer_guard",
        "status": "PASS" if not m_issues else "FAIL",
        "detail": f"issues={m_issues}",
    })

    # 4. Relationships check (oneDirection only + declared columns)
    rels = parse_relationships(def_dir / "relationships.tmdl")
    rel_issues = []
    for r in rels:
        if r.cross_filtering != "oneDirection":
            rel_issues.append(f"{r.name}:{r.cross_filtering}")
            add_finding(findings, "FAIL", "rel_not_one_direction", f"{r.name}={r.cross_filtering}")
        for tbl, col in ((r.from_table, r.from_col), (r.to_table, r.to_col)):
            if tbl not in table_cols or col not in table_cols[tbl]:
                rel_issues.append(f"{r.name}:missing_{tbl}.{col}")
                add_finding(findings, "FAIL", "rel_undeclared_column", f"{r.name} -> {tbl}.{col}")
    static_checks.append({
        "id": "relationships_one_direction",
        "status": "PASS" if not rel_issues else "FAIL",
        "detail": f"count={len(rels)}, issues={rel_issues}",
    })

    # 5. RLS check (tenant filter on dim_tenant + reachability to fact tables)
    rls_ok = False
    rls_issues = []
    for rp in sorted(roles_dir.glob("*.tmdl")) if roles_dir.is_dir() else []:
        rtxt = rp.read_text(encoding="utf-8")
        if "tablePermission dim_tenant" in rtxt and "USERPRINCIPALNAME()" in rtxt:
            low = rtxt.lower()
            bad = [tok for tok in RLS_BYPASS_TOKENS if tok in low]
            if bad:
                rls_issues.append(f"{rp.name}:bypass={bad}")
                add_finding(findings, "FAIL", "rls_bypass_token", f"{rp.name}: {bad}")
            else:
                rls_ok = True
    fact_tables = sorted(t for t in table_cols if t.startswith("fact_"))
    for ft in fact_tables:
        if not any(r.from_table == ft and r.to_table == "dim_tenant" and r.cross_filtering == "oneDirection" for r in rels):
            rls_issues.append(f"{ft}:no_rls_path_to_dim_tenant")
            add_finding(findings, "FAIL", "rls_unreachable_fact", f"{ft} lacks oneDirection FK to dim_tenant")
    static_checks.append({
        "id": "tenant_rls_and_propagation",
        "status": "PASS" if (rls_ok and not rls_issues) else "FAIL",
        "detail": f"facts_covered={fact_tables}, issues={rls_issues}, note=USERPRINCIPALNAME mapped to tenant_id",
    })

    # 6. Load fixtures with typed schema + dim_date contiguity + UTR + FK integrity
    tables: dict[str, list[dict[str, Any]]] = {}
    for tname, cols in sorted(table_cols.items()):
        csv_path = fixtures_dir / f"{tname}.csv"
        if not csv_path.is_file():
            add_finding(findings, "FAIL", "missing_fixture_csv", csv_path.name)
            continue
        tables[tname] = typed_csv_load(csv_path, cols)

    date_issues = []
    non_iso_ist_count = 0
    dim_dates = tables.get("dim_date", [])
    prev_d: date | None = None
    for row in dim_dates:
        d = row["date_value"]
        if prev_d and (d - prev_d).days != 1:
            date_issues.append(f"gap_at_{d}")
        s1900 = int(row["excel_serial_1900"])
        s1904 = int(row["excel_serial_1904"])
        if s1900 != (d - date(1899, 12, 30)).days:
            date_issues.append(f"serial1900_bad_{d}")
        if s1904 != (d - date(1904, 1, 1)).days:
            date_issues.append(f"serial1904_bad_{d}")
        if s1900 - s1904 != 1462:
            date_issues.append(f"epoch_delta_bad_{d}")
        utc_ts = row.get("utc_timestamp", "")
        ist_ts = row.get("ist_timestamp", "")
        if utc_ts and ist_ts:
            try:
                du = datetime.fromisoformat(utc_ts.replace("Z", "+00:00"))
                if ist_ts.endswith("IST"):
                    non_iso_ist_count += 1
                    ist_norm = ist_ts[:-3] + "+05:30"
                else:
                    ist_norm = ist_ts.replace("Z", "+00:00")
                di = datetime.fromisoformat(ist_norm)
                if du.tzinfo and di.tzinfo:
                    if di != du or di.utcoffset() != timedelta(hours=5, minutes=30):
                        date_issues.append(f"tz_mismatch_{d}")
                elif (di - du) != timedelta(hours=5, minutes=30):
                    date_issues.append(f"tz_offset_mismatch_{d}")
            except ValueError:
                date_issues.append(f"tz_parse_err_{d}")
        prev_d = d
    for di_err in date_issues:
        add_finding(findings, "FAIL", "dim_date_integrity", di_err)
    if non_iso_ist_count > 0:
        add_finding(
            findings,
            "WARN",
            "dim_date_non_iso_ist_suffix",
            f"{non_iso_ist_count} rows use non-ISO 'IST' suffix instead of '+05:30' in dim_date.csv",
        )
    static_checks.append({
        "id": "dim_date_contiguity_and_epochs",
        "status": "PASS" if (len(dim_dates) > 1 and not date_issues) else "FAIL",
        "detail": f"rows={len(dim_dates)}, non_iso_ist_rows={non_iso_ist_count}, issues={date_issues[:5]}",
    })

    utr_issues = []
    for row in tables.get("fact_settlements", []):
        utr = str(row["utr_reference"])
        if not re.fullmatch(r"\d{16,22}", utr):
            utr_issues.append(utr)
            add_finding(findings, "FAIL", "bad_utr_format", utr)
    fk_issues = []
    for r in rels:
        if r.from_table in tables and r.to_table in tables:
            valid_keys = {row[r.to_col] for row in tables[r.to_table]}
            for row in tables[r.from_table]:
                if row[r.from_col] not in valid_keys:
                    fk_issues.append(f"{r.name}:{row[r.from_col]}")
                    add_finding(findings, "FAIL", "fixture_fk_orphan", f"{r.name} value {row[r.from_col]!r}")
    static_checks.append({
        "id": "utr_and_fk_integrity",
        "status": "PASS" if not (utr_issues or fk_issues) else "FAIL",
        "detail": f"utr_issues={utr_issues}, fk_issues={fk_issues}",
    })

    # 7. Parse ALL TMDL measures with real lexer/parser & lint raw expressions
    measures = parse_tmdl_measures(tables_dir)
    parse_issues = []
    for mname, mexpr in measures.items():
        if re.fullmatch(r"\s*(TRUE|FALSE|0|0\.0|1|1\.0)\s*", mexpr, re.IGNORECASE):
            parse_issues.append(f"{mname}:hardcoded_placeholder")
            add_finding(findings, "FAIL", "dax_placeholder_measure", f"{mname} = {mexpr}")
        if "/" in mexpr and "DIVIDE(" not in mexpr.upper():
            parse_issues.append(f"{mname}:bare_division")
            add_finding(findings, "FAIL", "dax_bare_division", f"{mname} = {mexpr}")
    evaluator: DaxEvaluator | None = None
    try:
        evaluator = DaxEvaluator(tables, rels, measures)
    except DaxError as exc:
        parse_issues.append(str(exc))
        add_finding(findings, "FAIL", "dax_parse_error", str(exc))

    static_checks.append({
        "id": "dax_ast_parse_all_measures",
        "status": "PASS" if (measures and not parse_issues) else "FAIL",
        "detail": f"parsed={len(measures)}, names={sorted(measures.keys())}",
    })

    # 8. Evaluator anti-cheat mutation self-test
    if evaluator is not None:
        mut_ok = True
        mut_errs = []
        mutated = dict(measures)
        mutated["Total Settlements Minor"] = "SUM(fact_settlements[fee_minor])"
        mutated["Settlement Success Rate"] = "DIVIDE(1, 4, 0)"
        mutated["Net Settlement Minor"] = "[Total Settlements Minor] + [Total Fees Minor]"
        mut_eval = DaxEvaluator(tables, rels, mutated)
        if mut_eval.eval_measure("Total Settlements Minor") != Decimal(85000):
            mut_ok = False
            mut_errs.append("fee_sum_mutation_failed")
        if mut_eval.eval_measure("Settlement Success Rate") != Decimal("0.25"):
            mut_ok = False
            mut_errs.append("rate_mutation_failed")
        if mut_eval.eval_measure("Net Settlement Minor") != Decimal(170000):
            mut_ok = False
            mut_errs.append("net_mutation_failed")
        try:
            DaxEvaluator(tables, rels, {"Bad": "UNKNOWN_DAX_FN(1)"}).eval_measure("Bad")
            mut_ok = False
            mut_errs.append("unknown_fn_did_not_fail")
        except DaxEvalError:
            pass
        if not mut_ok:
            add_finding(findings, "FAIL", "judge_evaluator_selftest", str(mut_errs))
        parity_checks.append({
            "id": "evaluator_mutation_selftest",
            "status": "PASS" if mut_ok else "FAIL",
            "detail": f"errs={mut_errs}",
        })

    # 9. Independent SQLite reference parity across Global, Tenant RLS, Channel & Month contexts
    if evaluator is not None:
        conn = sqlite3.connect(":memory:")
        conn.execute(
            "CREATE TABLE fs (tenant_id TEXT, channel_id TEXT, date_key INTEGER, "
            "amount_minor INTEGER, fee_minor INTEGER, is_censored INTEGER)"
        )
        conn.execute(
            "CREATE TABLE fp (tenant_id TEXT, date_key INTEGER, amount_minor INTEGER)"
        )
        for s in tables["fact_settlements"]:
            conn.execute(
                "INSERT INTO fs VALUES (?, ?, ?, ?, ?, ?)",
                (
                    s["tenant_id"], s["channel_id"], int(s["date_key"]),
                    int(s["amount_minor"]), int(s["fee_minor"]), 1 if s["is_censored"] else 0,
                ),
            )
        for p in tables["fact_journal_postings"]:
            conn.execute(
                "INSERT INTO fp VALUES (?, ?, ?)",
                (p["tenant_id"], int(p["date_key"]), int(p["amount_minor"])),
            )

        def sql_ref(
            tenant: str | None = None,
            channel: str | None = None,
            ym: int | None = None,
        ) -> dict[str, Any]:
            w, args = [], []
            wp, argsp = [], []
            if tenant:
                w.append("tenant_id = ?")
                args.append(tenant)
                wp.append("tenant_id = ?")
                argsp.append(tenant)
            if channel:
                w.append("channel_id = ?")
                args.append(channel)
            if ym:
                lo, hi = ym * 100 + 1, ym * 100 + 31
                w.append("date_key BETWEEN ? AND ?")
                args.extend([lo, hi])
                wp.append("date_key BETWEEN ? AND ?")
                argsp.extend([lo, hi])
            ws = (" WHERE " + " AND ".join(w)) if w else ""
            wps = (" WHERE " + " AND ".join(wp)) if wp else ""
            tot, fee, cnt = conn.execute(
                f"SELECT SUM(amount_minor), SUM(fee_minor), COUNT(*) FROM fs{ws}", args
            ).fetchone()
            settled_amt, settled_cnt = conn.execute(
                f"SELECT SUM(amount_minor), COUNT(*) FROM fs{ws}{' AND ' if ws else ' WHERE '}is_censored = 0",
                args,
            ).fetchone()
            open_amt = conn.execute(
                f"SELECT SUM(amount_minor) FROM fs{ws}{' AND ' if ws else ' WHERE '}is_censored = 1",
                args,
            ).fetchone()[0]
            post_sum = conn.execute(f"SELECT SUM(amount_minor) FROM fp{wps}", argsp).fetchone()[0]
            tot_d = None if tot is None else Decimal(tot)
            fee_d = None if fee is None else Decimal(fee)
            net_d = (Decimal(0) if tot_d is None else tot_d) - (Decimal(0) if fee_d is None else fee_d)
            succ = Decimal(settled_cnt) / Decimal(cnt) if cnt else Decimal(0)
            blended_fee = (fee_d / tot_d) if (tot_d and tot_d != 0) else Decimal(0)

            # Time-intelligence SQL refs
            if ym == 202601:
                ytd = conn.execute(f"SELECT SUM(amount_minor) FROM fs{ws}", args).fetchone()[0]
                prior = None
                mom = Decimal(ytd or 0)
            elif ym == 202602:
                # YTD = Jan + Feb for same tenant/channel
                tw, ta = [], []
                if tenant:
                    tw.append("tenant_id = ?")
                    ta.append(tenant)
                if channel:
                    tw.append("channel_id = ?")
                    ta.append(channel)
                tws = (" AND " + " AND ".join(tw)) if tw else ""
                ytd_v = conn.execute(f"SELECT SUM(amount_minor) FROM fs WHERE date_key <= 20260228{tws}", ta).fetchone()[0]
                prior_v = conn.execute(f"SELECT SUM(amount_minor) FROM fs WHERE date_key BETWEEN 20260101 AND 20260131{tws}", ta).fetchone()[0]
                ytd = None if ytd_v is None else Decimal(ytd_v)
                prior = None if prior_v is None else Decimal(prior_v)
                mom = (Decimal(0) if tot_d is None else tot_d) - (Decimal(0) if prior is None else prior)
            else:
                ytd = tot_d
                prior_v = conn.execute(
                    f"SELECT SUM(amount_minor) FROM fs WHERE date_key BETWEEN 20260101 AND 20260131{(' AND ' + ' AND '.join(w)) if w else ''}",
                    args,
                ).fetchone()[0]
                prior = None if prior_v is None else Decimal(prior_v)
                mom = (Decimal(0) if tot_d is None else tot_d) - (Decimal(0) if prior is None else prior)

            return {
                "Total Settlements Minor": tot_d,
                "Total Fees Minor": fee_d,
                "Settled Amount Minor": None if settled_amt is None else Decimal(settled_amt),
                "Censored Open Amount Minor": None if open_amt is None else Decimal(open_amt),
                "Net Settlement Minor": net_d,
                "Settlement Success Rate": succ,
                "Blended Fee Rate": blended_fee,
                "YTD Settlements Minor": None if ytd is None else Decimal(ytd),
                "Prior Period Settlements Minor": prior,
                "MoM Settlement Delta Minor": mom,
                "Total Postings Minor": None if post_sum is None else Decimal(post_sum),
            }

        contexts = [
            ("global", {}, None, None, None),
            ("rls_alpha", {("dim_tenant", "tenant_id"): frozenset(["t-11111111-1111-1111-1111-111111111111"])}, "t-11111111-1111-1111-1111-111111111111", None, None),
            ("rls_beta", {("dim_tenant", "tenant_id"): frozenset(["t-22222222-2222-2222-2222-222222222222"])}, "t-22222222-2222-2222-2222-222222222222", None, None),
            ("channel_neft", {("dim_channel", "channel_id"): frozenset(["c-neft"])}, None, "c-neft", None),
            ("channel_upi", {("dim_channel", "channel_id"): frozenset(["c-upi"])}, None, "c-upi", None),
            ("month_202601", {("dim_date", "date_value"): frozenset(r["date_value"] for r in dim_dates if r["date_value"].month == 1)}, None, None, 202601),
            ("month_202602", {("dim_date", "date_value"): frozenset(r["date_value"] for r in dim_dates if r["date_value"].month == 2)}, None, None, 202602),
        ]

        for label, ctx, ten, ch, ym in contexts:
            expected = sql_ref(ten, ch, ym)
            mismatches = []
            for mname in sorted(measures.keys()):
                if mname not in expected:
                    continue
                if ch is not None and mname == "Total Postings Minor":
                    # fact_journal_postings has no relationship to dim_channel
                    continue
                actual = evaluator.eval_measure(mname, ctx)
                exp = expected[mname]
                if not decimal_eq(actual, exp):
                    mismatches.append(f"{mname}: dax={actual} sql={exp}")
                    add_finding(findings, "FAIL", "dax_sql_parity_mismatch", f"[{label}] {mname}: dax={actual} vs sql={exp}")
            parity_checks.append({
                "id": f"parity_{label}",
                "status": "PASS" if not mismatches else "FAIL",
                "detail": f"mismatches={mismatches}",
            })
            if label in ("global", "rls_alpha", "rls_beta") and expected["Total Postings Minor"] != Decimal(0):
                add_finding(findings, "FAIL", "double_entry_nonzero", f"[{label}] postings={expected['Total Postings Minor']}")

        # Waterfall zero-residual bridge (Jan -> Feb)
        net_jan = sql_ref(ym=202601)["Net Settlement Minor"]
        net_feb = sql_ref(ym=202602)["Net Settlement Minor"]
        gross_jan = sql_ref(ym=202601)["Total Settlements Minor"] or Decimal(0)
        gross_feb = sql_ref(ym=202602)["Total Settlements Minor"] or Decimal(0)
        fee_jan = sql_ref(ym=202601)["Total Fees Minor"] or Decimal(0)
        fee_feb = sql_ref(ym=202602)["Total Fees Minor"] or Decimal(0)
        vol_bucket = gross_feb - gross_jan
        fee_bucket = -(fee_feb - fee_jan)
        residual = (net_feb - net_jan) - (vol_bucket + fee_bucket)
        parity_checks.append({
            "id": "waterfall_zero_residual_jan_to_feb",
            "status": "PASS" if residual == Decimal(0) else "FAIL",
            "detail": f"delta={net_feb - net_jan}, vol={vol_bucket}, fee={fee_bucket}, residual={residual}",
        })
        if residual != Decimal(0):
            add_finding(findings, "FAIL", "waterfall_nonzero_residual", f"residual={residual}")
        conn.close()

    # 10. Simpson's Paradox fixture verification (Decimal exact)
    simpson_csv = fixtures_dir / "simpson_cohorts.csv"
    if simpson_csv.is_file():
        by_p: dict[str, dict[str, tuple[Decimal, Decimal]]] = {}
        with simpson_csv.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                by_p.setdefault(row["period"], {})[row["cohort"]] = (
                    Decimal(row["successes"]),
                    Decimal(row["total"]),
                )
        if "periodA" in by_p and "periodB" in by_p:
            tot_a_s = sum((v[0] for v in by_p["periodA"].values()), Decimal(0))
            tot_a_n = sum((v[1] for v in by_p["periodA"].values()), Decimal(0))
            tot_b_s = sum((v[0] for v in by_p["periodB"].values()), Decimal(0))
            tot_b_n = sum((v[1] for v in by_p["periodB"].values()), Decimal(0))
            blend_a = tot_a_s / tot_a_n
            blend_b = tot_b_s / tot_b_n
            cohort_diffs = {
                c: (by_p["periodB"][c][0] / by_p["periodB"][c][1]) - (by_p["periodA"][c][0] / by_p["periodA"][c][1])
                for c in sorted(set(by_p["periodA"]) & set(by_p["periodB"]))
            }
            rate_eff = sum(
                (by_p["periodA"][c][1] / tot_a_n) * cohort_diffs[c] for c in cohort_diffs
            )
            mix_eff = sum(
                ((by_p["periodB"][c][1] / tot_b_n) - (by_p["periodA"][c][1] / tot_a_n))
                * (by_p["periodB"][c][0] / by_p["periodB"][c][1])
                for c in cohort_diffs
            )
            decomp_res = (blend_b - blend_a) - (rate_eff + mix_eff)
            paradox = (blend_b > blend_a) and all(d < 0 for d in cohort_diffs.values())
            ok = paradox and abs(decomp_res) <= Decimal("1e-24")
            parity_checks.append({
                "id": "simpsons_paradox_fixture",
                "status": "PASS" if ok else "FAIL",
                "detail": (
                    f"paradox={paradox}, blended_diff={blend_b - blend_a:.6f}, "
                    f"cohort_diffs={ {k: format(v, '.6f') for k, v in cohort_diffs.items()} }, "
                    f"decomp_residual={decomp_res}"
                ),
            })
            if not ok:
                add_finding(findings, "FAIL", "simpson_fixture_invalid", f"paradox={paradox}, residual={decomp_res}")

    # 11. Advisory WARN on target repo's own verify_bi_parity.py hardcoded dispatch
    repo_parity = target_repo / "tools" / "verify_bi_parity.py"
    if repo_parity.is_file():
        rptxt = repo_parity.read_text(encoding="utf-8", errors="replace")
        if 'if measure_name == "Total Settlements Minor"' in rptxt:
            add_finding(
                findings,
                "WARN",
                "repo_parity_hardcoded_dispatch",
                "tools/verify_bi_parity.py evaluate_dax_measure() dispatches by measure_name instead of parsing DAX AST",
            )

    fail_count = sum(1 for f in findings if f["severity"] == "FAIL")
    return {
        "status": "PASS" if fail_count == 0 else "FAIL",
        "static_checks": static_checks,
        "measures_parsed": len(measures),
        "parity_checks": parity_checks,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="IronLedger Omega TMDL & DAX Judge")
    parser.add_argument("--target-repo", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()

    target = Path(args.target_repo).resolve()
    if not target.is_dir():
        print(json.dumps({"status": "FAIL", "error": f"Not a directory: {target}"}))
        return 1

    report = run_judge(target)
    payload = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(payload + "\n", encoding="utf-8", newline="\n")
    print(payload)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())