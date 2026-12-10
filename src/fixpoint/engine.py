"""The scan pipeline: parse and lower every variant, analyze, refute infeasible findings, fingerprint."""

from __future__ import annotations

import os
import time
import tomllib
from dataclasses import dataclass, field

from .analysis.memsafety import MemSafety
from .analysis.pointsto import PointsTo
from .analysis.symexec import SymExec
from .analysis.values import ValueAnalysis, attach_entries, discover_entries
from .findings import Finding, dedupe, fingerprint, source_line
from .frontend.parse import CompileCommand, parse_program
from .ir import Program, Var
from .models import EntryPoint

CONFIG_NAMES = (".fixpoint.toml", "fixpoint.toml")


@dataclass
class ScanConfig:
    root: str = "."
    roots: list = field(default_factory=list)  # functions under these directories are analyzed
    entries: list = field(default_factory=list)
    refute: bool = True
    exclude: set = field(default_factory=set)


def load_config(root: str) -> ScanConfig:
    cfg = ScanConfig(root=os.path.abspath(root))
    for name in CONFIG_NAMES:
        path = os.path.join(root, name)
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
            for e in data.get("entry", []):
                params = {int(k): v for k, v in e.get("params", {}).items()}
                cfg.entries.append(EntryPoint(e["function"], params, e.get("label", "configured entry point")))
            scan = data.get("scan", {})
            cfg.roots = [os.path.abspath(os.path.join(root, r)) for r in scan.get("roots", [])]
            cfg.refute = scan.get("refute", True)
            cfg.exclude = set(scan.get("exclude", []))
            break
    if not cfg.roots:
        cfg.roots = [cfg.root]
    return cfg


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)  # open findings
    refuted: list = field(default_factory=list)  # refuted by path feasibility
    health: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    programs: dict = field(default_factory=dict)  # variant -> Program (kept for agents and the MCP server)
    summaries: dict = field(default_factory=dict)  # variant -> memory-safety summaries

    def all(self) -> list:
        return self.findings + self.refuted


def analyze_program(program: Program, config: ScanConfig, stats: dict | None = None) -> tuple[list, dict]:
    stats = stats if stats is not None else {}
    t = time.perf_counter()
    pt = PointsTo(program).build().solve()
    entries = discover_entries(program, pt, config.entries)
    attach_entries(program, pt, entries)
    stats["pointsto_s"] = stats.get("pointsto_s", 0) + time.perf_counter() - t
    t = time.perf_counter()
    va = ValueAnalysis(program, pt, entries)
    values = va.run()
    stats["values_s"] = stats.get("values_s", 0) + time.perf_counter() - t
    t = time.perf_counter()
    ms = MemSafety(program, pt, va.dead_edges)
    memory = ms.run()
    stats["memsafety_s"] = stats.get("memsafety_s", 0) + time.perf_counter() - t
    findings = [f for f in dedupe(values + memory) if f.rule not in config.exclude]
    cache: dict = {}
    for f in findings:
        f.code = source_line(f.file, f.line, cache)
        f.fingerprint = fingerprint(f, config.root)
        fn = program.functions.get(f.function)
        if fn is not None:
            f.details.setdefault("function_line", fn.line)
            f.details.setdefault("function_end", fn.end_line)
            f.details.setdefault("function_display", fn.display)
            f.details.setdefault("return_type", fn.ret.kind)
    if config.refute:
        t = time.perf_counter()
        bounds = {k: (v.lo, v.hi) for k, v in va.param_in.items()
                  if k not in va.entry_taint and not v.taint and program.functions.get(k[0]) is not None
                  and k[1] < len(program.functions[k[0]].params)
                  and program.functions[k[0]].params[k[1]].ctype.is_int}
        sx = SymExec(program, ms.summaries, pt, va.constant_globals(), bounds)
        for f in findings:
            try:
                verdict, witness = sx.check(f)
            except Exception:  # noqa: BLE001 - a solver failure must not lose the finding
                verdict, witness = "unknown", None
            f.feasibility = verdict
            f.witness = witness
            if verdict == "unsat":
                f.status = "refuted"
        stats["symexec_s"] = stats.get("symexec_s", 0) + time.perf_counter() - t
    for f in findings:
        if f.condition:
            f.condition = {k: (v.name if isinstance(v, Var) else v) for k, v in f.condition.items()}
    stats["functions"] = stats.get("functions", 0) + len(program.functions)
    stats["instructions"] = stats.get("instructions", 0) + sum(
        len(b.instrs) + 1 for fn in program.functions.values() for b in fn.blocks)
    return findings, ms.summaries


def scan(commands: list[CompileCommand], config: ScanConfig) -> ScanResult:
    result = ScanResult()
    by_variant: dict[str, list] = {}
    for c in commands:
        by_variant.setdefault(c.variant, []).append(c)
    merged: dict[str, Finding] = {}
    start = time.perf_counter()
    for variant, cmds in by_variant.items():
        t = time.perf_counter()
        program = parse_program(cmds, config.roots, variant)
        result.stats["parse_s"] = result.stats.get("parse_s", 0) + time.perf_counter() - t
        result.health += program.health
        findings, summaries = analyze_program(program, config, result.stats)
        result.programs[variant] = program
        result.summaries[variant] = summaries
        for f in findings:
            prev = merged.get(f.fingerprint)
            if prev is None:
                f.variants = [variant] if variant else []
                merged[f.fingerprint] = f
            else:
                if variant and variant not in prev.variants:
                    prev.variants.append(variant)
                if prev.status == "refuted" and f.status != "refuted":
                    f.variants = prev.variants
                    merged[f.fingerprint] = f
    for f in sorted(merged.values(), key=lambda x: (x.file, x.line, x.rule)):
        (result.refuted if f.status == "refuted" else result.findings).append(f)
    result.stats["total_s"] = time.perf_counter() - start
    result.stats["translation_units"] = len(result.health)
    result.stats["variants"] = sorted(v for v in by_variant if v)
    return result


def health_summary(health: list) -> dict:
    total = len(health)
    clean = sum(1 for h in health if h.parsed and h.error_count == 0)
    failed = [h for h in health if not h.parsed]
    with_errors = [h for h in health if h.parsed and h.error_count]
    return {
        "translation_units": total,
        "parsed_clean": clean,
        "parsed_with_errors": len(with_errors),
        "failed": len(failed),
        "fallback_flags": sum(1 for h in health if h.fallback),
        "clean_ratio": round(clean / total, 3) if total else 1.0,
        "functions": sum(h.functions for h in health),
        "unmodeled_constructs": sum(h.havocs for h in health),
        "errors": [{"file": h.file, "errors": h.errors} for h in (failed + with_errors)[:20]],
    }
