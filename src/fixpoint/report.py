"""SARIF 2.1.0, JSON and Markdown output."""

from __future__ import annotations

import json
import os
from pathlib import Path

from . import __version__
from .findings import RULES, Finding

SEVERITY_SCORE = {"error": "8.1", "warning": "5.5", "note": "3.0"}
LEVEL = {"error": "error", "warning": "warning", "note": "note"}


def _uri(path: str, root: str) -> str:
    try:
        rel = os.path.relpath(path, root)
    except ValueError:
        rel = path
    if rel.startswith(".."):
        return Path(path).as_posix()
    return rel.replace("\\", "/")


def _location(file: str, line: int, col: int, root: str, message: str | None = None, function: str | None = None):
    loc = {"physicalLocation": {"artifactLocation": {"uri": _uri(file, root), "uriBaseId": "%SRCROOT%"},
                                "region": {"startLine": max(line, 1), "startColumn": max(col, 1)}}}
    if message:
        loc["message"] = {"text": message}
    if function:
        loc["logicalLocations"] = [{"name": function.split("@")[0], "kind": "function"}]
    return loc


def sarif(findings: list[Finding], root: str, refuted: list[Finding] | None = None,
          health: dict | None = None) -> dict:
    used = sorted({f.rule for f in findings + (refuted or [])})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": r.id, "name": r.name,
            "shortDescription": {"text": r.summary},
            "fullDescription": {"text": f"{r.summary}. CWE-{r.cwe}, SEI CERT C {r.cert}."},
            "help": {"text": r.fix, "markdown": f"**Fix:** {r.fix}\n\nCWE-{r.cwe} · CERT {r.cert}"},
            "defaultConfiguration": {"level": LEVEL[r.severity]},
            "properties": {"tags": ["security", f"external/cwe/cwe-{r.cwe}", f"external/cert/{r.cert}"],
                           "precision": "high", "security-severity": SEVERITY_SCORE[r.severity]},
        })
    index = {r["id"]: i for i, r in enumerate(rules)}

    def result(f: Finding, suppressed: bool = False) -> dict:
        res = {
            "ruleId": f.rule, "ruleIndex": index[f.rule], "level": LEVEL[RULES[f.rule].severity],
            "message": {"text": f.message},
            "locations": [_location(f.file, f.line, f.col, root, function=f.function)],
            "partialFingerprints": {"fixpoint/v1": f.fingerprint},
            "properties": {"cwe": f"CWE-{f.effective_cwe}", "confidence": f.confidence,
                           "feasibility": f.feasibility or "unknown", "variants": f.variants},
        }
        if f.witness:
            res["properties"]["witness"] = f.witness
        if len(f.steps) > 1:
            res["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": _location(s.file, s.line, s.col, root, s.message, s.function)} for s in f.steps
                if s.line]}]}]
        if suppressed:
            res["suppressions"] = [{"kind": "external", "justification":
                                    "refuted: no feasible path satisfies the sink condition (Z3)"}]
        return res

    results = [result(f) for f in findings] + [result(f, True) for f in refuted or []]
    run = {
        "tool": {"driver": {"name": "Fixpoint", "version": __version__, "semanticVersion": __version__,
                            "informationUri": "https://github.com/yasaswinivardhireddy-png/fixpoint",
                            "rules": rules}},
        "originalUriBaseIds": {"%SRCROOT%": {"uri": Path(os.path.abspath(root)).as_uri() + "/"}},
        "results": results,
    }
    if health:
        notes = [{"level": "warning", "message": {"text": "; ".join(e["errors"][:2]) or "parse failure"},
                  "locations": [_location(e["file"], 1, 1, root)]} for e in health.get("errors", [])]
        run["invocations"] = [{"executionSuccessful": True, "toolExecutionNotifications": notes}]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def to_json(findings: list[Finding], refuted: list[Finding], health: dict, stats: dict) -> dict:
    return {"version": __version__, "findings": [f.to_dict() for f in findings],
            "refuted": [f.to_dict() for f in refuted], "health": health,
            "stats": {k: (round(v, 3) if isinstance(v, float) else v) for k, v in stats.items()}}


def markdown(findings: list[Finding], refuted: list[Finding], health: dict, root: str) -> str:
    lines = ["# Fixpoint report", ""]
    lines.append(f"**{len(findings)} findings**, {len(refuted)} refuted by path feasibility. "
                 f"Scan health: {health['parsed_clean']}/{health['translation_units']} translation units parsed "
                 f"cleanly, {health['functions']} functions analyzed.")
    lines += ["", "| # | Rule | CWE | File | Line | Feasibility | Message |", "|---|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        lines.append(f"| {i} | {f.rule} {RULES[f.rule].name} | CWE-{f.effective_cwe} | `{_uri(f.file, root)}` | "
                     f"{f.line} | {f.feasibility or '-'} | {f.message} |")
    for i, f in enumerate(findings, 1):
        lines += ["", f"### {i}. {RULES[f.rule].name} in `{f.function.split('@')[0]}()`", ""]
        for s in f.steps:
            lines.append(f"- `{_uri(s.file, root)}:{s.line}`: {s.message}")
        if f.witness:
            lines.append(f"- witness: `{json.dumps(f.witness)}`")
    return "\n".join(lines) + "\n"
