"""Scores findings against an example's expected.json (planted bugs and safe look-alikes)."""

from __future__ import annotations

import json
import os


def _matches(f: dict, item: dict) -> bool:
    fn = f["function"].split("@")[0]
    if fn != item["function"]:
        return False
    if not os.path.normcase(f["file"].replace("\\", "/")).endswith(os.path.normcase(item["file"])):
        return False
    if "line" in item and f.get("line") != item["line"]:
        return False
    rules = item.get("rules")
    return not rules or f["rule"] in rules


def match_bug(f: dict, expected: dict) -> dict | None:
    return next((b for b in expected.get("bugs", []) if _matches(f, b)), None)


def score(expected: dict, findings: list[dict], refuted: list[dict] | None = None, variant: str | None = None) -> dict:
    bugs = [b for b in expected.get("bugs", []) if variant is None or variant in b.get("variants", [variant])]
    found, missed = [], []
    for b in bugs:
        hit = next((f for f in findings if _matches(f, b)), None)
        (found if hit else missed).append({"id": b["id"], "rule": hit["rule"] if hit else None,
                                           "feasibility": hit.get("feasibility") if hit else None})
    unmatched = [f for f in findings if match_bug(f, expected) is None]
    traps = []
    for t in expected.get("traps", []):
        hits = [f for f in findings if _matches(f, t)]
        traps.append({"id": t["id"], "reported": bool(hits), "refuted": bool(refuted and any(
            _matches(f, t) for f in refuted))})
    tp = len(findings) - len(unmatched)
    return {
        "bugs": len(bugs), "detected": len(found), "missed": [m["id"] for m in missed],
        "findings": len(findings), "false_positives": [
            {"rule": f["rule"], "function": f["function"].split("@")[0], "line": f["line"]} for f in unmatched],
        "recall": round(len(found) / len(bugs), 3) if bugs else 1.0,
        "precision": round(tp / len(findings), 3) if findings else 1.0,
        "traps": traps, "found": found,
    }


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
