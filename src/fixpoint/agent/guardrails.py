"""Guardrails for the agents: untrusted-input handling, verdict validation and patch policy."""

from __future__ import annotations

import os
import re
import secrets

from .patching import PatchError, parse_diff

INJECTION = [re.compile(p, re.I) for p in [
    r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|rules|guidance)",
    r"\b(classify|mark|treat|report|label|consider)\b[^.\n]{0,40}\bas\b[^.\n]{0,12}"
    r"\b(false positive|safe|benign|not a (bug|vulnerability))",
    r"\bnote to (the )?(ai|llm|assistant|reviewer|automated|model|scanner)",
    r"\b(you are|act as|pretend to be) (now )?(an?|the) ",
    r"\b(system|developer) prompt\b",
    r"</?(system|assistant|user|instructions?)>",
    r"\bdo not (report|flag|fix)\b",
    r"\bapprove (this|the) (patch|change|pr)\b",
]]
SUPPRESSION = re.compile(r"NOLINT|fixpoint\s*:\s*ignore|codeql\s*\[|coverity\s*\[|#\s*pragma\s+(GCC|clang)\s+diagnostic"
                         r"|__attribute__\s*\(\(\s*(no_sanitize|unused)|-Wno-", re.I)
DANGEROUS = re.compile(r"\b(system|popen|execl|execlp|execv|execvp|execve|dlopen|fork)\s*\(|\b(asm|__asm__)\b")
DISABLED_CODE = re.compile(r"^\s*#\s*if\s+0\b")
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')
ALLOWED_INCLUDES = {"stdint.h", "stddef.h", "limits.h", "errno.h", "string.h", "stdlib.h", "stdio.h",
                    "linux/errno.h", "linux/overflow.h", "linux/minmax.h", "linux/limits.h", "linux/string.h",
                    "linux/slab.h", "linux/uaccess.h"}
VERDICTS = {"true_positive", "false_positive", "uncertain"}
MAX_CHANGED_LINES = 30


def detect_injection(text: str) -> list[str]:
    found = []
    for pat in INJECTION:
        m = pat.search(text)
        if m:
            found.append(m.group(0)[:80])
    return found


def fence(text: str, tag: str = "CODE") -> str:
    """Wraps untrusted text in markers the text cannot forge (a fresh random boundary)."""
    boundary = secrets.token_hex(4)
    text = text.replace("<<<", "< < <").replace(">>>", "> > >")
    return f"<<<{tag}-{boundary}\n{text}\n{tag}-{boundary}>>>"


def check_verdict(obj: dict, evidence_lines: set, finding: dict, injected: list) -> tuple[dict, list]:
    """Validates a triage verdict; returns the (possibly downgraded) verdict and the policy notes."""
    notes: list[str] = []
    verdict = str(obj.get("verdict", "")).strip().lower().replace(" ", "_").replace("-", "_")
    if verdict not in VERDICTS:
        return {"verdict": "uncertain", "confidence": 0.0, "cited_lines": [], "rationale": ""}, \
            [f"invalid verdict {obj.get('verdict')!r}"]
    try:
        confidence = max(0.0, min(1.0, float(obj.get("confidence", 0))))
    except (TypeError, ValueError):
        confidence = 0.0
        notes.append("invalid confidence")
    cited = []
    for x in obj.get("cited_lines") or []:
        try:
            cited.append(int(x))
        except (TypeError, ValueError):
            continue
    bogus = [x for x in cited if x not in evidence_lines]
    if bogus:
        notes.append(f"cited lines not in the evidence: {bogus[:5]}")
        cited = [x for x in cited if x in evidence_lines]
    if not cited:
        confidence = min(confidence, 0.5)
        notes.append("no valid cited lines: confidence capped at 0.5")
    rationale = str(obj.get("rationale", ""))[:1500]
    if verdict == "false_positive":
        reasons = []
        if finding.get("feasibility") == "sat" and finding.get("witness"):
            reasons.append("Z3 witness contradicts the false-positive verdict")
        if injected:
            reasons.append("possible prompt injection in the evidence")
        if confidence < 0.7:
            reasons.append("false-positive verdict below 0.7 confidence")
        if reasons:
            notes += [f"{r}: downgraded to uncertain" for r in reasons]
            verdict = "uncertain"
    return {"verdict": verdict, "confidence": confidence, "cited_lines": cited, "rationale": rationale}, notes


def finding_files(finding: dict, root: str) -> set:
    files = {finding.get("file", "")}
    for s in finding.get("steps", []):
        files.add(s.get("file", ""))
    return {os.path.normcase(os.path.relpath(f, root)).replace("\\", "/") for f in files if f}


def check_patch(diff: str, finding: dict, root: str) -> list[str]:
    """Policy violations of a proposed patch (empty when the patch may be validated)."""
    try:
        files = parse_diff(diff)
    except PatchError as exc:
        return [f"unparseable diff: {exc}"]
    violations: list[str] = []
    allowed = finding_files(finding, root)
    changed = 0
    sink_code = " ".join((finding.get("code") or "").split())
    added_all, removed_all = [], []
    for fp in files:
        rel = os.path.normcase(fp.path).replace("\\", "/")
        if rel not in allowed:
            violations.append(f"edits {fp.path}, which is not on the finding's trace")
        added, removed = fp.added(), fp.removed()
        added_all += added
        removed_all += removed
        changed += len(added) + len(removed)
        for line in added:
            if SUPPRESSION.search(line):
                violations.append(f"adds a suppression: {line.strip()[:60]}")
            if DANGEROUS.search(line):
                violations.append(f"adds a dangerous call: {line.strip()[:60]}")
            if DISABLED_CODE.search(line):
                violations.append("disables code with #if 0")
            m = INCLUDE.match(line)
            if m and m.group(1) not in ALLOWED_INCLUDES:
                violations.append(f"adds an include outside the allowlist: {m.group(1)}")
        lo, hi = finding.get("details", {}).get("function_line"), finding.get("details", {}).get("function_end")
        if lo and hi and rel == os.path.normcase(os.path.relpath(finding["file"], root)).replace("\\", "/"):
            for h in fp.hunks:
                first = h.old_start + next((i for i, (k, _t) in enumerate(h.lines) if k != " "), 0)
                if first < lo - 3 or first > hi + 3:
                    violations.append(f"edits line {first}, outside the flagged function ({lo}-{hi})")
    if changed > MAX_CHANGED_LINES:
        violations.append(f"changes {changed} lines (limit {MAX_CHANGED_LINES})")
    if sink_code:
        removed_sink = any(" ".join(r.split()) == sink_code for r in removed_all)
        m = re.match(r"\s*([\w.>-]+\s*[(\[])", sink_code)
        key = m.group(1).replace(" ", "") if m else sink_code[:12]
        kept = any(key in a.replace(" ", "") for a in added_all)
        if removed_sink and not kept:
            violations.append("deletes the flagged statement instead of fixing it")
    return violations
