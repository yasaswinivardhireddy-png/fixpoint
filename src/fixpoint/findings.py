"""Findings, the rule catalog (CWE and SEI CERT C mappings) and stable fingerprints."""

from __future__ import annotations

import hashlib
import os
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    cwe: int
    cert: str
    severity: str  # error | warning | note
    summary: str
    fix: str  # remediation guidance, also used by the fix agents


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("FPX001", "tainted-length-copy", 787, "ARR38-C", "error",
         "Attacker-controlled length reaches a memory copy without a sufficient bound check",
         "Reject or clamp the length against the destination size before copying."),
    Rule("FPX002", "tainted-index", 129, "ARR30-C", "error",
         "Attacker-controlled array index is not validated against the array bounds",
         "Check 0 <= index < element count before indexing."),
    Rule("FPX003", "buffer-overflow", 787, "ARR38-C", "error",
         "Memory copy or index exceeds the size of the destination object",
         "Size the copy from the destination buffer, not the source."),
    Rule("FPX004", "off-by-one", 193, "ARR30-C", "error",
         "Bound check allows an index one past the end of the array",
         "Use >= (or reserve one byte for the terminator) in the bound check."),
    Rule("FPX005", "signed-length", 195, "INT31-C", "error",
         "Signed length is checked only from above, so a negative value becomes a huge size_t",
         "Make the length unsigned, or also reject negative values."),
    Rule("FPX006", "format-string", 134, "FIO30-C", "error",
         "Attacker-controlled data is used as a format string",
         'Pass the data as an argument to a constant format, e.g. printf("%s", s).'),
    Rule("FPX007", "command-injection", 78, "ENV33-C", "error",
         "Attacker-controlled data reaches a command interpreter",
         "Avoid the shell; use an allowlist or exec with fixed arguments."),
    Rule("FPX008", "alloc-size-overflow", 680, "INT30-C", "error",
         "Allocation size is computed by a multiplication that can wrap around",
         "Use a checked multiplication (calloc, kcalloc, kmalloc_array, array_size)."),
    Rule("FPX009", "uncontrolled-alloc", 789, "MEM35-C", "warning",
         "Allocation size is attacker-controlled and has no upper bound",
         "Enforce a maximum allocation size."),
    Rule("FPX010", "use-after-free", 416, "MEM30-C", "error",
         "Memory is used after it has been freed",
         "Do not use the pointer after freeing it; free it after the last use."),
    Rule("FPX011", "double-free", 415, "MEM30-C", "error",
         "Memory is freed twice",
         "Free each allocation exactly once; set the pointer to NULL after freeing."),
    Rule("FPX012", "memory-leak", 401, "MEM31-C", "warning",
         "Allocated memory is not freed on this path",
         "Free the allocation on every path, including error paths."),
    Rule("FPX013", "null-dereference", 476, "EXP34-C", "error",
         "A pointer that is NULL on this path is dereferenced",
         "Check the pointer before dereferencing it."),
    Rule("FPX014", "unchecked-allocation", 690, "EXP34-C", "error",
         "The result of an allocation that can fail is dereferenced without a NULL check",
         "Check the allocation result and handle failure (return -ENOMEM / NULL)."),
    Rule("FPX015", "free-non-heap", 590, "MEM34-C", "error",
         "Memory that was not allocated on the heap is freed",
         "Only free pointers returned by the matching allocator."),
    Rule("FPX016", "out-of-bounds-read", 125, "ARR30-C", "error",
         "Read past the end (or before the start) of a buffer",
         "Bound the read by the size of the source object."),
    Rule("FPX017", "null-check-after-dereference", 476, "EXP34-C", "warning",
         "A pointer is checked for NULL after it has already been dereferenced",
         "Move the NULL check before the first dereference."),
]}


@dataclass
class Step:
    file: str
    line: int
    col: int
    message: str
    function: str = ""


@dataclass
class Finding:
    rule: str
    message: str
    file: str
    line: int
    col: int
    function: str
    steps: list = field(default_factory=list)
    confidence: str = "high"  # high | medium | low
    cwe: int = 0  # specific CWE (e.g. 121 vs 122) when narrower than the rule's
    engine: str = "fixpoint"
    sink: tuple | None = None  # (block, index) within function
    events: list = field(default_factory=list)  # [(block, index)] that must precede the sink on a path
    condition: dict | None = None  # sink condition for path-feasibility checking
    status: str = "open"  # open | refuted
    witness: dict | None = None
    feasibility: str = ""  # sat | unsat | unknown
    variants: list = field(default_factory=list)
    fingerprint: str = ""
    code: str = ""  # source line of the sink
    details: dict = field(default_factory=dict)

    @property
    def rule_info(self) -> Rule:
        return RULES[self.rule]

    @property
    def effective_cwe(self) -> int:
        return self.cwe or self.rule_info.cwe

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cwe"] = self.effective_cwe
        d["rule_name"] = self.rule_info.name
        d["cert"] = self.rule_info.cert
        d["severity"] = self.rule_info.severity
        return d


def source_line(path: str, line: int, cache: dict | None = None) -> str:
    cache = cache if cache is not None else {}
    lines = cache.get(path)
    if lines is None:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
        cache[path] = lines
    return lines[line - 1].strip() if 0 < line <= len(lines) else ""


def fingerprint(f: Finding, root: str = "") -> str:
    """Stable across unrelated edits: rule, file (relative), function and the normalized sink code."""
    rel = os.path.relpath(f.file, root).replace("\\", "/") if root and f.file else os.path.basename(f.file)
    code = " ".join(f.code.split())
    key = f"{f.rule}|{rel}|{f.function.split('@')[0]}|{code}"
    return hashlib.sha256(key.encode()).hexdigest()[:20]


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict = {}
    for f in findings:
        key = (f.rule, f.file, f.line, f.function)
        if key not in seen or (seen[key].confidence != "high" and f.confidence == "high"):
            seen[key] = f
    return list(seen.values())
