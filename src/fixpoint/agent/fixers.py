"""Deterministic fix templates, tried before any model. Each returns a unified diff or None."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from .patching import make_diff

ALLOC_CALL = re.compile(r"([A-Za-z_][\w.>\-\[\]]*)\s*=\s*(?:\([^()]*\)\s*)?(\w+)\s*\(")
FREE_CALL = re.compile(r"\b(free|kfree|vfree|kvfree|kfree_sensitive)\s*\(\s*(.+?)\s*\)\s*;")
INDEX = re.compile(r"([A-Za-z_][\w.]*(?:->[\w.]+)*)\s*\[\s*([^\]]+?)\s*\]")
BRACELESS = re.compile(r"^\s*(if|else if|for|while)\b.*\)\s*$|^\s*else\s*$")


@dataclass
class Proposal:
    diff: str
    strategy: str
    description: str
    origin: str = "template"


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _unit(lines: list[str]) -> str:
    return "\t" if any(line.startswith("\t") for line in lines) else "    "


def _prev(lines: list[str], i: int) -> int:
    j = i - 1
    while j >= 0 and not lines[j].strip():
        j -= 1
    return j


def _ret(finding: dict, text: str, alloc: bool = False) -> str:
    kind = finding.get("details", {}).get("return_type", "int")
    if kind == "void":
        return "return;"
    if kind == "ptr":
        return "return NULL;"
    if "#include <linux/" in text:
        return "return -ENOMEM;" if alloc else "return -EINVAL;"
    return "return -1;"


def _guard(lines: list[str], i: int, cond: str, ret: str) -> list[str] | None:
    """Inserts `if (cond) ret` before line i, unless line i is the body of a braceless statement."""
    p = _prev(lines, i)
    if p >= 0 and BRACELESS.match(lines[p]):
        return None
    ind = _indent(lines[i])
    return lines[:i] + [f"{ind}if ({cond})", f"{ind}{_unit(lines)}{ret}"] + lines[i:]


def _sizeof(expr: str, finding: dict, fallback: int | None) -> str | None:
    if expr and expr.replace(" ", "") == str(finding.get("details", {}).get("buffer", "")).replace(" ", ""):
        return f"sizeof({expr})"
    return str(fallback) if fallback else None


def bounds_copy(f: dict, lines: list[str], i: int, text: str):
    d = f.get("details", {})
    size, buf = d.get("size_text"), d.get("buffer_text")
    bound = _sizeof(buf or "", f, d.get("buffer_size"))
    if not size or bound is None:
        return None
    if f["rule"] == "FPX005":
        return _guard(lines, i, f"{size} < 0", _ret(f, text)), "reject-negative-length"
    return _guard(lines, i, f"{size} > {bound}", _ret(f, text)), "bounds-check"


def bounds_index(f: dict, lines: list[str], i: int, text: str):
    m = INDEX.search(lines[i])
    if not m:
        return None
    arr, idx = m.group(1), m.group(2)
    lo = f.get("details", {}).get("function_line") or 1
    if f["rule"] == "FPX004":  # tighten the existing check instead of adding one
        rx = re.compile(rf"(\(\s*{re.escape(idx)}\s*)>(\s*[^=)][^)]*\))")
        for j in range(i - 1, max(lo - 2, -1), -1):
            if rx.search(lines[j]) and lines[j].lstrip().startswith("if"):
                return lines[:j] + [rx.sub(r"\1>=\2", lines[j], count=1)] + lines[j + 1:], "tighten-bound"
    count = f.get("details", {}).get("count")
    bound = f"sizeof({arr}) / sizeof({arr}[0])" if re.fullmatch(r"[A-Za-z_]\w*", arr) else str(count)
    return _guard(lines, i, f"{idx} >= {bound}", _ret(f, text)), "bounds-check-index"


def format_string(f: dict, lines: list[str], i: int, text: str):
    arg = f.get("details", {}).get("arg_text")
    if not arg:
        return None
    line = lines[i]
    pos = line.find(arg)
    if pos < 0:
        return None
    return lines[:i] + [line[:pos] + '"%s", ' + line[pos:]] + lines[i + 1:], "constant-format"


def _free_step(f: dict):
    return next((s for s in f.get("steps", []) if s["message"].startswith("freed here")
                 and os.path.normcase(s["file"]) == os.path.normcase(f["file"])), None)


def move_use_before_free(f: dict, lines: list[str], i: int, text: str):
    step = _free_step(f)
    if step is None:
        return None
    j = step["line"] - 1
    use = lines[i]
    if j >= i or not use.rstrip().endswith(";") or BRACELESS.match(lines[_prev(lines, i)]):
        return None
    moved = _indent(lines[j]) + use.strip()
    rest = lines[:i] + lines[i + 1:]
    return rest[:j] + [moved] + rest[j:], "use-before-free"


def null_after_free(f: dict, lines: list[str], i: int, text: str):
    step = _free_step(f)
    if step is None:
        return None
    j = step["line"] - 1
    m = FREE_CALL.search(lines[j])
    if not m or not re.fullmatch(r"[A-Za-z_][\w]*(?:(?:->|\.)\w+)*", m.group(2)):
        return None
    if BRACELESS.match(lines[_prev(lines, j)]):
        return None
    return lines[: j + 1] + [f"{_indent(lines[j])}{m.group(2)} = NULL;"] + lines[j + 1:], "null-after-free"


def _alloc_step(f: dict):
    return next((s for s in f.get("steps", []) if ("allocated by" in s["message"] or "can return NULL"
                                                    in s["message"])), None)


def free_on_error_path(f: dict, lines: list[str], i: int, text: str):
    step = _alloc_step(f)
    if step is None or os.path.normcase(step["file"]) != os.path.normcase(f["file"]):
        return None
    m = ALLOC_CALL.search(lines[step["line"] - 1])
    if not m:
        return None
    var, alloc = m.group(1), m.group(2)
    var = var.split()[-1].lstrip("*")
    dealloc = "kfree" if alloc.startswith("k") else "vfree" if alloc.startswith("v") else \
        "kvfree" if alloc.startswith("kv") else "free"
    ret = lines[i]
    ind = _indent(ret)
    p = _prev(lines, i)
    if p >= 0 and BRACELESS.match(lines[p]) and "{" not in lines[p]:
        head = lines[p].rstrip() + " {"
        close = _indent(lines[p]) + "}"
        return lines[:p] + [head] + lines[p + 1:i] + [f"{ind}{dealloc}({var});", ret, close] + lines[i + 1:], \
            "free-on-error-path"
    return lines[:i] + [f"{ind}{dealloc}({var});"] + lines[i:], "free-on-error-path"


def null_check(f: dict, lines: list[str], i: int, text: str):
    step = _alloc_step(f)
    if step is None or os.path.normcase(step["file"]) != os.path.normcase(f["file"]):
        return None
    j = step["line"] - 1
    m = ALLOC_CALL.search(lines[j])
    if not m:
        return None
    var = m.group(1).split()[-1].lstrip("*")
    if not lines[j].rstrip().endswith(";"):
        return None
    ind = _indent(lines[j])
    return lines[: j + 1] + [f"{ind}if (!{var})", f"{ind}{_unit(lines)}{_ret(f, text, alloc=True)}"] + \
        lines[j + 1:], "check-allocation"


def overflow_guard(f: dict, lines: list[str], i: int, text: str):
    size = f.get("details", {}).get("size_text", "")
    inner = size
    while True:
        m = re.fullmatch(r"\s*\((?:u?int\d+_t|size_t|unsigned(?: long)?)\)\s*(.*)", inner)
        if m:
            inner = m.group(1)
            continue
        if inner.startswith("(") and inner.endswith(")"):
            inner = inner[1:-1]
            continue
        break
    depth, cut = 0, -1
    for k, ch in enumerate(inner):
        depth += ch == "("
        depth -= ch == ")"
        if ch == "*" and depth == 0 and k > 0 and inner[k - 1] not in "(*":
            cut = k
            break
    if cut < 0:
        return None
    a, b = inner[:cut].strip(), inner[cut + 1:].strip()
    limit = "UINT32_MAX" if "uint32_t" in size else "SIZE_MAX"
    return _guard(lines, i, f"{a} > {limit} / {b}", _ret(f, text)), "overflow-check"


TEMPLATES = {
    "FPX001": bounds_copy, "FPX016": bounds_copy, "FPX005": bounds_copy, "FPX003": bounds_copy,
    "FPX002": bounds_index, "FPX004": bounds_index, "FPX006": format_string, "FPX010": move_use_before_free,
    "FPX011": null_after_free, "FPX012": free_on_error_path, "FPX014": null_check, "FPX008": overflow_guard,
}


def propose(finding: dict, root: str) -> Proposal | None:
    fn = TEMPLATES.get(finding["rule"])
    if fn is None:
        return None
    if finding["rule"] == "FPX004" and "size_text" in finding.get("details", {}):
        fn = bounds_copy
    path = finding["file"]
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            text = fh.read()
    except OSError:
        return None
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(nl)
    i = finding["line"] - 1
    if not 0 <= i < len(lines):
        return None
    out = fn(finding, lines, i, text)
    if not out or out[0] is None:
        return None
    new_lines, strategy = out
    rel = os.path.relpath(path, root)
    new = nl.join(new_lines)
    if new == text:
        return None
    return Proposal(make_diff(rel, text, new), strategy, f"{strategy} for {finding['rule']}")
