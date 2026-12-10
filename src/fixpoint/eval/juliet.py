"""Benchmark on the NIST Juliet C/C++ 1.3 test suite (public domain, SARD).

Each test case has flawed functions (``bad``, ``badSink``, ...) and fixed ones (``good``, ``goodG2B``, ...). A test
case counts as detected when a finding of the expected kind is reported in a bad function, and as a false alarm
when one is reported in a good function. Results are reported with and without Z3 refutation.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor

BUFFER = {"FPX001", "FPX002", "FPX003", "FPX004", "FPX005", "FPX016"}
SUITES: dict[str, set] = {
    "CWE121_Stack_Based_Buffer_Overflow": BUFFER,
    "CWE122_Heap_Based_Buffer_Overflow": BUFFER,
    "CWE124_Buffer_Underwrite": BUFFER,
    "CWE126_Buffer_Overread": BUFFER,
    "CWE127_Buffer_Underread": BUFFER,
    "CWE134_Uncontrolled_Format_String": {"FPX006"},
    "CWE190_Integer_Overflow": set(),
    "CWE401_Memory_Leak": {"FPX012"},
    "CWE415_Double_Free": {"FPX011"},
    "CWE416_Use_After_Free": {"FPX010"},
    "CWE476_NULL_Pointer_Dereference": {"FPX013", "FPX017"},
    "CWE590_Free_Memory_Not_on_Heap": {"FPX015"},
    "CWE680_Integer_Overflow_to_Buffer_Overflow": {"FPX008"},
    "CWE690_NULL_Deref_From_Return": {"FPX013", "FPX014"},
    "CWE78_OS_Command_Injection": {"FPX007"},
    "CWE789_Uncontrolled_Mem_Alloc": {"FPX008", "FPX009"},
}
GROUP = re.compile(r"^(?P<case>.+_\d\d)(?P<part>[a-e])?$")
WINDOWS_ONLY = re.compile(r"w32", re.I)


def testcases(root: str, suite: str, stride: int = 1, limit: int | None = None) -> list[tuple[str, list[str]]]:
    base = os.path.join(root, "testcases", suite)
    groups: dict[str, list[str]] = defaultdict(list)
    for dirpath, _dirs, files in os.walk(base):
        for name in files:
            if not name.endswith(".c"):
                continue
            stem = name[:-2]
            m = GROUP.match(stem)
            if not m or WINDOWS_ONLY.search(stem):
                continue
            groups[m.group("case")].append(os.path.join(dirpath, name))
    cases = sorted(groups.items())
    cases = cases[::stride]
    return cases[:limit] if limit else cases


def run_case(args) -> dict:
    case, files, flags, support = args
    from ..engine import ScanConfig, analyze_program
    from ..frontend.parse import CompileCommand, parse_program

    base = ["-x", "c", "-w", "-ferror-limit=0", "-I", support, *flags]
    io = os.path.join(support, "io.c")
    sources = sorted(files) + ([io] if os.path.exists(io) else [])
    cmds = [CompileCommand(f, os.path.dirname(f), base) for f in sources]
    t = time.perf_counter()
    try:
        program = parse_program(cmds, [os.path.dirname(f) for f in sources])
        errors = sum(h.error_count for h in program.health)
        findings, _ = analyze_program(program, ScanConfig(root=os.path.dirname(files[0])))
    except Exception as exc:  # noqa: BLE001
        return {"case": case, "error": repr(exc), "findings": [], "seconds": time.perf_counter() - t}
    out = []
    for f in findings:
        fn = f.function.split("@")[0]
        out.append({"rule": f.rule, "function": fn, "line": f.line, "status": f.status,
                    "feasibility": f.feasibility, "message": f.message})
    return {"case": case, "findings": out, "errors": errors, "seconds": time.perf_counter() - t}


def classify(fn: str) -> str:
    low = fn.lower()
    if "bad" in low:
        return "bad"
    if "good" in low:
        return "good"
    return "other"


def score(results: list[dict], rules: set, with_refutation: bool) -> dict:
    tp = fp = 0
    for r in results:
        bad = good = False
        for f in r["findings"]:
            if f["rule"] not in rules or (with_refutation and f["status"] == "refuted"):
                continue
            kind = classify(f["function"])
            bad |= kind == "bad"
            good |= kind == "good"
        tp += bad
        fp += good
    n = len(results)
    return {"cases": n, "detected": tp, "false_alarm_cases": fp,
            "recall": round(tp / n, 3) if n else 0.0,
            "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0}


def run(root: str, suites: list[str], flags: list[str], stride: int = 1, limit: int | None = None,
        jobs: int | None = None, out: str | None = None) -> dict:
    root = os.path.abspath(root)
    support = os.path.join(root, "testcasesupport")
    report = {"suites": {}, "flags": flags}
    jobs = jobs or max(1, (os.cpu_count() or 2) - 1)
    all_results: dict = {}
    for suite in suites:
        cases = testcases(root, suite, stride, limit)
        work = [(c, files, flags, support) for c, files in cases]
        start = time.perf_counter()
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            results = list(pool.map(run_case, work, chunksize=4))
        rules = SUITES[suite]
        entry = {"with_refutation": score(results, rules, True), "without_refutation": score(results, rules, False),
                 "seconds": round(time.perf_counter() - start, 1),
                 "parse_errors": sum(1 for r in results if r.get("errors")),
                 "crashes": [r["case"] for r in results if r.get("error")][:10]}
        report["suites"][suite] = entry
        all_results[suite] = results
        print(f"{suite:45} {entry['with_refutation']}  ({entry['seconds']}s)", flush=True)
    tot = defaultdict(int)
    for entry in report["suites"].values():
        for k in ("cases", "detected", "false_alarm_cases"):
            tot[k] += entry["with_refutation"][k]
    report["total"] = {**tot, "recall": round(tot["detected"] / tot["cases"], 3) if tot["cases"] else 0.0,
                       "precision": round(tot["detected"] / (tot["detected"] + tot["false_alarm_cases"]), 3)
                       if tot["detected"] + tot["false_alarm_cases"] else 0.0}
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump({"report": report, "results": all_results}, fh, indent=1)
    return report
